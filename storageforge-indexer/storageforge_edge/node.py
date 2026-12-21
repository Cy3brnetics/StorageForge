"""storageforge-edge-node: the part of SF Edge on an exit or a site. It joins once, then pulls signed bundles and applies them.

It runs inside the exit's container and inside the site connector's container: Docker is all an exit host has. So it installs
nothing and knows no service manager. Where it writes (its state folder and the root) comes from its arguments or environment,
and what checks and reloads the programs it configures (nginx -t, nginx -s reload, ...) comes from each bundle.

    <state>/           0700, $STORAGEFORGE_EDGE_NODE_STATE, /var/lib/storageforge-edge-node by default
        node.json      its name, kind, the controller's address, pinned key and pinned TLS certificate (SHA-256), its root, the
                       last serial applied, the last failure
        signing.key    its hybrid key (keys.py), 0600, made here and never sent anywhere
        wg.key         its WireGuard private key, 0600, made here; only the public key leaves the host
        seal.key       its hybrid X25519 + ML-KEM-1024 key (seal.py), 0600, made here: the edge network's preshared keys come
                       sealed to it, and only the public half is sent, at join
        run/           0700: the WireGuard configuration while `wg setconf` reads it, removed at once

    <root>/            the only folder a bundle writes in: --root at join, else $STORAGEFORGE_EDGE_NODE_ROOT, else /etc/storageforge-edge
        sets/<serial>/ one whole set of files per bundle: the one in use and the one before it are kept
        current        a symlink to sets/<serial>, swapped in one rename: what nginx and the rest include
        previous       a symlink to the set before

Applying a bundle: every file is written to a new staging folder, the bundle's check command runs ({staging} in it is that
folder), and only when it passes is the folder moved into sets/ and current swapped to it. When the bundle has the edge network's
configuration (sfedge/net.json, edgenet.py), the interface is set up from it next, and put back as it was if that fails. Then the
reload command runs; if that fails, current is swapped back and so is the network. A node that cannot apply a bundle keeps its old
files and says why in its next report.

The controller is reached through a transport, a callable (path, payload) -> (status, answer), so tests need no network. The real
one is HttpsTransport: TLS 1.3, hybrid groups first, and the controller's certificate pinned through a statement its hybrid key
signs (tls.py), never trusted on its own.

**Where the controller is.** Over the edge network, once the controller is on it (edgenet.py): a node that enrols with an sfe2
token (tokens.py) brings up its bootstrap tunnel from the token first (join_with) and enrols at the controller's edge network
address, so it never needs the controller's URL; its first bundle comes with the answer and it takes its own keys at once. A node
enrolled at the URL before (sfe1) is moved by its next bundle: sfedge/controller.json names the controller's address there, the
node calls it there from then on and keeps the URL as a fallback only until a request over the edge network has gone through, then
drops it (NodeTransport). Nothing else of the URL is kept.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import ssl
import time
import urllib.parse
from pathlib import Path

from . import bundles, edgenet, keys, seal, tls, tokens

DEFAULT_STATE = '/var/lib/storageforge-edge-node'
# A release as the controller says it (its storageforge_index.__version__): 0.6.16, or 0.6.15.8
RELEASE = re.compile(r'[0-9]{1,5}(\.[0-9]{1,5}){2,3}')
RELEASE_FRESH = 120         # seconds a controller's release statement is taken for, either side of now
# What the controller may answer to each lease request (an exit's update turn: controller side in updatelease.py)
LEASE_STATES = {'ask': ('granted', 'wait', 'halted', 'none'), 'healthy': ('done',), 'failed': ('halted',), 'give-back': ('returned',)}
READY_FILE = 'ready.json'   # in the exit's or the site's run folder: what its loop last did, for `ready` (the updater's readiness)
DEFAULT_ROOT = '/etc/storageforge-edge'
COMMAND_TIMEOUT = 120
OUTPUT_TAIL = 1500


class NodeError(RuntimeError):
    pass


class _NoLease(Exception):
    """The controller refused a release request's lease field (400): it is older than update turns."""


# ── the transport ───────────────────────────────────────────────────
class HttpsTransport:
    """POSTs JSON to the controller over TLS and reads JSON back. Any status is returned, not raised: the caller says what it means.

    The certificate is pinned, never taken on a CA's word (it is self-signed by default): by its SHA-256, learnt at join from the
    statement the controller signs with its hybrid key (tls.check_statement), whose fingerprint the token carries. When the
    certificate changes (renewed, or replaced by the operator's own), the new one is pinned only if the controller's pinned key
    signed for it, and on_repin is told so the state file keeps it. Anything else is someone in between, and nothing is sent."""

    def __init__(self, base_url: str, timeout: float = 30, pin: str | None = None, controller_public=None, on_repin=None):
        u = urllib.parse.urlsplit(base_url)
        if u.scheme != 'https' or not u.hostname:
            raise NodeError(f'{base_url!r} is not an https:// address: the edge controller speaks TLS only')
        self.host, self.port, self.base = u.hostname, u.port or 443, u.path.rstrip('/')
        self.timeout, self.pin, self.controller_public, self.on_repin = timeout, pin, controller_public, on_repin
        self._old_pin = pin

    def _context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE           # the pin below is the check, not a CA
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        setter = getattr(ctx, 'set_groups', None)
        if callable(setter):
            with contextlib.suppress(ssl.SSLError, ValueError):
                setter(':'.join(tls.HYBRIDS) + ':X25519:secp384r1:secp256r1')
        return ctx

    def _exchange(self, method: str, path: str, payload) -> tuple[int, dict, str]:
        """(status, answer, the SHA-256 of the certificate met). With a pin, nothing is sent unless the certificate is the pinned one."""
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self._context())
        try:
            conn.connect()
            seen = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            if self.pin and seen != self.pin:
                return 0, {}, seen
            data = json.dumps(payload).encode() if payload is not None else None
            conn.request(method, self.base + path, body=data,
                         headers={'Content-Type': 'application/json', 'User-Agent': 'storageforge-edge-node'} if data else
                         {'User-Agent': 'storageforge-edge-node'})
            resp = conn.getresponse()
            raw = resp.read(16 * 1024 * 1024)
            try:
                answer = json.loads(raw or b'{}')
            except ValueError:
                answer = {}
            return resp.status, answer if isinstance(answer, dict) else {}, seen
        finally:
            conn.close()

    def establish(self, controller_fp: str) -> str:
        """At join, before the token is sent: the certificate this connection meets is pinned when the controller the token names
        signed for it. Returns the pin."""
        self.pin = None
        status, answer, seen = self._exchange('GET', '/api/v1/tls', None)
        if status != 200:
            raise NodeError(f'the controller answered {status} for its certificate statement: {answer.get("error", "")}')
        try:
            self.controller_public = tls.check_statement(answer, controller_fp, seen)
        except tls.TlsError as exc:
            raise NodeError(f'refused, nothing was sent: {exc}') from None
        self.pin = seen
        return seen

    def _repin(self, seen: str) -> None:
        if not self.controller_public:
            raise NodeError('the controller\'s certificate is not the pinned one')
        self.pin = None
        status, answer, now_seen = self._exchange('GET', '/api/v1/tls', None)
        try:
            if status != 200 or now_seen != seen:
                raise tls.TlsError('the controller gave no statement for its new certificate')
            public = tls.check_statement(answer, keys.fingerprint(self.controller_public), seen)
            if public != self.controller_public:
                raise tls.TlsError('the statement is signed by another key')
        except (tls.TlsError, keys.EdgeSignError) as exc:
            self.pin = self._old_pin
            raise NodeError(f'the controller\'s certificate changed and the pinned controller key did not sign for the new one '
                            f'({exc}): nothing was sent') from None
        self.pin = seen
        if self.on_repin:
            self.on_repin(seen)

    def __call__(self, path: str, payload: dict) -> tuple[int, dict]:
        status, answer, seen = self._exchange('POST', path, payload)
        if status == 0:                                   # another certificate: pin it again only on the controller's signature
            self._old_pin = self.pin
            self._repin(seen)
            status, answer, seen = self._exchange('POST', path, payload)
            if status == 0:
                raise NodeError('the controller\'s certificate changed again while it was being pinned: nothing was sent')
        return status, answer


def http_transport(base_url: str, timeout: float = 30, **kw) -> HttpsTransport:
    return HttpsTransport(base_url, timeout, **kw)


class NodeTransport:
    """A joined node's way to its controller: its controller_url (the edge network address once it has one), and while it moves
    there from the URL it enrolled at, that URL as a fallback, used only when the controller cannot be reached over the edge
    network. The first answer over the edge network drops the fallback for good (the node's state forgets it), and on_switched is
    told, so the node's firewall can stop letting the URL through."""

    def __init__(self, node: Node, factory=None):
        self.node, self.factory = node, factory or self._https

    def _https(self, url: str) -> HttpsTransport:
        def repinned(sha256: str) -> None:
            self.node.state['tls_sha256'] = sha256
            self.node.save()
        return HttpsTransport(url, pin=self.node.state.get('tls_sha256'), controller_public=self.node.state['controller_public'],
                              on_repin=repinned)

    def establish(self, controller_fp: str) -> str:
        return self.factory(self.node.state['controller_url']).establish(controller_fp)

    def __call__(self, path: str, payload: dict) -> tuple[int, dict]:
        st = self.node.state
        fallback = st.get('fallback_url')
        try:
            got = self.factory(st['controller_url'])(path, payload)
        except (OSError, NodeError):
            if not fallback:
                raise
            return self.factory(fallback)(path, payload)
        if fallback:
            st.pop('fallback_url', None)
            self.node.save()
            if self.node.on_switched:
                self.node.on_switched()
        return got


# ── running a command ───────────────────────────────────────────────
def run_command(argv: list[str], cwd: str, env: dict) -> tuple[int, str]:
    """(exit status, the end of its output). No shell: the words are the program and its arguments."""
    try:
        done = subprocess.run(argv, cwd=cwd, env={**os.environ, **env}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=COMMAND_TIMEOUT, check=False)
    except FileNotFoundError:
        return 127, f'{argv[0]}: no such program'
    except subprocess.TimeoutExpired:
        return 124, f'{argv[0]}: still running after {COMMAND_TIMEOUT} s, stopped'
    return done.returncode, done.stdout.decode('utf-8', 'replace')[-OUTPUT_TAIL:]


# ── applying a bundle ───────────────────────────────────────────────
def _no_symlink(path: Path, what: str) -> None:
    if path.is_symlink():
        raise NodeError(f'{path} is a symlink: {what} is never followed through one')


def _write_set(staging: Path, manifest: dict) -> None:
    """Every file of the manifest under staging, a folder this call made, so nothing in it can be a link someone else put."""
    for f in manifest['files']:
        parts = bundles.check_path(f['path'])
        folder = staging
        for part in parts[:-1]:
            folder = folder / part
            if not folder.exists():
                folder.mkdir(mode=0o755)
            _no_symlink(folder, 'a bundle folder')
        target = folder / parts[-1]
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as out:
            out.write(f['content'].encode('utf-8'))
            out.flush()
            os.fchmod(out.fileno(), f['mode'])
            os.fsync(out.fileno())
        if not str(target.resolve()).startswith(str(staging.resolve()) + os.sep):
            raise NodeError(f'{f["path"]} left the staging folder')


def _point(root: Path, link: str, target: str | None) -> None:
    """root/link made a symlink to target (relative to root) in one rename, or removed when target is None."""
    path = root / link
    if target is None:
        if path.is_symlink():
            path.unlink()
        return
    tmp = root / f'.{link}.{secrets.token_hex(4)}'
    os.symlink(target, tmp)
    os.replace(tmp, path)


def _link_target(root: Path, link: str) -> str | None:
    path = root / link
    if path.is_symlink():
        return os.readlink(path)
    if path.exists():
        raise NodeError(f'{path} is there and is not a symlink: it is not this node\'s to replace')
    return None


def _prune(sets: Path, keep: set[str]) -> None:
    for child in sets.iterdir():
        if child.name not in keep and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)


def _net_text(manifest: dict) -> str | None:
    return next((f['content'] for f in manifest['files'] if f['path'] == edgenet.NET_FILE), None)


def _net_in_use(root: Path) -> str | None:
    path = root / 'current' / edgenet.NET_FILE
    try:
        return path.read_text() if path.is_file() else None
    except OSError:
        return None


def apply_bundle(root, manifest: dict, run=run_command, network=None) -> dict:
    """Applies a verified manifest under root. The report: {serial, ok, reason}. On any failure the files in use are the old ones.
    network(want, had) -> (ok, why) sets the edge network up from a net.json's text (edgenet.apply); it is called only for a bundle
    that has one, after the files are in and before the reload, and again with the two the other way round to put it back."""
    root, serial = Path(root), manifest['serial']
    net_want = _net_text(manifest) if network else None
    net_had = _net_in_use(root) if net_want is not None else None
    sets = root / 'sets'
    try:
        root.mkdir(mode=0o755, parents=True, exist_ok=True)
        _no_symlink(sets, 'the sets folder')
        sets.mkdir(mode=0o755, exist_ok=True)
        old = _link_target(root, 'current')
        _link_target(root, 'previous')
        staging = sets / f'.staging-{serial}-{secrets.token_hex(4)}'
        staging.mkdir(mode=0o755)
    except (OSError, NodeError) as exc:
        return {'serial': serial, 'ok': False, 'reason': f'the node\'s root is not as it should be: {exc}; nothing was written'}
    try:
        _write_set(staging, manifest)
        if manifest['check']:
            argv = [str(staging) if w == '{staging}' else w for w in manifest['check']]
            code, out = run(argv, str(staging), {'SF_EDGE_STAGING': str(staging), 'SF_EDGE_SERIAL': str(serial)})
            if code != 0:
                return {'serial': serial, 'ok': False,
                        'reason': f'the check {" ".join(manifest["check"])} failed (exit {code}); the old files are kept\n{out}'.strip()}
        final = sets / str(serial)
        if final.exists() or final.is_symlink():
            _no_symlink(final, 'an old set')
            shutil.rmtree(final)
        os.rename(staging, final)
    except (OSError, NodeError, bundles.BundleError) as exc:
        return {'serial': serial, 'ok': False, 'reason': f'could not write the new files: {exc}; the old files are kept'}
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    _point(root, 'current', f'sets/{serial}')
    net_note = ''
    if net_want is not None and net_want != net_had:
        ok, why = network(net_want, net_had)
        if not ok:
            _point(root, 'current', old)
            shutil.rmtree(final, ignore_errors=True)
            return {'serial': serial, 'ok': False, 'reason': f'{why}; the previous set is back'}
        net_note = f'; {why}'
    if manifest['reload']:
        code, out = run(list(manifest['reload']), str(root), {'SF_EDGE_SERIAL': str(serial)})
        if code != 0:
            _point(root, 'current', old)
            shutil.rmtree(final, ignore_errors=True)
            back = ''
            if net_note:
                ok, why = network(net_had, net_want)
                back = ' and so is the edge network' if ok else f'; the edge network could not be put back: {why}'
            return {'serial': serial, 'ok': False,
                    'reason': f'the reload {" ".join(manifest["reload"])} failed (exit {code}); the previous set is back{back}\n{out}'.strip()}
    _point(root, 'previous', old)
    _prune(sets, {str(serial), *([old.removeprefix('sets/')] if old else [])})
    return {'serial': serial, 'ok': True, 'reason': f'bundle {serial} applied, {len(manifest["files"])} files{net_note}'}


# ── the node's state ────────────────────────────────────────────────
def state_dir(path=None) -> Path:
    return Path(path or os.environ.get('STORAGEFORGE_EDGE_NODE_STATE') or DEFAULT_STATE)


def _save(path: Path, state: dict) -> None:
    tmp = path.with_name(f'.{path.name}.{secrets.token_hex(4)}')
    keys.write_private(tmp, json.dumps(state, indent=1, sort_keys=True).encode())
    os.replace(tmp, path)


class Node:
    """A node that has joined: its state folder, read. on_switched(): what the node does when it stops using the URL it enrolled at
    (the exit and the site connector load their firewall again)."""

    on_switched = None

    def __init__(self, path=None):
        self.path = state_dir(path)
        self.state_file = self.path / 'node.json'
        if not self.state_file.exists():
            raise NodeError(f'{self.path} holds no joined node: run storageforge-edge-node join')
        self.state = json.loads(keys.read_private(self.state_file, 1024 * 1024))
        self.key = keys.load(self.path / 'signing.key')

    @property
    def name(self) -> str:
        return self.state['name']

    def save(self) -> None:
        _save(self.state_file, self.state)

    def transport(self, factory=None) -> NodeTransport:
        """The controller over TLS, its certificate pinned as join learnt it; a new one the controller signs for is kept. At the edge
        network address once the node has one, with the URL as a fallback until that works (NodeTransport)."""
        return NodeTransport(self, factory)

    def urls(self) -> list[str]:
        """The controller's addresses this node may call now: its controller_url, and the fallback while it has one."""
        return [u for u in (self.state.get('controller_url'), self.state.get('fallback_url')) if u]

    def follow_controller(self) -> bool:
        """After a bundle is applied: when it names the controller's edge network address (sfedge/controller.json) and that is not
        where this node calls yet, it calls there from now on, and keeps the URL it called before as the fallback. True when it moved."""
        if self.state.get('kind') == 'controller':
            return False                          # the controller's own link reaches it beside it, never over itself
        try:
            text = (Path(self.state['root']) / 'current' / edgenet.CTL_FILE).read_text()
        except OSError:
            return False
        where = edgenet.parse_controller(text)
        if where is None:
            return False
        url = edgenet.controller_url(*where)
        if self.state.get('controller_url') == url:
            return False
        old = self.state.get('controller_url')
        if old and not self.state.get('fallback_url'):
            self.state['fallback_url'] = old
        self.state['controller_url'] = url
        self.save()
        return True

    def signed(self, purpose: str, now: int | None = None, **extra) -> dict:
        req = {'purpose': purpose, 'node': self.name, 'ts': int(now if now is not None else time.time()),
               'nonce': secrets.token_hex(16), 'controller': self.state['controller_fingerprint'], **extra}
        return {'request': req, 'signature': self.key.sign(keys.NS_REQUEST, keys.canonical(req))}

    def network(self, run=run_command):
        """The callable apply_bundle sets the edge network up with: edgenet.apply with this node's keys."""
        return lambda want, had: edgenet.apply(want, had, self.path, self.name, run)

    def restore(self, run=run_command) -> tuple[bool, str] | None:
        """The edge network as the set in use has it, set up again (after the container started anew, its interface is gone).
        None when the set in use has no network configuration."""
        want = _net_in_use(Path(self.state['root']))
        return None if want is None else edgenet.apply(want, None, self.path, self.name, run)

    def report(self, transport, rep: dict, now: int | None = None) -> bool:
        status, _ = transport('/api/v1/report', self.signed('report', now, report=rep))
        return status == 200

    def ship(self, transport, batch: dict, now: int | None = None) -> tuple[int, dict]:
        """A batch of logs and status (logship.py), signed as every request is. (status, the controller's answer)."""
        return transport('/api/v1/logs', self.signed('logs', now, logs=batch))

    def controller_release(self, transport, now: int | None = None) -> str:
        """The release the controller runs, asked now: its answer is a statement signed with the controller's pinned key, for this
        node, over the nonce of this request and a time no more than RELEASE_FRESH seconds from now. Nothing is kept: a controller
        that went back to an older release says the older one, and one that cannot be reached says none (NodeError). The host's
        updater (docker/update/storageforge-update, `release --controller`) installs no release newer than this."""
        return self._release_statement(transport, None, now)[0]

    def controller_lease(self, transport, release: str, do: str = 'ask', reason: str = '', now: int | None = None) -> tuple[str, dict | None]:
        """(the release the controller runs, its answer about this exit's update turn for release: {'release', 'state', 'until',
        'why'}; controller/updatelease.py). do: ask (or renew), healthy, failed or give-back. The answer is in the same signed
        statement as the release, so it is taken only as controller_release takes that. A controller that knows no turns (it
        refuses the request's lease field with 400) is asked again without it, and the turn is None: the updater
        then goes by its window alone."""
        if not isinstance(release, str) or not RELEASE.fullmatch(release):
            raise NodeError('a turn is asked for a release: X.Y.Z or X.Y.Z.N')
        if do not in LEASE_STATES:
            raise NodeError(f'a turn is asked for, or reported {", ".join(LEASE_STATES)}')
        try:
            return self._release_statement(transport, {'release': release, 'do': do, 'reason': str(reason)[:2000]}, now)
        except _NoLease:
            return self._release_statement(transport, None, now)[0], None

    def _release_statement(self, transport, lease: dict | None, now: int | None) -> tuple[str, dict | None]:
        now = int(now if now is not None else time.time())
        envelope = self.signed('release', now, **({'lease': lease} if lease is not None else {}))
        status, answer = transport('/api/v1/release', envelope)
        if status == 400 and lease is not None:
            raise _NoLease
        if status != 200:
            raise NodeError(f'the controller answered {status}: {str(answer.get("error", ""))[:200]}')
        if not isinstance(answer, dict) or set(answer) != {'statement', 'signature'} or not isinstance(answer['statement'], dict):
            raise NodeError('the controller\'s answer is not a signed release statement')
        st = answer['statement']
        try:
            keys.verify(self.state['controller_public'], keys.NS_RELEASE, keys.canonical(st), answer['signature'])
        except (keys.EdgeSignError, ValueError) as exc:
            raise NodeError(f'the release statement is not signed by the pinned controller key: {exc}') from None
        fields = {'purpose', 'release', 'node', 'nonce', 'ts', 'controller'} | ({'lease'} if lease is not None else set())
        if set(st) != fields or st['purpose'] != 'release':
            raise NodeError(f'the release statement has not exactly {", ".join(sorted(fields))}')
        if st['node'] != self.name or st['nonce'] != envelope['request']['nonce'] \
                or st['controller'] != self.state['controller_fingerprint']:
            raise NodeError('the release statement answers another question (another node, nonce or controller): a replay')
        if type(st['ts']) is not int or abs(now - st['ts']) > RELEASE_FRESH:
            raise NodeError(f'the release statement is more than {RELEASE_FRESH} seconds old or ahead: check the clocks')
        if not isinstance(st['release'], str) or not RELEASE.fullmatch(st['release']):
            raise NodeError('the release statement names no release')
        if lease is None:
            return st['release'], None
        got = st['lease']
        if not isinstance(got, dict) or set(got) != {'release', 'state', 'until', 'why'} or got['release'] != lease['release'] \
                or got['state'] not in LEASE_STATES[lease['do']] or not (got['until'] is None or type(got['until']) is int) \
                or not isinstance(got['why'], str):
            raise NodeError('the release statement\'s turn does not answer the turn asked for')
        if got['state'] == 'granted' and got['until'] is None:
            raise NodeError('the release statement grants a turn without an end')
        return st['release'], got

    def take(self, bundle, run=run_command) -> dict | None:
        """A bundle the controller gave (a pull's answer, or the enrolment's), verified and applied. None when it is the one in use
        (or there is none); {..., 'again': True} when it is one that failed before, which is not tried again; else the report."""
        last = self.state.get('last_applied', 0)
        claimed = bundle.get('manifest', {}).get('serial') if isinstance(bundle, dict) and isinstance(bundle.get('manifest'), dict) else None
        if bundle is None or claimed == last:
            return None
        failed = self.state.get('last_failed') or {}
        if claimed is not None and failed.get('serial') == claimed:
            return {**failed, 'ok': False, 'again': True}
        try:
            manifest = bundles.verify(bundle, self.state['controller_public'], self.name, last)
        except bundles.BundleError as exc:
            return {'serial': claimed if type(claimed) is int else 0, 'ok': False, 'reason': str(exc)}
        rep = apply_bundle(self.state['root'], manifest, run, self.network(run))
        if rep['ok']:
            self.state['last_applied'], self.state['last_failed'] = rep['serial'], None
        else:
            self.state['last_failed'] = {'serial': rep['serial'], 'reason': rep['reason']}
        self.save()
        if rep['ok'] and self.follow_controller():
            rep['reason'] += f'; the controller is called at {self.state["controller_url"]} from now on'
        return rep

    def pull_once(self, transport, now: int | None = None, run=run_command) -> dict:
        """Fetches the newest bundle, verifies it, applies it and reports. The result: {serial, ok, reason, reported}."""
        last = self.state.get('last_applied', 0)
        status, answer = transport('/api/v1/bundle', self.signed('bundle', now))
        if status != 200:
            return {'serial': last, 'ok': False, 'reason': f'the controller answered {status}: {answer.get("error", "")}', 'reported': False}
        rep = self.take(answer.get('bundle'), run)
        if rep is None:
            owed = self.state.get('unreported')
            if owed and self.report(transport, owed, now):
                self.state.pop('unreported', None)
                self.save()
            return {'serial': last, 'ok': True, 'reason': 'up to date', 'reported': False}
        if rep.pop('again', False):
            return {**rep, 'reported': False}       # the same bundle failed before; it is not tried again
        try:
            told = self.report(transport, rep, now)
        except (OSError, NodeError, ValueError):
            told = False          # a bundle that changed the edge network can drop the call that tells of it: told at the next pull
        if told:
            self.state.pop('unreported', None)
        else:
            self.state['unreported'] = rep
        self.save()
        return {**rep, 'reported': told}


def join(path, transport, token_text: str, root=DEFAULT_ROOT, controller_url: str = '', run=run_command) -> Node:
    """Enrols this node with the token. Its keys are made here; the controller's key is pinned only when its fingerprint is the
    one in the token. The first bundle, when the answer has one, is taken at once (and reported when the controller can be told)."""
    secret, controller_fp = tokens.parse(token_text)
    info = tokens.join_info(token_text)
    where = state_dir(path)
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(where, 0o700)
    if (where / 'node.json').exists():
        raise NodeError(f'{where} has joined already')
    key = keys.load(where / 'signing.key') if (where / 'signing.key').exists() else keys.generate(where / 'signing.key')
    wg_public = keys.wireguard_public(where / 'wg.key') if (where / 'wg.key').exists() else keys.generate_wireguard(where / 'wg.key')
    sealer = seal.load(where / 'seal.key') if (where / 'seal.key').exists() else seal.generate(where / 'seal.key')
    (where / 'wg.pub').write_text(wg_public + '\n')            # the public half, for a scan of the host to read
    pin = transport.establish(controller_fp) if hasattr(transport, 'establish') else None
    proof = {'purpose': 'enrol', 'wg_public': wg_public, 'sign_public': key.public, 'controller': controller_fp, 'seal_public': sealer.public}
    status, answer = transport('/api/v1/enrol', {'token': secret, 'wg_public': wg_public, 'sign_public': key.public, 'seal_public': sealer.public,
                                                 'proof': key.sign(keys.NS_ENROL, keys.canonical(proof))})
    if status != 200:
        raise NodeError(f'the controller refused the enrolment ({status}): {answer.get("error", "")}')
    try:
        if keys.fingerprint(answer.get('controller_public')) != controller_fp:
            raise keys.EdgeSignError('its key is not the one the token names')
        tokens.check_name(answer.get('node'), answer.get('kind'))
        if info and (answer['node'], answer['kind']) != (info['n'], info['k']):
            raise tokens.TokenError('it enrolled another node than the token names')
    except (keys.EdgeSignError, tokens.TokenError) as exc:
        raise NodeError(f'the controller that answered is not the one that made the token: {exc}') from None
    _save(where / 'node.json', {'name': answer['node'], 'kind': answer['kind'], 'controller_url': controller_url,
                                'controller_public': answer['controller_public'], 'controller_fingerprint': controller_fp,
                                'root': str(Path(root).absolute()), 'last_applied': 0, 'last_failed': None, 'tls_sha256': pin})
    node = Node(where)
    if answer.get('bundle'):
        rep = node.take(answer['bundle'], run)
        if rep is not None:
            rep.pop('again', None)
            try:
                told = node.report(transport, rep)
            except (OSError, NodeError, ValueError):
                told = False                   # over a tunnel that has just changed keys: told at the next pull
            if not told:
                node.state['unreported'] = rep
                node.save()
    return node


def join_with(path, token_text: str, root=DEFAULT_ROOT, url: str = '', run=run_command, prepare=None, factory=http_transport,
              tries: int = 60, wait: float = 5, sleep=time.sleep, out=sys.stderr) -> Node:
    """Enrols with whatever token this node was given. sfe2: prepare(info) first (the node's firewall for the bootstrap tunnel), the
    bootstrap tunnel up from the token, then join at the controller's edge network address, tried again for a while (the
    controller calls this exit, or the site's exit picks up the new peer, within its next pull). sfe1: join at url."""
    info = tokens.join_info(token_text)
    if info is None:
        if not url:
            raise NodeError('this node has not joined yet, and its token does not say how to reach the controller over the edge '
                            'network: set STORAGEFORGE_EDGE_URL to the edge controller, https://address:port')
        return join(path, factory(url), token_text, root, url, run=run)
    secret, _ = tokens.parse(token_text)
    where = state_dir(path)
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(where, 0o700)
    if prepare:
        prepare(info)
    private, _public, psk = tokens.boot_keys(secret)
    try:
        said = edgenet.boot_up(info, private, psk, where, run)
    finally:
        private = psk = None
    print(f'edge node: {said}', file=out)
    ctl_url = edgenet.controller_url(info['c']['a'], info['c']['p'])
    for attempt in range(1, tries + 1):
        try:
            return join(path, factory(ctl_url), token_text, root, ctl_url, run=run)
        except (OSError, NodeError) as exc:
            if attempt == tries or 'refused the enrolment' in str(exc) or 'is not the one' in str(exc):
                raise
            print(f'edge node: the controller is not reached over the edge network yet ({exc}); again in {wait:g} s', file=out)
            sleep(wait)
    raise NodeError('the controller was not reached over the edge network')


def pull_loop(node: Node, transport, every: float = 60, rounds: int | None = None, sleep=time.sleep, out=sys.stderr, after=None,
              mark=None) -> None:
    """Pulls every `every` seconds, for ever or for `rounds`. An unreachable controller is said and tried again: the node goes on
    serving what it has (rule 16). after(): what the node does after each pull (a site connector ships its status, logship.py).
    mark(pulled): told after each round whether the controller answered its pull (the readiness file, mark_ready)."""
    done = 0
    while rounds is None or done < rounds:
        pulled = False
        try:
            result = node.pull_once(transport)
            pulled = reached(result)
            print(f'{node.name}: {"ok" if result["ok"] else "failed"}: {result["reason"].splitlines()[0]}', file=out)
        except (OSError, ValueError, NodeError) as exc:
            print(f'{node.name}: the controller could not be reached: {exc}', file=out)
        if after is not None:
            try:
                after()
            except (OSError, ValueError, NodeError) as exc:
                print(f'{node.name}: shipping its status failed: {exc}', file=out)
        if mark is not None:
            mark(pulled)
        done += 1
        if rounds is None or done < rounds:
            sleep(every)


# ── the release, for the host's updater ─────────────────────────────
def this_release() -> str:
    from storageforge_index import __version__
    return __version__


def reached(result: dict) -> bool:
    """Whether a pull_once result is the controller's answer (applied, up to date or a bundle that failed), not a refusal."""
    return not str(result.get('reason', '')).startswith('the controller answered')


def ask_transport(node: Node):
    """The controller as node.transport() reaches it, for a command run beside the node's own loop: it writes nothing to the
    node's state (a new certificate the controller signs for is taken for this question only), so the loop's state is never
    overwritten by an older copy of it."""
    def call(path: str, payload: dict) -> tuple[int, dict]:
        last = None
        for url in node.urls():
            try:
                return HttpsTransport(url, pin=node.state.get('tls_sha256'), controller_public=node.state['controller_public'])(path, payload)
            except (OSError, NodeError) as exc:
                last = exc
        raise last or NodeError('this node has no address for its controller')
    return call


def release_cmd(state, controller: bool, out=None, transport=None, lease: str | None = None, do: str = 'ask', reason: str = '') -> int:
    """`release`: this node's release; with --controller, the release its controller runs, asked now and taken only signed by
    the pinned controller key and fresh (Node.controller_release), or exit status 3 when it cannot be had: a controller that is
    not reached, is older than 0.6.16 (it has no /api/v1/release) or answers anything else. Nothing kept from before is ever
    used. docker/update/storageforge-update reads it just before it chooses a release and again just before it restarts.

    With --lease X.Y.Z (an exit's updater, issue #44) a second line says the update turn for that release, from the same signed
    statement (Node.controller_lease): `lease <state> <until, or -> <why>`, where state is granted, wait, halted or none (asked
    with --healthy, --failed or --give-back: done, halted or returned). A controller that knows no turns says `lease none - ...`."""
    out = out or sys.stdout
    if not controller:
        print(this_release(), file=out)
        return 0
    try:
        n = Node(state)
        if lease is None:
            got, turn = n.controller_release(transport or ask_transport(n)), None
        else:
            got, turn = n.controller_lease(transport or ask_transport(n), lease, do, reason)
    except (NodeError, OSError, ValueError, KeyError) as exc:
        print(f'the controller\'s release could not be had now: {exc}', file=sys.stderr)
        return 3
    print(got, file=out)
    if lease is not None:
        if turn is None:
            turn = {'state': 'none', 'until': None, 'why': 'the controller hands out no update turns (it is older than them)'}
        why = ' '.join(turn['why'].split()) or '-'
        print(f'lease {turn["state"]} {turn["until"] if turn["until"] is not None else "-"} {why}', file=out)
    return 0


# ── readiness, for the host's updater ───────────────────────────────
def clear_ready(run) -> None:
    """At the start of the exit's or the site's loop: what an earlier start said is not this one's."""
    with contextlib.suppress(FileNotFoundError):
        (Path(run) / READY_FILE).unlink()


def mark_ready(run, node: Node, started: tuple[bool, str], failed_before, pulled: bool, now: int | None = None) -> None:
    """After each round of the loop: this release, when, how the set in use was taken at the start (started: (ok, what was said)),
    the failed bundle there was at the start (failed_before: its serial or None, so a bundle the release before refused is not
    held against this one), and whether the controller answered this round's pull. `ready` reads it."""
    data = {'release': this_release(), 'at': int(now if now is not None else time.time()), 'pid': os.getpid(),
            'started': bool(started[0]), 'started_said': str(started[1])[:300], 'failed_before': failed_before, 'pulled': bool(pulled),
            'applied': node.state.get('last_applied')}
    run = Path(run)
    tmp = run / f'.{READY_FILE}.{secrets.token_hex(4)}'
    tmp.write_text(json.dumps(data))
    os.replace(tmp, run / READY_FILE)


def failed_serial(node: Node):
    failed = node.state.get('last_failed')
    return failed.get('serial') if isinstance(failed, dict) and type(failed.get('serial')) is int else None


def ready_fresh(every: float) -> int:
    """How old, in seconds, the loop's last round may be for `ready`: two and a half rounds (150 s at the default 60), so a round
    that waited on an unreachable controller still counts, and a loop that hangs is not ready soon after. The updater settles
    for longer than this and wants a newer round meanwhile (docker/update/storageforge-update), so a loop that finished one
    round and then hung is not kept."""
    return max(1, math.ceil(2.5 * every))


def loop_ready(run, node: Node, every: float, now: int | None = None) -> tuple[bool, str, dict]:
    """(ready, why, what the loop said): the loop of this release has run since it started, ran lately (ready_fresh), took the set
    in use at its start, and applied the newest bundle it was given since, or was given none."""
    now = int(now if now is not None else time.time())
    try:
        data = json.loads((Path(run) / READY_FILE).read_text())
        if not isinstance(data, dict):
            raise ValueError
    except FileNotFoundError:
        return False, 'its loop has not finished a round since it started', {}
    except (OSError, ValueError):
        return False, f'{READY_FILE} cannot be read', {}
    if data.get('release') != this_release():
        return False, f'its loop runs {data.get("release")}, not {this_release()}', data
    if type(data.get('at')) is not int or now - data['at'] > ready_fresh(every):
        return False, 'its loop has not finished a round lately: it is stuck or stopped', data
    if not data.get('started'):
        return False, f'the set in use was not taken at the start: {data.get("started_said")}', data
    last = node.state.get('last_applied')
    if type(last) is not int or last < 1:
        return False, 'no bundle is applied', data
    failed = failed_serial(node)
    if failed is not None and failed > last and failed != data.get('failed_before'):
        reason = str((node.state.get('last_failed') or {}).get('reason', '')).splitlines()[:1]
        return False, f'bundle {failed} failed: {reason[0] if reason else "no reason given"}', data
    cur = Path(node.state['root']) / 'current'
    if not cur.is_symlink() or os.readlink(cur) != f'sets/{last}' or not cur.is_dir():
        return False, f'the set in use is not bundle {last}', data
    return True, f'bundle {last} applied', data


def ready_cmd(checks, out=None, loop: tuple[dict, float] | None = None) -> int:
    """`ready`: each (name, check) in turn, check() -> (ok, why); exit status 0 when every one passes, 1 at the first that does not.
    loop: (what the loop said, filled in by the checks; its pull interval): when every check passes, the last line is
    `round <when the loop last finished a round> fresh <ready_fresh>`, which the updater reads to see the loop go on."""
    out = out or sys.stdout
    for name, check in checks:
        try:
            ok, why = check()
        except (NodeError, OSError, ValueError, KeyError) as exc:
            ok, why = False, str(exc)
        print(f'{name}: {"ready" if ok else "not ready"}: {why}', file=out)
        if not ok:
            return 1
    if loop is not None:
        print(f'round {int(loop[0]["at"])} fresh {ready_fresh(loop[1])}', file=out)
    return 0


def add_release_parser(sub) -> None:
    r = sub.add_parser('release', help='this node\'s release; --controller: the one its controller runs (for the updater)')
    r.add_argument('--controller', action='store_true', help='the release the controller last said it runs')
    r.add_argument('--lease', metavar='X.Y.Z', help='with --controller: ask for this exit\'s update turn for that release (the updater)')
    how = r.add_mutually_exclusive_group()
    how.add_argument('--healthy', action='store_true', help='with --lease: that release is installed here and stayed ready')
    how.add_argument('--failed', metavar='REASON', help='with --lease: that release did not become ready here, and was taken back')
    how.add_argument('--give-back', action='store_true', help='with --lease: the turn is given back unused')


def release_args(state, args, out=None) -> int:
    """`release` as the exit's, the site's and the node's commands run it."""
    if args.lease is not None and not args.controller:
        print('--lease is asked of the controller: add --controller', file=sys.stderr)
        return 2
    if args.lease is None and (args.healthy or args.failed is not None or args.give_back):
        print('--healthy, --failed and --give-back say what became of a turn: add --lease', file=sys.stderr)
        return 2
    do = 'healthy' if args.healthy else 'failed' if args.failed is not None else 'give-back' if args.give_back else 'ask'
    return release_cmd(state, args.controller, out, lease=args.lease, do=do, reason=args.failed or '')


# ── the command ─────────────────────────────────────────────────────
def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog='storageforge-edge-node', description='The SF Edge node on an exit or a site.')
    p.add_argument('--state', help=f'its state folder (default $STORAGEFORGE_EDGE_NODE_STATE or {DEFAULT_STATE})')
    sub = p.add_subparsers(dest='cmd', required=True)
    j = sub.add_parser('join', help='enrol with an edge controller, once')
    j.add_argument('url', help='the edge controller, https://address:port (- with a token that enrols over the edge network)')
    j.add_argument('token', nargs='?', default='-', help='the enrolment token; - or nothing reads it from standard input, out of the process list')
    j.add_argument('--root', default=os.environ.get('STORAGEFORGE_EDGE_NODE_ROOT') or DEFAULT_ROOT,
                   help=f'the folder bundles write in (default $STORAGEFORGE_EDGE_NODE_ROOT or {DEFAULT_ROOT})')
    sub.add_parser('pull-once', help='fetch, verify and apply the newest bundle, and report')
    loop = sub.add_parser('pull', help='pull for ever')
    loop.add_argument('--every', type=float, default=60, help='seconds between pulls (default 60)')
    add_release_parser(sub)
    args = p.parse_args(argv)
    if args.cmd == 'release':
        return release_args(state_dir(args.state), args)
    try:
        if args.cmd == 'join':
            token = sys.stdin.readline().strip() if args.token == '-' else args.token
            node = join_with(args.state, token, args.root, '' if args.url == '-' else args.url)
            print(f'joined as {node.name} ({node.state["kind"]}); controller key {node.state["controller_fingerprint"][:16]}… pinned')
            return 0
        node = Node(args.state)
        transport = node.transport()
        if args.cmd == 'pull-once':
            result = node.pull_once(transport)
            print(json.dumps(result, indent=1))
            return 0 if result['ok'] else 1
        pull_loop(node, transport, args.every)
        return 0
    except (NodeError, tokens.TokenError, keys.EdgeSignError, OSError) as exc:
        print(f'storageforge-edge-node: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
