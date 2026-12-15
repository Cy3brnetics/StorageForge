"""The signer: the one process that holds the web authority's key and the web certificate's key (webca.py does the signing).

Three volumes, and who may touch them:
    webca   the signer alone: ca.key (0600), ca.crt, host.json (the host's names as init saw them on the host network)
    tls     the proxy reads it (sf-tls, as before): tls_cert, tls_key
    tlsreq  shared with the app, which never sees a key: public/ca.crt and public/state.json for the app to read, and
            requests/<id>.json the app writes ({"kind": "reissue"|"switch"|"new-authority", "by": user}) and the signer deletes

init() runs at each deploy (the init-secrets service, docker/init-volumes.sh): a fresh install gets an authority and a certificate it
signs; an existing certificate is kept byte for byte, and one the authority did not sign stays (mode "self-signed") until someone asks
to switch. loop() is the tls-signer service: run_once() every minute and as soon as a request is there. It reissues the certificate
when 30 days or less are left or when a name the authority covers is missing from it. A name the authority does not cover is never
signed: it is reported (state.json "uncovered", and the log), and the old certificate keeps serving until someone asks for a new
authority, which devices then have to install.

Request files are data, never instructions beyond their kind: anything else (unknown kind or key, over 4 KB, not JSON, not a plain
file) is deleted and reported in state.json.
"""
from __future__ import annotations

import datetime
import fcntl
import ipaddress
import json
import os
import socket
import stat
import sys
import time
import uuid
from pathlib import Path

from . import webca

KINDS = ('reissue', 'switch', 'new-authority')
MAX_REQUEST = 4096
MAX_LABEL = 64
MAX_BY = 128
INTERVAL = 60          # seconds between two runs with no request
POLL = 2               # seconds between two looks for a request

# where the services mount the volumes (docker-compose.yml); the app's copy of tlsreq is STORAGEFORGE_TLSREQ_DIR
WEBCA_DIR = os.environ.get('STORAGEFORGE_WEBCA_DIR', '/webca')
TLS_DIR = os.environ.get('STORAGEFORGE_TLS_DIR', '/tls')
TLSREQ_DIR = os.environ.get('STORAGEFORGE_TLSREQ_DIR', '/app/tlsreq')


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _split(text: str | None) -> list[str]:
    return [p for p in (text or '').replace(',', ' ').split() if p]


def _ip(text: str):
    try:
        return ipaddress.ip_address(text.strip('[]'))
    except ValueError:
        return None


def _usable_ip(ip) -> bool:
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def _usable_name(name: str, tailnet: str) -> bool:
    """A name the authority may vouch for: no localhost, no wildcard (exact names only), not the tailnet's (its certificate comes from
    the tailnet)."""
    if not name or name == 'localhost' or name.endswith('.localhost') or '*' in name:
        return False
    if name == tailnet or name.endswith('.ts.net'):
        return False
    return all(c.isalnum() or c in '.-_' for c in name) and not name.startswith(('.', '-'))


def server_names(env: dict, host_info: dict) -> tuple[list[str], list[str]]:
    """The names and addresses this server goes by, in the order a certificate lists them: the sign-in names (STORAGEFORGE_AUTH_DOMAIN,
    then STORAGEFORGE_AUTH_DOMAINS), STORAGEFORGE_TLS_NAMES, the short host name, its .local and .lan forms and the FQDN; then the
    addresses of STORAGEFORGE_TLS_NAMES and the host's. As today's certificate had, but never localhost, loopback, a link-local address,
    a wildcard or the tailnet's name."""
    tailnet = (env.get('STORAGEFORGE_TS_DOMAIN') or '').strip().lower().rstrip('.')
    raw = [env.get('STORAGEFORGE_AUTH_DOMAIN') or '', *_split(env.get('STORAGEFORGE_AUTH_DOMAINS'))]
    tls = _split(env.get('STORAGEFORGE_TLS_NAMES'))
    raw += [n for n in tls if _ip(n) is None]
    short = (host_info.get('short') or '').strip().lower()
    if short:
        raw += [short, f'{short}.local', f'{short}.lan']
    fqdn = (host_info.get('fqdn') or '').strip().lower().rstrip('.')
    if '.' in fqdn:
        raw.append(fqdn)
    names: list[str] = []
    for n in raw:
        n = n.strip().lower().rstrip('.')
        if _usable_name(n, tailnet) and n not in names:
            names.append(n)
    addrs: list[str] = []
    for a in [n for n in tls if _ip(n) is not None] + list(host_info.get('addresses') or []):
        ip = _ip(str(a))
        if ip is not None and _usable_ip(ip) and str(ip) not in addrs:
            addrs.append(str(ip))
    return names, addrs


IF_INET6 = Path('/proc/net/if_inet6')
IFA_F_TEMPORARY = 0x01                 # an IPv6 privacy address (RFC 8981): a new one every day or so
IFA_F_DEPRECATED = 0x20                # one past its preferred lifetime, on its way out


def _inet6_table(path: Path) -> list[tuple[str, str, int, int]] | None:
    """(address, interface, scope, flags) for each line of /proc/net/if_inet6, or None when it cannot be read."""
    try:
        text = path.read_text()
    except OSError:
        return None
    rows = []
    for line in text.splitlines():
        f = line.split()
        if len(f) != 6 or len(f[0]) != 32:
            continue
        try:
            addr = str(ipaddress.IPv6Address(int(f[0], 16)))
            rows.append((addr, f[5], int(f[3], 16), int(f[4], 16)))
        except ValueError:
            continue
    return rows


def _stable_v6(addr: str, table: list[tuple[str, str, int, int]] | None) -> str | None:
    """addr, unless it is a temporary or deprecated address: then the stable global address on the same interface (the one the host
    keeps), or None when it has none. A name constraint and a certificate for an address that changes daily would be 'not covered'
    on every deploy after. Without a table to tell by, addr as it is."""
    if table is None:
        return addr
    bad = IFA_F_TEMPORARY | IFA_F_DEPRECATED
    mine = next((r for r in table if r[0] == addr), None)
    if mine is None or not mine[3] & bad:
        return addr
    return next((a for a, dev, scope, flags in table if dev == mine[1] and scope == 0 and not flags & bad), None)


def host_info(hostname: str | None = None, fqdn: str | None = None, if_inet6: Path = IF_INET6) -> dict:
    """The host's short name, FQDN and the addresses of its default routes, an IPv6 one only when stable (_stable_v6). Run on the
    host's network (init-secrets): the signer has no network and reads what init saw (host.json)."""
    name = hostname or socket.gethostname()
    if fqdn is None:
        fqdn = '' if hostname else socket.getfqdn()
    addresses = []
    for family, probe in ((socket.AF_INET, '192.0.2.1'), (socket.AF_INET6, '2001:db8::1')):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((probe, 9))          # connecting a UDP socket sends nothing
                got = s.getsockname()[0]
        except OSError:
            continue
        if family == socket.AF_INET6:
            got = _stable_v6(str(ipaddress.IPv6Address(got.split('%')[0])), _inet6_table(Path(if_inet6)))
        if got:
            addresses.append(got)
    return {'short': name.split('.')[0], 'fqdn': fqdn, 'addresses': addresses}


def label(env: dict, host: dict, operator: str | None = None) -> str:
    """The authority's name as devices show it: the operator's display name when one is set, else the main sign-in name, else the
    short host name. Never a product name."""
    text = ' '.join(str(operator or '').split()) or (env.get('STORAGEFORGE_AUTH_DOMAIN') or '').strip().lower() \
        or (host.get('short') or '').strip() or 'web'
    return text[:MAX_LABEL]


# ── files ───────────────────────────────────────────────────────────
def _write(path: Path, data: bytes, mode: int) -> None:
    """Atomic: a temporary file beside it, then a rename. The mode is set on the open file, whatever the umask."""
    tmp = path.with_name(f'.{path.name}.{uuid.uuid4().hex}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _read(path: Path) -> bytes | None:
    """A plain file's bytes, never through a link (init runs as root over folders the signer can write): None for anything else."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(os.dup(fd), 'rb') as f:
            return f.read()
    finally:
        os.close(fd)


def _folder(path: Path) -> Path:
    """A real folder at path: a link or anything else there is removed first, so nothing is written through it."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISDIR(st.st_mode):
        os.unlink(path)
        st = None
    if st is None:
        path.parent.mkdir(parents=True, exist_ok=True)      # the volume itself, where it is not a mount (tests)
        os.mkdir(path)
    return path


def _cert(pem: bytes | None):
    from cryptography import x509
    try:
        return x509.load_pem_x509_certificate(pem) if pem else None
    except ValueError:
        return None


def read_state(req_dir) -> dict:
    """state.json as the signer last wrote it; {} where there is none (no signer yet, or no volume)."""
    try:
        state = json.loads((Path(req_dir) / 'public' / 'state.json').read_text())
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def read_ca(req_dir) -> bytes | None:
    """The web authority's certificate as the signer published it (public/ca.crt), None while there is none or it is not a certificate."""
    pem = _read(Path(req_dir) / 'public' / 'ca.crt')
    return pem if _cert(pem) is not None else None


def request(req_dir, kind: str, by: str, label: str | None = None) -> str:
    """Leave a request for the signer (the app's side). Returns its id, which state.json's last_request names when it is done."""
    if kind not in KINDS:
        raise ValueError(f'unknown request {kind!r}: one of {", ".join(KINDS)}')
    rid = uuid.uuid4().hex
    body = {'kind': kind, 'by': str(by)[:MAX_BY]}
    if label:
        body['label'] = ' '.join(str(label).split())[:MAX_LABEL]
    # 0644: the signer runs as another user; what is in it is no secret
    _write(Path(req_dir) / 'requests' / f'{rid}.json', json.dumps(body).encode(), 0o644)
    return rid


def _remove(path: Path) -> str | None:
    """Take a done or refused request away, whatever it is: a file, a link, a FIFO, or a folder (put aside under a dot name, which no
    pass reads again, when it is not empty). None when it is gone, else why not: the pass goes on either way."""
    try:
        if path.is_dir() and not path.is_symlink():
            try:
                path.rmdir()
            except OSError:
                path.rename(path.with_name(f'.refused-{uuid.uuid4().hex}'))
        else:
            path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        return f'the request {path.name} could not be removed ({exc.strerror})'
    return None


def _requests(req_dir: Path):
    """(id, path, body or None, why it was refused), oldest first. A file is opened without following a link, and must be a plain
    file of at most 4 KB holding exactly the keys a request has."""
    folder = req_dir / 'requests'
    try:
        found = [p for p in folder.iterdir() if p.name.endswith('.json') and not p.name.startswith('.')]
    except OSError:
        return []
    out = []
    def age(p):
        try:
            return (p.lstat().st_mtime, p.name)
        except OSError:
            return (0.0, p.name)
    for p in sorted(found, key=age):
        rid = p.name[:-5][:64]
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            out.append((rid, p, None, f'it could not be opened ({exc.strerror})'))
            continue
        try:
            st = os.fstat(fd)
            if not (st.st_mode & 0o170000 == 0o100000):
                out.append((rid, p, None, 'it is not a plain file'))
                continue
            data = os.read(fd, MAX_REQUEST + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_REQUEST:
            out.append((rid, p, None, f'it is over {MAX_REQUEST} bytes'))
            continue
        try:
            body = json.loads(data)
        except ValueError:
            out.append((rid, p, None, 'it is not JSON'))
            continue
        if not isinstance(body, dict) or set(body) - {'kind', 'by', 'label'} or body.get('kind') not in KINDS \
                or not isinstance(body.get('by'), str) or len(body['by']) > MAX_BY or not body['by'].isprintable() \
                or not isinstance(body.get('label', ''), str) or len(body.get('label', '')) > 4 * MAX_LABEL:
            out.append((rid, p, None, f'it is not a request ({", ".join(KINDS)}, by whom, and an optional label)'))
            continue
        out.append((rid, p, body, None))
    return out


# ── the signer ──────────────────────────────────────────────────────
class _Signer:
    def __init__(self, webca_dir: Path, tls_dir: Path, req_dir: Path, env: dict, host: dict, now):
        self.webca_dir, self.tls_dir, self.req_dir, self.env, self.host, self.now = webca_dir, tls_dir, req_dir, env, host, now
        self.dns, self.ips = server_names(env, host)
        self.log: list[str] = []

    # the files
    @property
    def ca(self) -> bytes | None:
        return _read(self.webca_dir / 'ca.crt') if _read(self.webca_dir / 'ca.key') else None

    @property
    def leaf(self) -> bytes | None:
        return _read(self.tls_dir / 'tls_cert') if _read(self.tls_dir / 'tls_key') else None

    def ours(self) -> bool:
        """The certificate served is one this authority signed (then the signer looks after it; else it is the operator's)."""
        ca, leaf = self.ca, self.leaf
        if not (ca and _cert(leaf)):
            return False
        return webca.is_authority_signed(leaf, ca)

    def missing(self, ca: bytes) -> list[str]:
        return webca.uncovered(ca, self.dns, self.ips)

    def make_authority(self, name: str | None) -> None:
        if not self.dns and not self.ips:
            raise RuntimeError('this server goes by no name or address an authority could vouch for')
        ca, key = webca.make_authority(self.dns, self.ips, label(self.env, self.host, name))
        _write(self.webca_dir / 'ca.key', key, 0o600)
        _write(self.webca_dir / 'ca.crt', ca, 0o644)
        self.log.append(f'a new web authority, SHA-256 {webca.fingerprint(ca)}, for: {", ".join(self.dns + self.ips)}')

    def issue(self) -> None:
        """A certificate from the authority for every name of the server it covers. The key is written before the certificate: the
        proxy reloads when the certificate changes."""
        ca, key = self.ca, _read(self.webca_dir / 'ca.key')
        missing = self.missing(ca)
        dns = [n for n in self.dns if n not in missing]
        ips = [a for a in self.ips if a not in missing]
        if not dns and not ips:
            raise RuntimeError('the authority covers none of the names this server goes by now: make a new authority')
        cert, leaf_key = webca.sign_leaf(ca, key, dns, ips)
        _write(self.tls_dir / 'tls_key', leaf_key, 0o600)
        _write(self.tls_dir / 'tls_cert', cert, 0o644)
        self.log.append(f'the web certificate was issued, SHA-256 {webca.fingerprint(cert)}, for: {", ".join(dns + ips)}')

    def apply(self, kind: str, name: str | None) -> None:
        if kind == 'reissue':
            if not self.ours():
                raise RuntimeError('the certificate served is not one the authority signed: switch to an authority first')
            self.issue()
        elif kind == 'switch':
            if self.ours():
                return
            if self.ca is None or set(self.missing(self.ca)) >= set(self.dns + self.ips):
                self.make_authority(name)
            self.issue()
        else:
            self.make_authority(name)
            self.issue()

    def keep(self) -> None:
        """What a run does unasked: a certificate where there is none, a reissue near the end or for a covered name it lacks."""
        if self.leaf is None:
            if self.ca is not None:
                try:
                    self.issue()
                    return
                except (RuntimeError, webca.NotCovered):
                    pass
            self.make_authority(None)       # the proxy cannot start without one
            self.issue()
        elif self.ours():
            missing = self.missing(self.ca)
            dns = [n for n in self.dns if n not in missing]
            ips = [a for a in self.ips if a not in missing]
            if (dns or ips) and webca.needs_reissue(self.leaf, dns, ips, now=self.now):
                self.issue()

    def state(self, last: dict | None, error: str | None) -> dict:
        from cryptography import x509
        leaf, ours = self.leaf, self.ours()
        cert = _cert(leaf)
        names: list[str] = []
        addresses: list[str] = []
        if cert is not None:
            try:
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                names = list(san.get_values_for_type(x509.DNSName))
                addresses = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
            except x509.ExtensionNotFound:
                pass
        elif leaf is not None and error is None:
            error = 'the certificate served could not be read: it is kept as it is'
        if ours:
            uncovered = self.missing(self.ca)
        else:
            have = {n.lower() for n in names} | set(addresses)
            uncovered = [n for n in self.dns + self.ips if cert is not None and n not in have]
        if error is None and last and not last.get('ok'):
            error = last.get('error')
        return {'mode': 'authority' if ours else 'self-signed',
                'ca_fingerprint': webca.fingerprint(self.ca) if ours else None,
                'leaf_fingerprint': webca.fingerprint(leaf) if cert is not None else None,
                'names': names, 'addresses': addresses, 'uncovered': uncovered,
                'leaf_not_after': cert.not_valid_after_utc.isoformat() if cert is not None else None,
                'updated': _now().isoformat(), 'error': error, 'last_request': last}


def _load_host(webca_dir: Path) -> dict | None:
    try:
        host = json.loads(_read(webca_dir / 'host.json') or b'')
    except (OSError, ValueError):
        return None
    return host if isinstance(host, dict) else None


def run_once(webca_dir, tls_dir, req_dir, env: dict, now=None, host: dict | None = None, log=None) -> dict:
    """One pass: the requests waiting, oldest first, then what is due unasked. Writes and returns the new state. log(line) gets what
    changed. One pass at a time: a deploy's init runs while the signer from before it still does."""
    webca_dir = Path(webca_dir)
    webca_dir.mkdir(parents=True, exist_ok=True)
    fd = os.open(webca_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return _run_once(webca_dir, Path(tls_dir), Path(req_dir), env, now, host, log)
    finally:
        os.close(fd)


def _run_once(webca_dir: Path, tls_dir: Path, req_dir: Path, env: dict, now, host: dict | None, log) -> dict:
    _folder(req_dir / 'requests')
    host = host or _load_host(webca_dir) or host_info()
    s = _Signer(webca_dir, tls_dir, req_dir, env, host, now or _now())
    last = read_state(req_dir).get('last_request')
    for rid, path, body, refused in _requests(req_dir):
        done = {'id': rid, 'kind': body['kind'] if body else None, 'by': body['by'] if body else None,
                'ok': refused is None, 'error': None, 'at': _now().isoformat()}
        if refused:
            done['error'] = f'the request {path.name} was refused: {refused}'
        else:
            try:
                s.apply(body['kind'], body.get('label'))
            except (RuntimeError, ValueError, OSError, webca.NotCovered) as exc:
                done.update(ok=False, error=f'{body["kind"]} failed: {exc}')
        s.log.append(f'request {done["kind"] or "?"} by {done["by"] or "?"}: ' + ('done' if done['ok'] else done['error']))
        last = done
        gone = _remove(path)
        if gone:
            s.log.append(gone)
            last = {**last, 'ok': False, 'error': (last['error'] + '; ' if last['error'] else '') + gone}
    error = None
    try:
        s.keep()
    except (RuntimeError, ValueError, OSError, webca.NotCovered) as exc:
        error = f'the certificate could not be issued: {exc}'
        s.log.append(error)
    state = s.state(last, error)
    public = req_dir / 'public'
    _folder(public)
    if state['mode'] == 'authority':
        if _read(public / 'ca.crt') != s.ca:
            _write(public / 'ca.crt', s.ca, 0o644)
    else:
        (public / 'ca.crt').unlink(missing_ok=True)
    _write(public / 'state.json', json.dumps(state, indent=1).encode(), 0o644)
    for line in s.log:
        (log or (lambda _l: None))(line)
    return state


def init(webca_dir, tls_dir, req_dir, env: dict, host: dict | None = None, log=None) -> dict:
    """At deploy, on the host's network: remember the host's names for the signer, then a first run."""
    webca_dir = Path(webca_dir)
    host = host or host_info()
    webca_dir.mkdir(parents=True, exist_ok=True)
    _folder(Path(req_dir) / 'requests')
    _write(webca_dir / 'host.json', json.dumps(host).encode(), 0o644)
    return run_once(webca_dir, tls_dir, req_dir, env, host=host, log=log)


def loop(webca_dir, tls_dir, req_dir, env: dict, interval: int = INTERVAL, poll: int = POLL) -> None:
    """The tls-signer service: a run every interval seconds, and as soon as a request is waiting."""
    def say(line):
        print(f'tls-signer: {line}', file=sys.stderr, flush=True)
    folder = Path(req_dir) / 'requests'
    seen: tuple = ()
    last = float('-inf')
    while True:
        try:
            waiting = any(p.name.endswith('.json') and not p.name.startswith('.') for p in folder.iterdir())
        except OSError:
            waiting = False
        if waiting or time.monotonic() - last >= interval:
            try:
                state = run_once(webca_dir, tls_dir, req_dir, env, log=say)
                now = (tuple(state['uncovered']), state['error'])
                if now != seen:
                    for n in state['uncovered']:
                        say(warn_uncovered(state, n))
                    if state['error']:
                        say(f'warning: {state["error"]}')
                    seen = now
            except Exception as exc:        # the service keeps running: the next pass may do better
                say(f'error: {exc}')
            last = time.monotonic()
        time.sleep(poll)


def warn_uncovered(state: dict, name: str) -> str:
    if state.get('mode') == 'authority':
        return (f'warning: the web authority does not cover {name}, so browsers warn about it there. Devices must install a new '
                f'authority for it: Make a new authority in Setup (docs/operations.md, Certificates)')
    return (f'warning: tls_cert does not name {name}, so browsers warn about it there. Switch to an authority in Setup, which '
            f'names every one (docs/operations.md, Certificates)')
