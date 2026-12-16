"""The connection to the edge controller (SF Edge phase 7): how this controller manages the edge controller it deployed or adopted.

One edge controller per main controller. What holds for it:

    the key          this controller is an admin client of the edge controller (storageforge_edge/admin.py), trusted by its hybrid
                     public key (both halves, ML-DSA-87 with a classical half beside it, as the edge's nodes sign). The two seeds are a
                     row of the vault (KEY_SECRET), released only for this connection (platform edge:controller). No bearer token crosses
                     the network and nothing a person types is kept: every request is signed, names the edge controller's fingerprint,
                     carries the time and a fresh nonce.
    the certificate  pinned by its SHA-256: the edge-controller step reads it on the host it installed (deployed), or a person compares
                     it with `tls show` on the edge controller before adopting it (adopted). A changed certificate gets nothing; it is a
                     security alert until a person accepts the new one (adopt again).
    what it asks     status (nodes, alerts, resources with their exposure, sites, devices, the edge's crypto inventory), an encrypted backup
                     every night, and plans of the few kinds a deploy needs (edge-enrol, edge-configure in steps_edgectl.py). Every change
                     of what the edge serves is made on the edge controller's own page.
    the way in       the address in the record (url) when this controller reaches the edge controller's host: its LAN address, as a
                     deploy publishes the page there and never on the internet unless a person said so. When it cannot (an exit on the
                     internet, this controller at home), its host is a WireGuard device of that exit's client network (admin_url, set
                     by the edge-admin-device step): its requests go to the exit's client address, and over the edge network to the
                     page's proxy, still signed and still checked against the pinned certificate. The key pair and preshared key of that
                     device are this controller's, in the vault (WG_KEY_SECRET, WG_PSK_SECRET), released to its own host's
                     edge-admin-link step and the preshared key to the edge controller's host's edge-admin-device step only.
    the backup       every night, with a passphrase of the vault (PASS_SECRET) sent in the signed request: age's scrypt format, which the edge's restore
                     opens. Kept in the main backups' folder under edge/, the newest KEEP. Removing the edge
                     keeps them.

Nothing here names a product in what a person reads: the edge controller is "the edge controller". The status is cached in settings
(STATUS_KEY), so the views, alerts, exposure and the crypto inventory read it without a request.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import alerts

SETTING = 'edge.connection'
STATUS_KEY = 'edge.status'
BACKUP_KEY = 'edge.backup'
KEY_SECRET = 'edge-admin-key'
PASS_SECRET = 'edge-backup-passphrase'
WG_KEY_SECRET = 'edge-admin-wg-key'
WG_PSK_SECRET = 'edge-admin-wg-psk'
WG_SETTING = 'edge.admin_wg'
ADMIN_SECRET = 'edge-first-admin'           # the first admin's password, for the edge-controller step on its host only, until the user exists
FIRST_ADMIN_KEY = 'edge.first_admin'         # {name, at}: the edge-controller step said the first admin exists (its marker line)
SETUP_KEY = 'edge.setup'                     # the plans the wizard saved last, in order, and the checklist items a person ticked
CHECK_KEY = 'edge.setup_check'               # the last check of the first resource, made from this controller
DEVICE_SETTING = 'edge.admin_device'
DEVICE_STEP, LINK_STEP = 'edge-admin-device', 'edge-admin-link'
PLATFORM = 'edge:controller'
CLIENT = 'main'
TIMEOUT = 20
BACKUP_TIMEOUT = 600
KEEP = 14
MAX_ANSWER = 400 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{64}')
FP = re.compile(r'[0-9a-f]{64}')
URL = re.compile(r'https://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?|https://\[[0-9A-Fa-f:.]{2,45}\](:[0-9]{1,5})?')
UNPULLED = 3600                    # a node that has not pulled for an hour is reported (the edge's own node-silent alert is sooner)
UNMATCHED_DAYS = 30
STALE = 2 * 86400                  # a status older than this, or a backup older than this, is a finding


class EdgeConnError(RuntimeError):
    """Refused or failed, with a message for a person. Never holds a key, a token or a passphrase."""

    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


class CertificateChanged(EdgeConnError):
    def __init__(self, message: str, offered: str):
        super().__init__(message, 409)
        self.offered = offered


# ── the record ───────────────────────────────────────────────────────
def get(conn) -> dict | None:
    row = alerts.get_setting(conn, SETTING)
    return row if isinstance(row, dict) and row.get('url') else None


def _save(conn, row: dict, actor: str) -> None:
    alerts.set_setting(conn, SETTING, row, actor)


def normalize_sha(text: str) -> str:
    v = re.sub(r'[\s:]', '', str(text or '')).lower()
    if v.startswith('sha-256') or v.startswith('sha256'):
        v = v.split('256', 1)[1]
    if not SHA.fullmatch(v):
        raise EdgeConnError('the certificate\'s SHA-256 is 64 hex digits (colons allowed), as `tls show` on the edge controller prints it', 400)
    return v


def check_url(url: str) -> str:
    url = str(url or '').strip().rstrip('/')
    if not URL.fullmatch(url):
        raise EdgeConnError('the edge controller is https://address:port, as its nodes reach it, such as https://edge.example.net:8470', 400)
    return url


def public_row(row: dict | None) -> dict | None:
    """What a person may see of the record: nothing in it is secret, but the controller's public key is long and of no use on a page."""
    if not row:
        return None
    return {k: row.get(k) for k in ('url', 'controller', 'tls_sha256', 'how', 'client', 'host', 'pinned_at', 'pinned_by', 'nodes_hosts',
                                     'cert_offered', 'admin_url', 'admin_via')}


# ── the key, in the vault ────────────────────────────────────────────
def _vault(db, conn):
    from .vault import Vault
    return Vault(db, conn).unlock()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')


def ensure_key(db, conn) -> dict:
    """This controller's public key as an admin client, made (and put in the vault) the first time. Its public half is kept in the
    record's settings too, so a plan can name it without opening the vault."""
    from storageforge_edge import keys
    from . import pqsign
    with _vault(db, conn) as v:
        try:
            cred = v.credential(KEY_SECRET, platform=PLATFORM)
        except Exception:
            cred = None
        if cred and cred.get('password'):
            key = _key_of(cred['password'])
            cred.clear()
        else:
            first, second = bytearray(os.urandom(32)), bytearray(os.urandom(pqsign.SEED_LEN))
            try:
                key = keys.HybridKey.from_seeds(bytes(first), bytes(second))
                v.store_credential(KEY_SECRET, 'edge-admin', f'{_b64(first)} {_b64(second)}', policy={'platforms': [PLATFORM]},
                                   made={'origin': 'generated'})
            finally:
                first[:] = bytes(len(first))
                second[:] = bytes(len(second))
    alerts.set_setting(conn, 'edge.admin_public', key.public, 'system')
    return key.public


def _key_of(text: str):
    from storageforge_edge import keys
    words = str(text).split(' ')
    if len(words) != 2:
        raise EdgeConnError('the vault\'s edge admin key is not one this controller wrote')
    first, second = bytearray(base64.b64decode(words[0])), bytearray(base64.b64decode(words[1]))
    try:
        return keys.HybridKey.from_seeds(bytes(first), bytes(second))
    finally:
        first[:] = bytes(len(first))
        second[:] = bytes(len(second))


def admin_public(conn) -> dict | None:
    v = alerts.get_setting(conn, 'edge.admin_public')
    return v if isinstance(v, dict) else None


def admin_public_text(public: dict) -> str:
    """The public key as the edge-controller step hands it to `admin trust --key-file -`: base64 of its JSON, one word."""
    return _b64(json.dumps(public, sort_keys=True, separators=(',', ':')).encode())


def ensure_wg(db, conn, main_host: str, ctl_host: str) -> str:
    """The WireGuard public key of this controller's host as a device of the edge (its way in over the edge network), made with its
    preshared key into the vault the first time, or again when the hosts change. Returns the public key, which a plan names."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    have = alerts.get_setting(conn, WG_SETTING)
    have = have if isinstance(have, dict) else {}
    with _vault(db, conn) as v:
        names = {c['name'] for c in v.list_credentials()}
        if have.get('public') and (have.get('main_host'), have.get('ctl_host')) == (main_host, ctl_host) and {WG_KEY_SECRET, WG_PSK_SECRET} <= names:
            return have['public']
        k = X25519PrivateKey.generate()
        private = _b64(k.private_bytes_raw())
        public = _b64(k.public_key().public_bytes_raw())
        now = int(time.time())
        try:
            v.store_credential(WG_KEY_SECRET, 'wireguard', private, policy={'hosts': [main_host], 'steps': [LINK_STEP]},
                               made={'origin': 'generated', 'created_at': now})
            v.store_credential(WG_PSK_SECRET, 'wireguard', _b64(os.urandom(32)),
                               policy={'hosts': sorted({main_host, ctl_host}), 'steps': [DEVICE_STEP, LINK_STEP]},
                               made={'origin': 'generated', 'created_at': now})
        finally:
            private = None
    alerts.set_setting(conn, WG_SETTING, {'public': public, 'main_host': main_host, 'ctl_host': ctl_host}, 'system')
    return public


def device(conn) -> dict | None:
    """What the edge-admin-device step read back: this controller's host as a device of an exit (nothing secret)."""
    v = alerts.get_setting(conn, DEVICE_SETTING)
    return v if isinstance(v, dict) and v.get('address') else None


def device_made(conn, got: dict, actor: str) -> dict:
    """The edge-admin-device step's line: kept, and the record's way in set to the exit's client address."""
    import ipaddress
    for k in ('address', 'exit_address'):
        ipaddress.ip_address(got[k])
    rec = {k: str(got[k]) for k in ('client', 'exit', 'address', 'exit_address', 'port', 'endpoint', 'exit_public')}
    alerts.set_setting(conn, DEVICE_SETTING, rec, actor)
    row = get(conn)
    if row:
        row['admin_url'] = f'https://{rec["exit_address"]}:{int(rec["port"])}'
        row['admin_via'] = rec['exit']
        _save(conn, row, actor)
    return rec


def way_in(row: dict) -> str:
    """The address this controller sends its requests to: over the edge network when its host is a device of an exit, else url."""
    return row.get('admin_url') or row['url']


def _signing_key(db, conn):
    with _vault(db, conn) as v:
        cred = v.credential(KEY_SECRET, platform=PLATFORM)
    try:
        return _key_of(cred['password'])
    finally:
        cred.clear()


def _passphrase(db, conn) -> str:
    with _vault(db, conn) as v:
        try:
            cred = v.credential(PASS_SECRET, platform=PLATFORM)
            value = cred['password']
            cred.clear()
            return value
        except Exception:
            value = secrets.token_urlsafe(36)
            v.store_credential(PASS_SECRET, 'edge-backup', value, policy={'platforms': [PLATFORM]}, made={'origin': 'generated', 'length': len(value)})
            return value


# ── the transport: TLS, the certificate checked by its pin before anything is sent ──
def _split(url: str) -> tuple[str, int]:
    u = urlsplit(url)
    return (u.hostname or ''), (u.port or 443)


def _context() -> ssl.SSLContext:
    from . import apiconn
    return apiconn._context()          # the hybrid groups offered first; the certificate is checked by its pin, below


def https_send(row: dict, path: str, payload: dict, timeout: float = TIMEOUT) -> tuple[int, dict, dict]:
    """(status, answer, what the handshake took). The certificate the edge controller presents must be the pinned one, or nothing is sent."""
    url = way_in(row)
    host, port = _split(url)
    c = http.client.HTTPSConnection(host.strip('[]'), port, timeout=timeout, context=_context())
    try:
        try:
            c.connect()
            der = c.sock.getpeercert(binary_form=True) or b''
            seen = {'protocol': c.sock.version(), 'group': _group(c.sock)}
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise EdgeConnError(f'the edge controller at {url} did not answer: {type(exc).__name__}') from None
        got = hashlib.sha256(der).hexdigest()
        if got != row.get('tls_sha256'):
            raise CertificateChanged(f'the edge controller at {url} presented another certificate ({got}) than the one accepted '
                                     f'({row.get("tls_sha256")}): nothing was sent', got)
        body = json.dumps(payload).encode()
        try:
            c.request('POST', path, body=body, headers={'Content-Type': 'application/json', 'Content-Length': str(len(body))})
            resp = c.getresponse()
            raw = resp.read(MAX_ANSWER + 1)
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise EdgeConnError(f'the edge controller at {url} did not answer: {type(exc).__name__}') from None
        if len(raw) > MAX_ANSWER:
            raise EdgeConnError('the edge controller\'s answer is too large')
        try:
            answer = json.loads(raw or b'{}')
        except ValueError:
            answer = {}
        return resp.status, answer if isinstance(answer, dict) else {}, seen
    finally:
        c.close()


def _group(sock) -> str | None:
    from . import pqtls
    named = getattr(sock, 'group', None)
    try:
        return pqtls.group_name(named()) if callable(named) else None
    except Exception:
        return None


SEND = None          # tests put a function of (row, path, payload, timeout) here that answers as https_send does


def _send(row, path, payload, timeout=TIMEOUT):
    return (SEND or https_send)(row, path, payload, timeout)


def offered(url: str) -> str:
    """The SHA-256 of the certificate the edge controller presents now, with nothing sent but the handshake."""
    from . import apiconn
    try:
        return re.sub(':', '', apiconn.offered(url)['sha256']).lower()
    except apiconn.ApiError as exc:
        raise EdgeConnError(str(exc)) from None


# ── pinning: by a deploy, or by adoption ─────────────────────────────
def pin_deployed(conn, url: str, controller: str, tls_sha256: str, actor: str, host: str | None = None, direct: bool = False) -> dict:
    """What the edge-controller step read on the host it installed: the address this controller reaches it at, its fingerprint and its
    certificate. direct: the deploy reaches it at that address, not over the edge network (a way in over it is dropped)."""
    if not FP.fullmatch(controller or ''):
        raise EdgeConnError('the edge controller\'s fingerprint is 64 hex digits', 400)
    row = get(conn) or {}
    row.update({'url': check_url(url), 'controller': controller, 'tls_sha256': normalize_sha(tls_sha256), 'how': 'deployed', 'client': CLIENT,
                'host': host, 'pinned_at': int(time.time()), 'pinned_by': actor, 'cert_offered': None})
    if direct:
        row.pop('admin_url', None)
        row.pop('admin_via', None)
    elif device(conn) and not row.get('admin_url'):          # the device was read back first: its way in holds
        d = device(conn)
        row.update(admin_url=f'https://{d["exit_address"]}:{int(d["port"])}', admin_via=d['exit'])
    row.setdefault('nodes_hosts', {})
    _save(conn, row, actor)
    return row


def adopt(db, conn, url: str, token_text: str, tls_sha256: str, actor: str, seen: str | None = None) -> dict:
    """Adopt an edge controller installed without this one: redeem its one-time admin token (sfa1.<secret>.<fingerprint>) with this
    controller's key, after a person compared the certificate's SHA-256 with the edge controller's own (`tls show`). Nothing is
    reinstalled and no node enrols again: the nodes are matched to the hosts the index knows by name."""
    from storageforge_edge import admin, keys
    url = check_url(url)
    want = normalize_sha(tls_sha256)
    try:
        secret, fp = admin.parse_token(token_text)
    except admin.AdminError as exc:
        raise EdgeConnError(exc.message, 400) from None
    now_sha = seen or offered(url)
    if now_sha != want:
        raise EdgeConnError(f'{url} now presents a different certificate than the one you compared: nothing was sent', 409)
    public = ensure_key(db, conn)
    key = _signing_key(db, conn)
    proof = key.sign(admin.NS_ADMIN, admin.adopt_proof(public, fp))
    row = {'url': url, 'tls_sha256': want}
    status, answer, _ = _send(row, '/api/v1/admin/adopt', {'token': secret, 'sign_public': public, 'proof': proof})
    if status != 200:
        raise EdgeConnError(f'the edge controller refused: {answer.get("error") or status}', 409 if status < 500 else 502)
    if answer.get('controller') != fp:
        raise EdgeConnError('the edge controller that answered is not the one the token names: nothing was pinned', 409)
    try:
        if keys.fingerprint(answer.get('controller_public')) != fp:
            raise EdgeConnError('the edge controller\'s key does not match its fingerprint: nothing was pinned', 409)
    except keys.EdgeSignError:
        raise EdgeConnError('the edge controller sent no usable key: nothing was pinned', 409) from None
    row = {'url': url, 'controller': fp, 'tls_sha256': want, 'how': 'adopted', 'client': answer.get('client') or CLIENT, 'host': None,
           'pinned_at': int(time.time()), 'pinned_by': actor, 'nodes_hosts': {}, 'cert_offered': None}
    _save(conn, row, actor)
    try:
        refresh(db, conn)
    except EdgeConnError:
        pass                       # adopted; the status is read again at the next refresh
    match_hosts(conn, actor)
    return get(conn)


def accept_certificate(conn, tls_sha256: str, actor: str, seen: str | None = None) -> dict:
    """A person compared the new certificate with the edge controller's own and accepts it."""
    row = get(conn)
    if not row:
        raise EdgeConnError('no edge controller is connected', 404)
    want = normalize_sha(tls_sha256)
    if (seen or offered(way_in(row))) != want:
        raise EdgeConnError(f'{way_in(row)} now presents a different certificate than the one you compared: nothing was pinned')
    row.update({'tls_sha256': want, 'cert_offered': None, 'pinned_at': int(time.time()), 'pinned_by': actor})
    _save(conn, row, actor)
    return row


def match_hosts(conn, actor: str) -> dict:
    """Each node of the edge's status to the index host of the same name (or none). Kept in the record; nothing is scanned or changed."""
    from .moves import find_host, hosts
    row = get(conn)
    st = cached(conn) or {}
    if not row:
        return {}
    hs = hosts(conn)
    found = {}
    for n in (st.get('data') or {}).get('nodes') or []:
        h = find_host(hs, n.get('name') or '')
        found[n['name']] = h['name'] if h else (row.get('nodes_hosts') or {}).get(n['name'])
    row['nodes_hosts'] = {**(row.get('nodes_hosts') or {}), **found}
    _save(conn, row, actor)
    return row['nodes_hosts']


def forget(conn, actor: str) -> bool:
    """After a removal: the record, the cached status, the device this controller was on an exit and the setup checklist go, with a
    first admin's password not used yet; the backups and the vault's keys stay (a later deploy reuses them)."""
    had = get(conn) is not None
    for k in (SETTING, STATUS_KEY, DEVICE_SETTING, SETUP_KEY, FIRST_ADMIN_KEY, CHECK_KEY):
        conn.execute('DELETE FROM settings WHERE key = :k', {'k': k})
    conn.execute('DELETE FROM device_credentials WHERE name = :n', {'n': ADMIN_SECRET})
    return had


def has_secret(conn, name: str) -> bool:
    """Whether the vault holds a secret of that name (its row only: nothing is opened)."""
    return bool(conn.scalar('SELECT COUNT(*) FROM device_credentials WHERE name = :n', {'n': name}))


# ── signed requests ──────────────────────────────────────────────────
def request(db, conn, purpose: str, args: dict | None = None, timeout: float = TIMEOUT) -> dict:
    from storageforge_edge import admin
    row = get(conn)
    if not row:
        raise EdgeConnError('no edge controller is connected: set one up or adopt one first', 404)
    if not row.get('controller'):
        raise EdgeConnError('the edge controller\'s fingerprint is not known yet: its deploy has not run', 409)
    key = _signing_key(db, conn)
    env = admin.sign_request(key, row.get('client') or CLIENT, row['controller'], purpose, args or {})
    try:
        status, answer, seen = _send(row, '/api/v1/admin', env, timeout)
    except CertificateChanged as exc:
        row['cert_offered'] = exc.offered
        _save(conn, row, 'system')
        raise
    if status != 200:
        raise EdgeConnError(f'the edge controller refused: {answer.get("error") or status}', 409 if status < 500 else 502)
    if seen:
        answer['_tls'] = seen
    return answer


def plan(db, conn, kind: str, params: dict) -> dict:
    """A plan of one of the kinds the edge lets an admin client make, made and applied there at once: {'plan', 'shown_once'}."""
    return request(db, conn, 'plan', {'kind': kind, 'params': params})


def refresh(db, conn) -> dict:
    """The edge's status, read now and cached. A failure is cached too, with the last good status kept beside it."""
    old = cached(conn) or {}
    try:
        data = request(db, conn, 'status')
    except EdgeConnError as exc:
        alerts.set_setting(conn, STATUS_KEY, {**old, 'ok': False, 'error': str(exc)[:300], 'tried_at': int(time.time())}, 'system')
        raise
    tls_seen = data.pop('_tls', None)
    alerts.set_setting(conn, STATUS_KEY, {'ok': True, 'error': '', 'at': int(time.time()), 'tried_at': int(time.time()), 'tls': tls_seen, 'data': data},
                       'system')
    return data


def cached(conn) -> dict | None:
    v = alerts.get_setting(conn, STATUS_KEY)
    return v if isinstance(v, dict) else None


# ── the nightly backup ───────────────────────────────────────────────
def backup_folder() -> Path:
    from . import backup
    d = backup.backup_dir() / 'edge'
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def pull_backup(db, conn, keep: int = KEEP) -> dict:
    """The edge controller's encrypted backup, made there now and kept here beside the main backups. The newest keep stay."""
    pw = _passphrase(db, conn)
    try:
        got = request(db, conn, 'backup', {'passphrase': pw}, timeout=BACKUP_TIMEOUT)
    finally:
        pw = None
    try:
        data = base64.b64decode(got.get('file') or '', validate=True)
    except ValueError:
        raise EdgeConnError('the edge controller\'s backup did not come whole') from None
    if hashlib.sha256(data).hexdigest() != got.get('sha256') or len(data) != got.get('size') or not data.startswith(b'age-encryption.org/v1'):
        raise EdgeConnError('the edge controller\'s backup did not come whole: its checksum differs')
    folder = backup_folder()
    name = time.strftime('edge-%Y%m%d-%H%M%S.age', time.gmtime())
    path = folder / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    files = sorted(folder.glob('edge-*.age'))
    for old in files[:-keep] if keep > 0 else []:
        old.unlink(missing_ok=True)
    rec = {'at': int(time.time()), 'path': str(path), 'size': len(data), 'sha256': got['sha256'], 'ok': True, 'error': '',
           'encryption': got.get('encryption'), 'created_at': (got.get('manifest') or {}).get('created_at')}
    alerts.set_setting(conn, BACKUP_KEY, rec, 'system')
    return rec


def backups() -> list[dict]:
    try:
        folder = backup_folder()
    except OSError:
        return []
    return [{'name': p.name, 'size': p.stat().st_size, 'at': int(p.stat().st_mtime)} for p in sorted(folder.glob('edge-*.age'), reverse=True)]


def nightly(db, conn) -> dict:
    """The nightly run: the backup, then the status. Each failure is recorded and alerted, never raised."""
    if not get(conn):
        return {}
    out = {}
    try:
        out['backup'] = pull_backup(db, conn)
    except Exception as exc:          # noqa: BLE001  (a failed backup must not stop the main nightly)
        last = alerts.get_setting(conn, BACKUP_KEY) or {}
        alerts.set_setting(conn, BACKUP_KEY, {**(last if isinstance(last, dict) else {}), 'ok': False, 'error': str(exc)[:300],
                                              'tried_at': int(time.time())}, 'system')
        out['backup_error'] = str(exc)[:300]
    try:
        refresh(db, conn)
        out['status'] = 'ok'
    except Exception as exc:          # noqa: BLE001
        out['status_error'] = str(exc)[:300]
    return out


# ── what the main controller's views read, from the cache ────────────
def view(conn) -> dict:
    st = cached(conn) or {}
    data = st.get('data') or {}
    return {'connection': public_row(get(conn)), 'status': {'ok': st.get('ok'), 'error': st.get('error'), 'at': st.get('at'), 'tried_at': st.get('tried_at')},
            'nodes': data.get('nodes') or [], 'alerts': data.get('alerts') or [], 'resources': data.get('resources') or [],
            'sites': data.get('sites') or [], 'devices': data.get('devices') or 0, 'version': data.get('version'),
            'network': data.get('network'), 'last_backup': alerts.get_setting(conn, BACKUP_KEY) or None, 'backups': backups()[:KEEP],
            'findings': findings(conn)}


def findings(conn, now: int | None = None) -> list[dict]:
    """[{code, level, ref, title, text}] of what the edge reports, in this controller's severity terms (crit, warn, info)."""
    now = int(now if now is not None else time.time())
    st = cached(conn) or {}
    data = st.get('data') or {}
    out = []

    def add(code, level, ref, title, text):
        out.append({'code': code, 'level': level, 'ref': ref, 'title': title, 'text': text})
    for r in data.get('resources') or []:
        if r.get('public') and not r.get('sign_in'):
            add('edge-public', 'warn', r['name'], f'{r.get("domain") or r["name"]} is open to everyone on the internet',
                'An access rule allows any address without a sign-in. If that is meant, say so in the rule\'s note; otherwise narrow the rule or '
                'require a sign-in, on the edge controller\'s page.')
        paths = [p for x in r.get('allow_no_login') or [] for p in x.get('paths') or []]
        if len(paths) > 1:
            add('edge-no-login-paths', 'warn', r['name'], f'{r.get("domain") or r["name"]} lets {len(paths)} paths through without a sign-in',
                'Paths: ' + ', '.join(paths[:8]) + ('…' if len(paths) > 8 else '') + '. Keep allow-no-login to the one path that needs it.')
    kinds = {'node-silent': ('edge-node-silent', 'crit'), 'cert-expiring': ('edge-cert', None), 'rule-unmatched': ('edge-rule-unmatched', 'info'),
             'device-unseen': ('edge-device-unseen', 'info'), 'tunnel-down': ('edge-tunnel-down', 'crit'), 'no-login-wide': ('edge-no-login-wide', 'warn'),
             'waf-spike': ('edge-waf-spike', 'warn'), 'egress-drop': ('edge-egress-drop', 'warn'), 'device-egress': ('edge-device-egress', 'warn'),
             'node-public-url': ('edge-node-public-url', 'warn'), 'mgmt-public': ('edge-mgmt-public', 'warn')}
    for a in data.get('alerts') or []:
        code, level = kinds.get(a.get('kind'), ('edge-alert', None))
        lv = level or {'crit': 'crit', 'warn': 'warn'}.get(a.get('level'), 'info')
        add(code, lv, str(a.get('subject') or a.get('kind')), str(a.get('text') or a.get('kind'))[:200],
            'Reported by the edge controller, which has the detail on its Monitoring tab.')
    ctl = (alerts.get_setting(conn, 'edge.deploy') or {}).get('controller') if isinstance(alerts.get_setting(conn, 'edge.deploy'), dict) else None
    if isinstance(ctl, dict) and ctl.get('public_ok') and not any(f['code'] == 'edge-mgmt-public' for f in out):
        add('edge-mgmt-public', 'warn', 'page', 'The edge controller\'s page is on the internet',
            f'It is published on {ctl.get("bind")}, port {ctl.get("port")}, as chosen in the deploy: anyone can reach its sign-in. Publish it '
            'on a LAN address instead, or reach it from a device of an exit (its private name), and run the deploy again.')
    seen_nodes = {f['ref'] for f in out if f['code'] == 'edge-node-silent'}
    for n in data.get('nodes') or []:
        if n['name'] in seen_nodes:
            continue
        last = n.get('last_pull')
        at = data.get('now') or st.get('at') or now
        if not last or at - int(last) > UNPULLED:
            add('edge-node-silent', 'crit', n['name'], f'Edge node {n["name"]} is not pulling its configuration',
                ('It has never pulled.' if not last else f'Its last pull was {int((at - int(last)) / 60)} minutes before the last status.')
                + ' Check its container on its host and that it reaches the edge controller.')
    return out


def problems(conn) -> dict:
    """For alerts._sources: the edge's findings, a connection that fails, a changed certificate (a security alert that cannot be muted)
    and a backup that failed or is old."""
    row = get(conn)
    if not row:
        return {}
    now = int(time.time())
    out = {}
    ref = row.get('host') or 'edge'
    for f in findings(conn, now):
        out[f'{f["code"]}:{f["ref"]}'] = (f['code'], ref, f['title'], f['text'], f['level'])
    if row.get('cert_offered'):
        out['security-edge-cert:controller'] = ('security-edge-cert', ref, 'The edge controller presented a different certificate',
                                                f'now {row["cert_offered"]}, accepted {row["tls_sha256"]}. Nothing is sent to it until a person compares the '
                                                'new one with `tls show` there and accepts it under Edge.', 'crit')
    st = cached(conn) or {}
    if st and not st.get('ok'):
        out['edge-unreachable:controller'] = ('edge-unreachable', ref, 'The edge controller could not be read', str(st.get('error') or ''), 'warn')
    elif st.get('at') and now - int(st['at']) > STALE:
        out['edge-unreachable:controller'] = ('edge-unreachable', ref, 'The edge controller\'s status is old',
                                              'It was last read more than two days ago.', 'warn')
    b = alerts.get_setting(conn, BACKUP_KEY)
    if isinstance(b, dict) and b.get('ok') is False:
        out['edge-backup:controller'] = ('edge-backup', ref, 'The edge controller\'s nightly backup failed', str(b.get('error') or ''), 'warn')
    elif isinstance(b, dict) and b.get('at') and now - int(b['at']) > STALE:
        out['edge-backup:controller'] = ('edge-backup', ref, 'The edge controller\'s newest backup here is old', 'More than two days old.', 'warn')
    return out


def exposure_items(conn) -> list[dict]:
    """The exposure view's rows for what the edge publishes: one per resource, with who reaches it."""
    data = (cached(conn) or {}).get('data') or {}
    hosts_of = (get(conn) or {}).get('nodes_hosts') or {}
    out = []
    for r in data.get('resources') or []:
        no_login = [p for x in r.get('allow_no_login') or [] for p in x.get('paths') or []]
        level = 'any' if r.get('public') and not r.get('sign_in') else 'any-login' if r.get('serves') and r.get('audience', 'public') == 'public' \
            else 'vpn' if r.get('serves') else 'blocked'
        out.append({'kind': 'edge', 'name': r['name'], 'domain': r.get('domain'), 'protocol': r.get('protocol'), 'exit': r.get('exit'),
                    'exit_host': hosts_of.get(r.get('exit')), 'standby': r.get('standby'),
                    'exits': [{'exit': x.get('exit'), 'role': x.get('role'), 'host': hosts_of.get(x.get('exit'))}
                              for x in r.get('exits') or [] if isinstance(x, dict)], 'audience': r.get('audience'),
                    'public': bool(r.get('public')), 'sign_in': bool(r.get('sign_in')), 'allow_no_login': no_login, 'waf': r.get('waf'),
                    'level': level, 'serves': bool(r.get('serves'))})
    return out


def inventory_rows(conn) -> list[dict]:
    """Rows for the crypto inventory: the link to the edge controller itself, then the edge's own inventory as it last reported it."""
    from .cryptoinventory import STATUSES, row
    c = get(conn)
    if not c:
        return []
    st = cached(conn) or {}
    tls_seen = st.get('tls') or {}
    group = tls_seen.get('group')
    hybrid_tls = bool(group) and 'mlkem' in group.lower()
    out = [row('edge-admin-link', 'Edge controller', f'Requests to the edge controller at {way_in(c)}',
               f'ML-DSA-87 with a classical half (both must verify) on every request; TLS {tls_seen.get("protocol") or "?"} with {group or "a group not seen yet"}, '
               'the certificate pinned by its SHA-256', 'hybrid' if hybrid_tls or not group else 'classical-no-pq',
               'Signed requests with a nonce and the time; no bearer token. The nightly backup is age\'s scrypt passphrase format (symmetric).',
               '' if hybrid_tls or not group else 'The edge controller\'s proxy offers the hybrid groups first from OpenSSL 3.5: update its image.')]
    d = device(conn)
    if d and c.get('admin_url'):
        out.append(row('edge-admin-tunnel', 'WireGuard', f'This controller\'s tunnel to exit {d["exit"]}, its way in to the edge controller',
                       'X25519 + a preshared key (WireGuard PSK, 256 bits)', 'hybrid',
                       'The key pair and the preshared key were made here, into the vault; the exit holds the preshared key sealed to its '
                       'ML-KEM-1024 key. Inside it, the requests are signed and the TLS is the edge controller\'s, as above.'))
    for r in ((st.get('data') or {}).get('crypto') or {}).get('rows') or []:
        status = r.get('status') if r.get('status') in STATUSES else 'needs-action'
        out.append(row(f'edge:{r.get("id")}', f'Edge: {r.get("area") or ""}'.rstrip(), str(r.get('item') or '')[:300], str(r.get('mechanism') or '')[:300],
                       status, str(r.get('detail') or '')[:600], str(r.get('action') or '')[:600]))
    return out
