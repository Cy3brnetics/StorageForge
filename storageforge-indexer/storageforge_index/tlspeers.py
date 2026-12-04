"""The controller's own TLS clients, and what each endpoint they reach takes (docs/security.md, "TLS").

StorageForge calls out over TLS in three places: platform API connections (apiconn.py, Proxmox, TrueNAS, XO and the rest), alert
webhooks (alerts.py: ntfy, Gotify, a webhook, PagerDuty, an SMS gateway) and the release check (selfupdate.py). The other end is
someone else's server, so post-quantum cannot be required there: Proxmox VE 8 and TrueNAS on OpenSSL 3.0 have no hybrid group,
and some appliances no TLS 1.3. What the controller does instead:

- it keeps offering the hybrid groups first. OpenSSL 3.5's defaults already do (X25519MLKEM768 first); offer() sets the list
  explicitly where the Python can (ssl.SSLContext.set_groups, Python 3.15), so a library with other defaults does not drop them;
- it records what each connection negotiated: the protocol (SSLSocket.version()) always, the group where the Python names it
  (SSLSocket.group(), Python 3.15; the image's 3.14 and the tests' 3.13 do not);
- where the group is not named, it checks the endpoint with a bounded `openssl s_client -tls1_3 -groups <the hybrids>` handshake:
  when a connection is saved or tested, and from the security loop (tick) once a day for each endpoint in use;
- and the crypto inventory lists each endpoint: hybrid, classical (named, with why), or not checked yet. Nothing falls back in
  silence.

    offer(ctx)                      the hybrid groups first, on a client context
    observe(what, peer, label, address, sock)   one connection's protocol and group, held until flush()
    using(what, peer, label)        for the requests made inside it: what they are, when the client cannot say (the release check)
    flush(conn)                     what observe() held, into tls_peers
    probe(address)                  (True | False | None, note): whether the endpoint takes a hybrid group, None when not known
    check(conn, what, peer, label, address)   probe() and keep the answer
    tick(db)                        flush, then re-check the endpoints due, a few per pass
    listing(conn), forget(conn, peer)
"""
from __future__ import annotations

import contextlib
import re
import shutil
import ssl
import subprocess
import threading
import time

from . import pqtls

HYBRIDS = ('X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768')
# what the clients offer: the hybrids, then the classical groups for a server that has none (recorded as such)
CLIENT_GROUPS = ':'.join(HYBRIDS) + ':X25519:secp384r1:secp256r1'
PROBE_TIMEOUT = 8                   # seconds for one probe, connect and handshake together
RECHECK = 86400                     # an endpoint in use is checked again once a day
FORGET = 30 * 86400                 # an endpoint not used for 30 days is dropped: the inventory lists what is in use
PER_TICK = 2                        # probes per pass of the security loop, which runs every minute
WHAT = ('api-connection', 'webhook', 'self-update')
_ADDRESS = re.compile(r'(?:[A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\]):\d{1,5}')

_lock = threading.Lock()
_seen: dict[str, dict] = {}
_purpose = threading.local()


def offer(ctx: ssl.SSLContext) -> ssl.SSLContext:
    """The hybrid groups first on a client context. A Python that cannot set the list keeps OpenSSL's defaults, which offer them
    first from OpenSSL 3.5; an OpenSSL without them refuses the list, and keeps its own."""
    setter = getattr(ctx, 'set_groups', None)
    if callable(setter):
        try:
            setter(CLIENT_GROUPS)
        except (ssl.SSLError, ValueError):
            pass
    return ctx


def address_of(host: str, port: int) -> str:
    host = str(host or '')
    return f'[{host.strip("[]")}]:{port}' if ':' in host.strip('[]') else f'{host}:{port}'


@contextlib.contextmanager
def using(what: str, peer: str, label: str):
    """Requests made inside this block are recorded as this endpoint (a client shared with another use, as the release check shares
    the alerts' opener)."""
    old = getattr(_purpose, 'now', None)
    _purpose.now = (what, peer, label)
    try:
        yield
    finally:
        _purpose.now = old


def purpose(default_what: str, default_peer: str, default_label: str) -> tuple[str, str, str]:
    return getattr(_purpose, 'now', None) or (default_what, default_peer, default_label)


def observe(what: str, peer: str, label: str, address: str, sock) -> None:
    """One connection's handshake, from its SSLSocket: never raises, since a record must not cost the request."""
    try:
        protocol = sock.version() if hasattr(sock, 'version') else None
        named = getattr(sock, 'group', None)
        group = pqtls.group_name(named()) if callable(named) else None
    except Exception:
        return
    with _lock:
        _seen[peer] = {'peer': peer, 'what': what, 'label': str(label)[:200], 'address': str(address)[:260], 'protocol': protocol,
                       'group': group, 'at': int(time.time())}


def _hybrid_of(protocol: str | None, group: str | None) -> int | None:
    """1 or 0 when the connection itself says, None when it does not (TLS 1.3 with the group not named)."""
    if group:
        return 1 if pqtls.kind_of(group) == 'post-quantum' else 0
    if protocol and protocol != 'TLSv1.3':
        return 0                    # TLS 1.2 and older carry no hybrid group
    return None


def _upsert(conn, peer: str, what: str, label: str, address: str, **cols) -> None:
    old = conn.one('SELECT peer FROM tls_peers WHERE peer = :p', {'p': peer})
    fields = {'what': what, 'label': label, 'address': address, **cols}
    if old:
        conn.execute('UPDATE tls_peers SET ' + ', '.join(f'{k} = :{k}' for k in fields) + ' WHERE peer = :peer', {**fields, 'peer': peer})
    else:
        conn.execute(f'INSERT INTO tls_peers (peer, {", ".join(fields)}) VALUES (:peer, {", ".join(":" + k for k in fields)})', {**fields, 'peer': peer})


def flush(conn) -> int:
    """What observe() held, into tls_peers. A connection that says what it took overrides an earlier probe; one that does not keeps it."""
    with _lock:
        held = list(_seen.values())
        _seen.clear()
    for s in held:
        hybrid = _hybrid_of(s['protocol'], s['group'])
        extra = {'hybrid': hybrid, 'checked_at': s['at'], 'note': None} if hybrid is not None else {}
        _upsert(conn, s['peer'], s['what'], s['label'], s['address'], protocol=s['protocol'], tls_group=s['group'], seen_at=s['at'], **extra)
    return len(held)


def probe(address: str, timeout: float = PROBE_TIMEOUT) -> tuple[bool | None, str]:
    """Whether the endpoint finishes a TLS 1.3 handshake offering the hybrid groups alone: (True, group), (False, why), or
    (None, why) when it could not be told (unreachable, no openssl). Bounded: it never waits longer than timeout."""
    if not _ADDRESS.fullmatch(address or '') or address.startswith('-'):
        return None, 'not a host:port'
    if not shutil.which('openssl'):
        return None, 'openssl is not installed here, so the endpoint could not be checked'
    host = address.rsplit(':', 1)[0]
    name = [] if host.startswith('[') or re.fullmatch(r'[\d.]+', host) else ['-servername', host]
    try:
        r = subprocess.run(['openssl', 's_client', '-connect', address, *name, '-tls1_3', '-groups', ':'.join(HYBRIDS), '-brief'],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, f'no answer within {timeout:g} s'
    except OSError as exc:
        return None, f'openssl could not be run: {exc}'[:200]
    out = (r.stdout + r.stderr)[-4000:]
    m = re.search(r'Negotiated TLS1\.3 group: (\S+)', out)
    if r.returncode == 0 and m and pqtls.kind_of(pqtls.group_name(m[1])) == 'post-quantum':
        return True, pqtls.group_name(m[1]) or m[1]
    if re.search(r'Connection refused|connect:errno|BIO_lookup|Name or service not known|No route to host|getaddrinfo|timed out', out):
        return None, 'could not be reached'
    if re.search(r'alert|handshake failure|wrong version|unsupported protocol|no suitable|protocol version', out, re.I):
        return False, 'it finishes no TLS 1.3 handshake with a hybrid group: its TLS has no ML-KEM, or no TLS 1.3'
    return None, 'the check gave no clear answer'


def check(conn, what: str, peer: str, label: str, address: str) -> dict:
    """Probe the endpoint and keep the answer. Returns {'hybrid', 'note'}."""
    hybrid, note = probe(address)
    now = int(time.time())
    cols = {'checked_at': now, 'note': note[:300]}
    if hybrid is not None:
        cols['hybrid'] = 1 if hybrid else 0
        if hybrid:
            cols['tls_group'] = note
    _upsert(conn, peer, what, str(label)[:200], address, **cols)
    return {'hybrid': hybrid, 'note': note}


def tick(db) -> int:
    """The security loop's pass: flush, drop endpoints no longer in use, and probe a few of those due. Returns how many probes
    changed an answer."""
    conn = db.connect()
    try:
        flush(conn)
        now = int(time.time())
        conn.execute('DELETE FROM tls_peers WHERE coalesce(seen_at, 0) < :old AND coalesce(checked_at, 0) < :old', {'old': now - FORGET})
        due = conn.dicts('SELECT peer, what, label, address, hybrid FROM tls_peers WHERE coalesce(seen_at, 0) >= :old '
                         'AND (checked_at IS NULL OR checked_at < :due) ORDER BY coalesce(checked_at, 0) LIMIT :n',
                         {'old': now - FORGET, 'due': now - RECHECK, 'n': PER_TICK})
        changed = 0
        for d in due:
            got = check(conn, d['what'], d['peer'], d['label'], d['address'])
            changed += got['hybrid'] is not None and (1 if got['hybrid'] else 0) != d['hybrid']
        return changed
    finally:
        conn.close()


def listing(conn) -> list[dict]:
    try:
        return [dict(r) for r in conn.dicts('SELECT peer, what, label, address, protocol, tls_group AS "group", hybrid, seen_at, checked_at, note '
                                            'FROM tls_peers ORDER BY what, label')]
    except Exception:           # before migration 091
        return []


def forget(conn, peer: str) -> None:
    with _lock:
        _seen.pop(peer, None)
    conn.execute('DELETE FROM tls_peers WHERE peer = :p', {'p': peer})
