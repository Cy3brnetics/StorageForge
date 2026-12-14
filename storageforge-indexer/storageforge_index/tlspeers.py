"""The controller's own TLS clients, and what each endpoint they reach takes (docs/security.md, "TLS").

StorageForge calls out over TLS in three places: platform API connections (apiconn.py, Proxmox, TrueNAS, XO and the rest), alert
webhooks (alerts.py: ntfy, Gotify, a webhook, PagerDuty, an SMS gateway) and the release check (selfupdate.py). The other end is
someone else's server, so post-quantum cannot be required there: Proxmox VE 8 and TrueNAS on OpenSSL 3.0 have no hybrid group,
and some appliances no TLS 1.3. What the controller does instead:

- it keeps offering the hybrid groups first. OpenSSL 3.5's defaults already do (X25519MLKEM768 first); offer() sets the list
  explicitly where the Python can (ssl.SSLContext.set_groups, Python 3.15), so a library with other defaults does not drop them;
- it records what each connection negotiated: the protocol (SSLSocket.version()) always, the group where the Python names it
  (SSLSocket.group(), Python 3.15; the image's 3.14 and the tests' 3.13 do not);
- it checks each endpoint with a bounded `openssl s_client -groups <what the clients offer>` handshake, no protocol forced, and
  keeps the group the server chose: when a connection is saved or tested, and from the security loop (tick) once a day for each
  endpoint in use. That is what the controller's own offer gets, not what the server can do when offered a hybrid alone: a server
  that has X25519MLKEM768 but picks X25519 is classical, and a second, hybrid-only handshake says it could do better. The answer
  is the openssl command's, whose library may differ from the one Python links, so it is kept apart from what a connection
  reported (checked_group, not tls_group), and never overrides it;
- a webhook's and the release check's endpoint is checked under the alerts' target rule: the name resolved once, refused when it
  answers loopback, link-local, multicast or reserved, and openssl sent to the checked addresses in turn;
- and the crypto inventory lists each endpoint: hybrid, classical (named, with why), or not checked yet. Nothing falls back in
  silence.

    offer(ctx)                      the hybrid groups first, on a client context
    observe(what, peer, label, address, sock)   one connection's protocol and group, held until flush()
    using(what, peer, label)        for the requests made inside it: what they are, when the client cannot say (the release check)
    flush(conn)                     what observe() held, into tls_peers
    split_note(note)                (the last check's note, the day of an earlier answer it keeps, that answer)
    probe(address, connect=None)    (True | False | None, group, note): what the controller's offer negotiates there
    check(conn, what, peer, label, address, stored=, exists=)   probe() and keep the answer, unless the endpoint has gone meanwhile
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
    """One statement, so two writers that both find no row cannot both insert one: the second updates it."""
    fields = {'what': what, 'label': label, 'address': address, **cols}
    conn.execute(f'INSERT INTO tls_peers (peer, {", ".join(fields)}) VALUES (:peer, {", ".join(":" + k for k in fields)}) '
                 f'ON CONFLICT (peer) DO UPDATE SET {", ".join(f"{k} = excluded.{k}" for k in fields)}', {**fields, 'peer': peer})


def _locked(conn, peer: str, what: str, label: str, address: str, columns: str) -> dict | None:
    """Inside conn.tx(): the peer's row as it is at this moment, held until the transaction ends, or None when it had none. flush()
    (a web request's) and check() (the security loop's) each work hybrid out from the row they read, so each reads and writes in
    one transaction, or one would put back an answer the other had just replaced. On SQLite the transaction (BEGIN IMMEDIATE)
    already holds the write lock. On PostgreSQL the row is claimed first: a writer that finds none waits for another one inserting
    it, then reads it FOR UPDATE, which waits for a writer holding it."""
    claimed = conn.execute('INSERT INTO tls_peers (peer, what, label, address) VALUES (:p, :w, :l, :a) ON CONFLICT (peer) DO NOTHING',
                           {'p': peer, 'w': what, 'l': label, 'a': address})
    if claimed.rowcount == 1:
        return None
    return conn.one(f'SELECT {columns} FROM tls_peers WHERE peer = :p' + (' FOR UPDATE' if conn.dialect == 'postgres' else ''), {'p': peer})


def flush(conn) -> int:
    """What observe() held, into tls_peers. hybrid is the latest connection's own answer when it says what it took (its group, or a
    protocol before TLS 1.3), and otherwise the check's (_check_answer): never an earlier connection's, which a later one that did
    not name its group has superseded, so a record older than the connection the row keeps is not written. The check's own answer
    (checked_group, note) stays: it is a separate fact, shown as the check's. An API connection's record is written only while the
    connection exists, so a removed one never comes back as an endpoint in use."""
    with _lock:
        held = list(_seen.values())
        _seen.clear()
    for s in held:
        with conn.tx():             # a check that finishes now waits, then works from what this writes (_locked)
            if s['what'] == 'api-connection' and not connection_exists(conn, s['peer']):
                # removed since this connection was made: a read still running when remove() forgot the peer, or a snapshot taken
                # before it. Written now, the row would list a connection StorageForge no longer has as an endpoint in use
                continue
            old = _locked(conn, s['peer'], s['what'], s['label'], s['address'], 'address, checked_group, note, seen_at')
            if old and old['seen_at'] is not None and s['at'] < int(old['seen_at']) <= int(time.time()):
                # a later connection is already kept: another request's flush, whose snapshot came after this one's, committed
                # first. Two connections in the same second are told apart by nothing else, so the one flushed last stands. A
                # seen_at still in the future was recorded while the clock ran ahead (NTP has stepped it back since): it is later
                # than nothing, or every connection until wall time passes it would be skipped
                continue
            # the release check is one endpoint whatever host STORAGEFORGE_UPDATE_URL names: a connection to another address than
            # the one checked drops the check, which was of somewhere else, and the security loop checks the new address at once
            moved = {'checked_group': None, 'note': None, 'checked_at': None} if old and old['address'] != s['address'] else {}
            hybrid = _hybrid_of(s['protocol'], s['group'])
            if hybrid is None and old and not moved:
                hybrid = _check_answer(old['checked_group'], old['note'])
            _upsert(conn, s['peer'], s['what'], s['label'], s['address'], protocol=s['protocol'], tls_group=s['group'], seen_at=s['at'],
                    hybrid=hybrid, **moved)
    return len(held)


_API_PEER = re.compile(r'api:(\d{1,18})')


def connection_exists(conn, peer: str) -> bool:
    """Inside conn.tx(), before the peer's row is read: whether the API connection a peer id names (apiconn.tls_peer, api:<conn_id>,
    never reused) still exists. On PostgreSQL its row is held FOR UPDATE, so a removal under way is waited for, then found;
    apiconn.remove() deletes the connection, then forgets its peer, so every writer takes the two rows in the same order. On
    SQLite the transaction (BEGIN IMMEDIATE) already waits for it."""
    m = _API_PEER.fullmatch(peer or '')
    return bool(m) and conn.one('SELECT 1 FROM platform_connections WHERE conn_id = :i' + (' FOR UPDATE' if conn.dialect == 'postgres' else ''),
                                {'i': int(m[1])}) is not None


_CHECKED = "checked with the controller's offer (the openssl command, whose library may differ from the one Python links)"


def _check_answer(checked_group: str | None, note: str | None) -> int | None:
    """What the last check that finished said, from what it kept: 1 for a hybrid or post-quantum group, 0 for a classical one, or
    for a finished handshake whose group openssl did not name (a hybrid answer always names it), None when no check has answered.
    A check that later could not reach the endpoint keeps checked_group, and so its answer; one with no group named keeps it in
    the note, after the later check's own (split_note)."""
    if checked_group:
        return 1 if pqtls.kind_of(checked_group) == 'post-quantum' else 0
    last, _day, earlier = split_note(note)
    return 0 if (earlier or last).startswith(_CHECKED) else None


# a check that did not answer keeps the earlier check's answer, and its note keeps what that check met and when, after its own
_KEPT = re.compile(r'\. Earlier \(([^)]*)\), (' + re.escape(_CHECKED) + r'.*)\Z', re.S)


def split_note(note: str | None) -> tuple[str, str | None, str | None]:
    """A stored note as (what the last check said, the day of the earlier check whose answer is kept, what that check met). The
    last two are None when the last check answered itself, or nothing earlier is kept."""
    note = note or ''
    m = None if note.startswith(_CHECKED) else _KEPT.search(note)
    return (note[:m.start()], m[1], m[2]) if m else (note, None, None)


def _kept_note(note: str, old) -> str:
    """The note of a check that did not answer while the earlier answer stays (checked_group, or a finished handshake with no
    group named): its own, then the earlier check's, so the row still says where the answer it shows came from."""
    last, day, earlier = split_note(old['note'] if old else None)
    if earlier is None and old and (last.startswith(_CHECKED) or old['checked_group']):
        day = time.strftime('%Y-%m-%d', time.gmtime(int(old['checked_at']))) if old['checked_at'] else 'an earlier day'
        earlier = last if last.startswith(_CHECKED) else f'{_CHECKED}: negotiates {old["checked_group"]}'
    note = note[:300]
    return f'{note.rstrip(".")}. Earlier ({day}), {earlier[:300]}' if earlier else note


def _handshake(target: str, name: list[str], groups: str, timeout: float, *only) -> tuple[int, str]:
    """One handshake: openssl's return code and what it said on stderr, where -brief prints the summary and every error. What
    the server sends after the handshake goes to stdout, which is never read."""
    r = subprocess.run(['openssl', 's_client', '-connect', target, *name, *only, '-groups', groups, '-brief'],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stderr


def _negotiated(out: str) -> tuple[str | None, str | None]:
    """The protocol and the group a finished handshake took, as openssl prints them: 'Negotiated TLS1.3 group' for a group it
    names that way (the hybrids among them), 'Peer Temp Key' for an (EC)DH one ('X25519, 253 bits', 'ECDH, prime256v1, 256 bits').
    Only openssl's own lines count, from the start of a line: the server's certificate subject is printed before them (on the
    'depth=0' and 'Peer certificate:' lines, a newline in it escaped), and could otherwise name a group the handshake did not take."""
    proto = re.search(r'^Protocol version: (TLSv1(?:\.[0-3])?|SSLv3)\b', out, re.M)
    m = re.search(r'^(?:Negotiated TLS1\.3 group: (\S+)|Peer Temp Key: (?:ECDH, )?([^,\s]+))', out, re.M)
    return (proto[1] if proto else None), (pqtls.group_name(m[1] or m[2]) if m else None)


_UNREACHED = re.compile(r'Connection refused|connect:errno|BIO_lookup|Name or service not known|No route to host|getaddrinfo|timed out')
_REFUSED = re.compile(r'alert|handshake failure|wrong version|unsupported protocol|no suitable|protocol version', re.I)


def _at(target: str, name: list[str], first: float, deadline: float) -> tuple[bool | None, str | None, str] | str:
    """probe() at one address: its answer, or why it gave none when the address could not be reached, or did not answer within
    first seconds (the caller tries the next). The hybrid-only handshake, for a classical answer, gets what is left of the deadline."""
    try:
        code, out = _handshake(target, name, CLIENT_GROUPS, first)
    except subprocess.TimeoutExpired:
        return 'no answer'
    protocol, group = _negotiated(out)
    if code == 0 and protocol:
        took = f'{protocol}, {group}' if group else f'{protocol} with no group named'
        if pqtls.kind_of(group) == 'post-quantum':
            return True, group, f'{_CHECKED}: negotiates {took}'
        if protocol != 'TLSv1.3':
            why = f'{protocol} carries no hybrid group'
        else:
            # "no ML-KEM" only when the server refused a hybrid-only offer: a check that did not finish says nothing either way
            why = 'the hybrid-only check did not finish, so whether it could do better is not known'
            if deadline - time.monotonic() > 0.5:
                try:
                    code2, out2 = _handshake(target, name, ':'.join(HYBRIDS), deadline - time.monotonic(), '-tls1_3')
                except subprocess.TimeoutExpired:
                    code2, out2 = None, ''
                hybrid = _negotiated(out2)[1]
                if code2 == 0 and pqtls.kind_of(hybrid) == 'post-quantum':
                    why = f'it can do {hybrid} but picks {group or "a classical group"} when classical groups are offered too'
                elif code2 and not _UNREACHED.search(out2) and re.search(r'alert|handshake failure', out2, re.I):
                    why = 'it takes no hybrid group (its TLS has no ML-KEM)'
        return False, group, f'{_CHECKED}: negotiates {took}; {why}'
    if _UNREACHED.search(out):
        return 'could not be reached'
    if _REFUSED.search(out):
        return None, None, ("it finishes no TLS handshake with the controller's offer (TLS 1.2 or 1.3, with one of its groups), "
                            'so the controller\'s connections to it fail too')
    return None, None, 'the check gave no clear answer'


def probe(address: str, timeout: float = PROBE_TIMEOUT, connect: str | list[str] | None = None) -> tuple[bool | None, str | None, str]:
    """What the endpoint negotiates when offered what the controller's clients offer (CLIENT_GROUPS, in that order, TLS 1.2 or 1.3):
    (True, group, note) for a post-quantum group, (False, group, note) for a classical one or TLS 1.2, (None, None, why) when it
    could not be told (unreachable, no openssl, no handshake). A classical answer is checked once more offering the hybrids alone,
    so the note says whether the server could have done better. connect: where openssl connects instead of address (a checked IP,
    or several, tried in turn as alerts._connect tries them), with address's name still sent for SNI. Bounded: every handshake
    together never takes longer than timeout, and an address that does not answer takes no more than its share of it."""
    # only None means "no list": an empty one is nothing checked, never the bare name, which openssl would resolve unchecked
    targets = [connect] if isinstance(connect, str) else [address] if connect is None else list(connect)
    if not _ADDRESS.fullmatch(address or '') or address.startswith('-') or not all(_ADDRESS.fullmatch(t or '') for t in targets):
        return None, None, 'not a host:port'
    if not targets:
        return None, None, 'could not be reached (no address to connect to)'
    if not shutil.which('openssl'):
        return None, None, 'openssl is not installed here, so the endpoint could not be checked'
    host = address.rsplit(':', 1)[0]
    name = [] if host.startswith('[') or re.fullmatch(r'[\d.]+', host) else ['-servername', host]
    deadline = time.monotonic() + timeout
    missed = []
    try:
        for i, target in enumerate(targets):
            left = deadline - time.monotonic()
            if left <= 0:
                break
            got = _at(target, name, left / (len(targets) - i), deadline)
            if not isinstance(got, str):
                return got
            missed.append(got)
    except OSError as exc:
        return None, None, f'openssl could not be run: {exc}'[:200]
    if missed and all(m == 'could not be reached' for m in missed):
        return None, None, 'could not be reached'
    return None, None, f'no answer within {timeout:g} s'


def _checked_target(address: str) -> tuple[list[str] | None, str | None]:
    """For an endpoint the alerts' client reaches (a webhook, the release check): the addresses openssl is to connect to, in the
    order the alerts try them, the name resolved once by the alerts' own rule, which refuses loopback, this container, link-local,
    multicast and reserved addresses, so a name that has come to answer one of those (rebinding, a domain that changed hands) is
    not sent a handshake. (connects, None), or (None, why) when it is not to be checked."""
    from . import alerts
    if not _ADDRESS.fullmatch(address or '') or address.startswith('-'):
        return None, 'not a host:port'
    host, port = address.rsplit(':', 1)
    try:
        addrs = alerts._resolve(host.strip('[]'), int(port))
    except ValueError as exc:
        if 'not an allowed' in str(exc):
            return None, f'not an allowed destination, so it was not checked: {exc}'[:300]
        return None, 'could not be reached (its name does not resolve)'
    if not addrs:
        return None, 'could not be reached (its name does not resolve)'
    return [address_of(a.split('%')[0], int(port)) for a in addrs], None


class _Gone(Exception):
    """Inside check()'s transaction: the endpoint no longer exists, so nothing is kept (the transaction rolls back)."""


def check(conn, what: str, peer: str, label: str, address: str, *, stored: bool = False, exists=None, connect: str | None = None) -> dict:
    """Probe the endpoint and keep the answer. Returns {'hybrid', 'group', 'note'}: the check's. Its group goes in checked_group,
    never in tls_group, which is a connection's own; and where a connection said what it took (its group, or TLS 1.2), the check
    does not change hybrid. A webhook's and the release check's endpoint is checked under the alerts' target rule; an API
    connection's is an admin-configured platform host, often on the LAN or this machine, and is checked by its name. When the
    peer's row has moved to another address by the time the answer is kept, the answer is not kept (hybrid None).

    A check never brings back an endpoint that has gone while it was probed. stored: the caller read the peer's row from the
    table (tick), so a row no longer there was dropped meanwhile, and the claim that would make it again is rolled back. exists:
    called with conn first thing in the transaction, before the peer's row is read, it says whether the endpoint is still there
    (an API connection's row, which remove() deletes before it forgets the peer, in that order); False keeps nothing.

    connect: for an API connection reached at another address than its URL's (its host's storage network address, apiconn.repoint),
    that address: the handshake goes there with the URL's name, and it is the address kept, as the one in use."""
    via = connect if what == 'api-connection' and connect else None
    connect, refused = _checked_target(address) if what in ('webhook', 'self-update') else (via, None)
    hybrid, group, note = (None, None, refused) if refused else probe(address, connect=connect)
    if via:
        address = address_of(via, int(address.rsplit(':', 1)[1]))
    keeps = hybrid is None and not (refused and refused.startswith('not an allowed destination'))
    label = str(label)[:200]
    # the probe above holds no transaction and no lock; what it found is kept in one short transaction, worked out from the row as
    # it is once held, so a connection flush() wrote meanwhile is read, never written over (_locked)
    try:
        with conn.tx():
            return _keep(conn, what, peer, label, address, stored, exists, (hybrid, group, note), keeps)
    except _Gone as gone:
        return {'hybrid': None, 'group': None, 'note': str(gone)}


def _keep(conn, what, peer, label, address, stored, exists, got, keeps) -> dict:
    """check()'s write, inside its transaction: raises _Gone, which rolls it back, for an endpoint that has gone."""
    hybrid, group, note = got
    if exists is not None and not exists(conn):
        raise _Gone(f'not kept: {label} no longer exists')
    old = _locked(conn, peer, what, label, address, 'address, protocol, tls_group, checked_group, checked_at, note')
    if old is None and stored:
        raise _Gone(f'not kept: {label} was dropped while it was checked')
    if old and old['address'] != address:
        # the endpoint moved while it was checked (the release check, once flush() has seen its connections go to another
        # address): this check was of somewhere no longer in use, so nothing is kept, and checked_at stays as flush() left it
        # (NULL), so the next pass checks the new address
        return {'hybrid': None, 'group': None, 'note': f'not kept: the endpoint moved to {old["address"]} while {address} was checked'}
    cols = {'checked_at': int(time.time()), 'note': note[:300]}
    if keeps:
        cols['note'] = _kept_note(note, old)
    elif hybrid is not None:
        cols['checked_group'] = group
        if not old or _hybrid_of(old['protocol'], old['tls_group']) is None:
            cols['hybrid'] = 1 if hybrid else 0
    else:
        # an earlier check's answer is not kept as the endpoint's: its name now answers somewhere else, which was not checked.
        # Its group goes even while a connection's own answer stands, or the next connection that names no group would read it
        # back (flush). A name that does not resolve keeps it, as an endpoint that cannot be reached does: a passing DNS failure
        # forgets nothing
        cols['checked_group'] = None
        if old and _hybrid_of(old['protocol'], old['tls_group']) is None:
            cols['hybrid'] = None
    _upsert(conn, peer, what, label, address, **cols)
    return {'hybrid': hybrid, 'group': group, 'note': note}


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
            # its row was read here: one dropped while it is probed (an API connection removed) is not made again
            got = check(conn, d['what'], d['peer'], d['label'], d['address'], stored=True)
            changed += got['hybrid'] is not None and (1 if got['hybrid'] else 0) != d['hybrid']
        return changed
    finally:
        conn.close()


def listing(conn) -> list[dict]:
    try:
        return [dict(r) for r in conn.dicts('SELECT peer, what, label, address, protocol, tls_group AS "group", hybrid, seen_at, checked_at, '
                                            'checked_group, note FROM tls_peers ORDER BY what, label')]
    except Exception:           # before migration 093
        return []


def forget(conn, peer: str) -> None:
    with _lock:
        _seen.pop(peer, None)
    conn.execute('DELETE FROM tls_peers WHERE peer = :p', {'p': peer})
