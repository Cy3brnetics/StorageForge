"""Host paths: every address one machine answers SSH at, and the one way StorageForge reaches a host over them.

A host is known by its own address (hosts.ssh_host): its key is pinned under that name, and the vault binding, the key exchange
exception and scan signing are all looked up by it. Its other paths are the storage network address (from sfnetwork, never stored
here), more LAN addresses, Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48) and any address an operator adds. A connection over
another path dials that address and checks the key pinned for the host's own name (HostKeyAlias, StrictHostKeyChecking=yes), as
the storage network always did: nothing is trusted on first use there.

A path is tried only once it is verified: a scan at that address proved the same pinned host keys (db.upsert_host), or a test
logged in there. Addresses the host's last network reading lists are offered as candidates until then.

Order: the storage network when it answers now, then the operator's order (the host's own address may take a place in it), else
LAN, Tailscale, other; within a kind the one that worked last first, the own address only breaking a tie. A path that just failed
sinks to the end for COOL seconds. A host with require_sfnet (a confirmed lockdown, lockdown.py) takes the storage network alone, its
Transport made with require_sfnet so it can never build an argv to another address, and an address that may be such a host but cannot
be told apart from another is refused: NoManagementPath, which lockdown.no_path records as a finding. The one exception is a lifeline
the host opened by itself (its reading shows lockdown-lifeline.json): then its own LAN address is allowed for that host alone, and
each use is logged, audited and alerted on. open_transport tries them in order with a master connection that runs no
command (Transport.open), and moves on only when the connection itself failed (refused, no route, timed out before logging in). A
host key mismatch, a refused login or a refused key exchange stops it there; nothing that ran a command is ever tried again. Each
move to another path is logged and audited.
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import asdict, dataclass

from . import remote
from .remote import RemoteError, Transport, known_host_keys

COOL = 600                       # seconds a path that just failed waits at the end of the order
RANK = {'sfnet': 0, 'lan': 1, 'tailscale': 2, 'other': 3}
KINDS = ('lan', 'tailscale', 'other')
TAILSCALE = (ipaddress.ip_network('100.64.0.0/10'), ipaddress.ip_network('fd7a:115c:a1e0::/48'))
ADDRESS = re.compile(r'[A-Za-z0-9][A-Za-z0-9.\-:]{0,252}')
# interfaces whose addresses are this machine's own plumbing, not a way in from the controller
PLUMBING = re.compile(r'(lo|docker\d*|br-[0-9a-f]+|veth\w*|virbr\d+(-nic)?|cni\d*|flannel\.\d+|cali\w+|vxlan\.\w+|kube-\w+|lxcbr\d+|incusbr\d+|podman\d+)')

# what ssh prints, in order: the first that matches decides (deploy.ssh_failure reads the same lines)
KEX = ('offers no post-quantum', 'offers post-quantum key exchange', 'no matching key exchange method')
HOSTKEY = ('Host key verification failed', 'has changed and you have requested strict checking', 'host key is known for',
           'REMOTE HOST IDENTIFICATION HAS CHANGED')
AUTH = ('Permission denied (', 'Too many authentication failures')
CONNECT = ('ssh: connect to host', 'Could not resolve hostname', 'banner exchange', 'kex_exchange_identification',
           'Connection timed out', 'No route to host', 'Network is unreachable', 'Connection refused')


class NoPath(remote.NoManagementPath):
    """No path to the host may be used now (require_sfnet and the storage network does not answer)."""


def _refused(conn, name: str, what: str, text: str) -> NoPath:
    """The refusal, recorded for the lockdown's findings (a failure to record it never hides the refusal)."""
    try:
        from . import lockdown
        lockdown.no_path(conn, name, what)
    except Exception:                    # noqa: BLE001
        pass
    return NoPath(text)


LAN_PROBE = None          # (address, port) -> bool, for the tests; else lockdown.lan_answers, one connection bounded to 2 s


def _lifeline(conn, name: str, address: str | None = None, port: int = 22) -> bool:
    """Whether the host opened its lifeline by itself: its last reading shows it, or, since a new reading needs SSH and the storage
    network does not answer, its SSH answers at its own (LAN) address now, which the lockdown table lets through only then (or after a
    lock-off at its console). One bounded connection; then its LAN address may be used, for it alone, audited and alerted on."""
    try:
        from . import lockdown
        if lockdown.lifeline_open(conn, name):
            return True
        if address and (LAN_PROBE or lockdown.lan_answers)(address, port):
            lockdown.note_event(conn, name, 'lan_used', {'at': int(time.time()), 'address': str(address)})
            return True
    except Exception:                    # noqa: BLE001
        return False
    return False


def failure_kind(exc) -> str:
    """kex, hostkey, auth, connect or other. Only connect moves on to the next path."""
    from .pqpolicy import NoPQKex
    if isinstance(exc, NoPQKex):
        return 'kex'
    text = str(exc)
    for kind, marks in (('kex', KEX), ('hostkey', HOSTKEY), ('auth', AUTH), ('connect', CONNECT)):
        if any(m in text for m in marks):
            return kind
    return 'other'


def classify(address: str, interface: str | None = None, known: dict | None = None) -> tuple[str, str]:
    """(kind, label) of an address: tailscale for its ranges, lan for a private one, other for the rest. A private network a
    tool or the interface's name says it is on keeps that network's name."""
    from . import overlays
    network = overlays.network_of(interface, address, known) if interface or known else None
    try:
        ip = ipaddress.ip_address(address.strip('[]'))
    except ValueError:
        return 'other', 'Name'
    if network and network not in ('overlay', 'storageforge', 'tailscale'):
        return 'other', overlays.label(network)
    if network == 'tailscale' or any(ip in n for n in TAILSCALE if n.version == ip.version):
        return 'tailscale', 'Tailscale'
    if ip.is_private and not ip.is_loopback:
        return 'lan', 'LAN'
    return 'other', 'Other'


@dataclass
class Path:
    kind: str
    label: str
    address: str
    port: int
    canonical: bool = False
    path_id: int | None = None
    source: str = ''
    verified: bool = True
    position: int | None = None
    last_ok_at: int | None = None
    last_fail_at: int | None = None
    last_fail: str | None = None
    cool_until: int | None = None
    last_used_at: int | None = None
    last_used_for: str | None = None

    def cooling(self, now: float) -> bool:
        return bool(self.cool_until and self.cool_until > now)

    def public(self) -> dict:
        return asdict(self)


def ordered(paths: list[Path], now: float | None = None) -> list[Path]:
    """The storage network first, then the operator's order, then by kind and the one that worked last; cooling paths last."""
    now = time.time() if now is None else now

    def key(p):
        return (p.kind != 'sfnet', p.position is None, p.position or 0, RANK.get(p.kind, 9), -(p.last_ok_at or 0), not p.canonical, p.path_id or 0)
    first = sorted(paths, key=key)
    return [p for p in first if not p.cooling(now)] + [p for p in first if p.cooling(now)]


def _hosts(conn, address: str, port: int) -> tuple[list[dict], list[dict]]:
    """(the hosts known by this address or name at this port, matched as sfnetwork.route() does; every host the address is the own
    address, name or a stored path of, on any port)."""
    exact = conn.dicts("""SELECT host_id, hostname, ssh_host, ssh_port, require_sfnet FROM hosts
                          WHERE (ssh_host = :h OR lower(hostname) = lower(:h)) AND coalesce(ssh_port, 22) = :p""", {'h': address, 'p': int(port or 22)})
    loose = conn.dicts("""SELECT host_id, hostname, require_sfnet FROM hosts WHERE ssh_host = :h OR lower(hostname) = lower(:h)
                          OR host_id IN (SELECT host_id FROM host_paths WHERE address = :h)""", {'h': address})
    return exact, loose


def _row(r: dict, canonical: bool = False) -> Path:
    return Path(kind=r['kind'], label=r['label'] or r['kind'], address=r['address'], port=int(r['port']), canonical=canonical, path_id=r['path_id'],
                source=r['source'], verified=bool(r['verified']), position=r['position'], last_ok_at=r['last_ok_at'], last_fail_at=r['last_fail_at'],
                last_fail=r['last_fail'], cool_until=r['cool_until'], last_used_at=r['last_used_at'], last_used_for=r['last_used_for'])


COLS = 'path_id, address, port, kind, label, source, verified, position, last_ok_at, last_fail_at, last_fail, cool_until, last_used_at, last_used_for'


def stored(conn, host_id: int) -> list[dict]:
    return conn.dicts(f'SELECT {COLS} FROM host_paths WHERE host_id = :h ORDER BY path_id', {'h': host_id})


def _sfnet(conn, h: dict, port: int, probe: bool) -> str | None:
    """The host's storage network address: answering now (probe, as Transport asks PATH_OF), or as the readings confirm it."""
    from . import sfnetwork
    try:
        if not probe:
            return sfnetwork.route(conn, h['hostname'])
        if remote.PATH_OF is not None:
            return remote.PATH_OF(h['ssh_host'] or h['hostname'], port)
        return sfnetwork.via(conn, h['hostname'], port) if h['require_sfnet'] else None
    except Exception:
        return None            # the network is an extra path: nothing about it may stop a connection


def plan(conn, address: str, port: int, known_hosts: str | None = None, now: float | None = None,
         require_sfnet: bool = False) -> tuple[dict | None, list[Path]]:
    """(the host, the paths to try in order). An address and port no single host is known by gets itself alone, and Transport asks
    PATH_OF as before; unless any host it may be (its own address, or a stored path, on any port) requires the storage network.
    require_sfnet: this connection takes the storage network alone whatever the host's flag says (the lockdown's confirm), and the
    lifeline does not open the LAN for it either."""
    now = time.time() if now is None else now
    exact, loose = _hosts(conn, address, port) if conn is not None else ([], [])
    if len(exact) != 1:
        if locked := [r['hostname'] for r in loose if r['require_sfnet']]:
            raise _refused(conn, locked[0], 'address', f'{address}:{port} may be {", ".join(sorted(locked))}: {remote.NO_LAN}. '
                           'Connect to it by the address and port it is known by')
        if require_sfnet:
            raise NoPath(f'{address}:{port}: {remote.NO_LAN}, and no single host is known by it')
        return None, [Path(*classify(address), address=address, port=port, canonical=True)]
    h = exact[0]
    own = h['ssh_host'] or address
    rows = stored(conn, h['host_id'])
    state = {(r['address'], int(r['port'])): r for r in rows}
    me = Path(*classify(own), address=own, port=port, canonical=True)
    if (own, port) in state:
        me = _row(state[(own, port)], canonical=True)
    sf = _sfnet(conn, h, port, probe=True)
    if h['require_sfnet'] or require_sfnet:
        if sf:
            return h, [_sfnet_path(state, sf, port)]
        if not require_sfnet and _lifeline(conn, h['hostname'], own, port):
            me.source = 'lifeline'           # the host opened SSH to the controller's LAN address by itself: that host alone
            return h, [me]
        raise _refused(conn, h['hostname'], 'connect', f'{h["hostname"]}: {remote.NO_LAN}, and that does not answer now. At its console, '
                       '"storageforge-fwrules lock-off" takes the lockdown off; the host card shows its break-glass method')
    others = [_row(r) for r in rows if r['kind'] != 'sfnet' and r['verified'] and (r['address'], int(r['port'])) != (own, port)]
    if sf:
        others.append(_sfnet_path(state, sf, port))
    # another path checks the key pinned for the host's own name: with none pinned yet, only its own address
    if not others or not known_host_keys(own, port, known_hosts):
        return h, [me]
    return h, ordered([me] + others, now)


def _sfnet_path(state: dict, address: str, port: int) -> Path:
    from . import overlays
    p = Path('sfnet', overlays.label('storageforge'), address, port, source='sfnet')
    if (address, port) in state and state[(address, port)]['kind'] == 'sfnet':
        p = _row(state[(address, port)])
    return p


def _kwargs(p: Path, port: int, locked: bool = False) -> dict:
    """locked: the host takes the storage network alone, so its Transport refuses any other address (require_sfnet); a path the
    lifeline opened is the one exception."""
    if p.canonical:
        return ({'direct': True} if remote.PATH_OF is not None or p.source == 'lifeline' else {})
    return {'via': p.address, 'direct': True} | ({'via_port': p.port} if p.port != port else {}) | ({'require_sfnet': True} if locked and p.kind == 'sfnet' else {})


def _note(conn, host_id: int, p: Path, **cols) -> None:
    """Writes a path's state, making the row for its own address or the storage network on first use."""
    kind, label = (p.kind, p.label)
    conn.execute("""INSERT INTO host_paths (host_id, address, port, kind, label, source, verified, added_at)
                    VALUES (:h, :a, :p, :k, :l, :s, 1, :t) ON CONFLICT (host_id, address, port) DO NOTHING""",
                 {'h': host_id, 'a': p.address, 'p': p.port, 'k': kind, 'l': label, 's': 'sfnet' if kind == 'sfnet' else (p.source or 'scan'),
                  't': int(time.time())})
    sets = ', '.join(f'{k} = :{k}' for k in cols)
    conn.execute(f'UPDATE host_paths SET {sets} WHERE host_id = :h AND address = :a AND port = :p', {**cols, 'h': host_id, 'a': p.address, 'p': p.port})


def _say(p: Path) -> str:
    return f'{p.label} {p.address}' + (f':{p.port}' if p.port != 22 else '')


def open_transport(conn, cls=Transport, *, host: str, port: int = 22, what: str = 'ssh', log=None, audit=None, actor: str = 'system',
                   require_sfnet: bool = False, **kw):
    """A Transport to host (its own address, as connect_address gives it) over the first path that answers. With one path it is
    made as before and nothing is tried here: its first command connects. With more, each is opened in turn (no command runs)
    and the next is tried only when the connection itself failed. Where the walk stops on any other failure, the Transport is
    still returned on that path, so the caller's command fails there as it always did and says why. The path used is t.path.
    audit: an AuditLog for the moves; log: the scan's or job's log. require_sfnet: over the storage network alone, whatever the
    host's flag (the lockdown's confirm sequence): NoManagementPath when it does not answer."""
    h, paths = plan(conn, host, port, kw.get('known_hosts'), require_sfnet=require_sfnet)
    if require_sfnet and h is None:
        raise NoPath(f'{host}: {remote.NO_LAN}')
    locked = bool(h and (h['require_sfnet'] or require_sfnet))
    if locked and paths[0].source == 'lifeline':
        if log:
            log(f'  {h["hostname"]}: its lifeline is open, so its LAN address {paths[0].address} is used: the storage network does not answer')
        if audit is None:
            from .vault import AuditLog
            audit = AuditLog(conn, conn, None)           # chained without the vault's key: the use is audited whoever asked
        try:
            audit.append(actor, 'lockdown.lifeline.lan', 'ok', h['hostname'], None, {'what': what, 'address': paths[0].address})
        except Exception:                # noqa: BLE001  the connection goes on; the event below still makes the alert
            pass
    if h is None:                # no single host: PATH_OF decides, as it always did
        t = cls(host=host, port=port, **kw)
        t.path = paths[0]
        return t
    if len(paths) == 1:
        p = paths[0]
        t = cls(host=host, port=port, **_kwargs(p, port, locked), **kw)
        t.path = p
        _note(conn, h['host_id'], p, last_used_at=int(time.time()), last_used_for=what)
        return t
    tried = []
    for i, p in enumerate(paths):
        t = cls(host=host, port=port, **_kwargs(p, port, locked), **kw)
        t.path = p
        now = int(time.time())
        try:
            t.open()
        except Exception as exc:
            t.close()
            kind = failure_kind(exc)
            _note(conn, h['host_id'], p, last_fail_at=now, last_fail=f'{kind}: {str(exc)[:300]}', cool_until=now + COOL if kind == 'connect' else None)
            tried.append({'path': _say(p), 'failure': kind, 'error': str(exc)[:300]})
            if kind != 'connect' or i == len(paths) - 1:
                if audit is not None and len(tried) > 1:
                    audit.append(actor, 'ssh.path.fallback', 'failed', h['hostname'], None, {'what': what, 'tried': tried})
                # stopped here: a new Transport on the path the walk stopped at, so the caller's own command reports it
                t = cls(host=host, port=port, **_kwargs(paths[0] if kind == 'connect' else p, port, locked), **kw)
                t.path = paths[0] if kind == 'connect' else p
                return t
            if log:
                log(f'  {h["hostname"]}: {_say(p)} did not answer ({str(exc)[:160]}); trying {_say(paths[i + 1])}')
            continue
        _note(conn, h['host_id'], p, last_ok_at=now, last_used_at=now, last_used_for=what, cool_until=None)
        if tried:
            if log:
                log(f'  {h["hostname"]}: connected over {_say(p)}')
            if audit is not None:
                audit.append(actor, 'ssh.path.fallback', 'ok', h['hostname'], None, {'what': what, 'tried': tried, 'used': _say(p)})
        return t


# ── what scans learn ──────────────────────────────────────────────────────
def learn(conn, host_id: int, address: str, port: int) -> None:
    """A scan at address proved the host keys pinned for this host: the address becomes a verified path of it."""
    kind, label = classify(address, *_interface_of(conn, host_id, address))
    now = int(time.time())
    conn.execute("""INSERT INTO host_paths (host_id, address, port, kind, label, source, verified, added_by, added_at, last_ok_at)
                    VALUES (:h, :a, :p, :k, :l, 'learned', 1, 'scan', :t, :t)
                    ON CONFLICT (host_id, address, port) DO UPDATE SET verified = 1, last_ok_at = :t, cool_until = NULL""",
                 {'h': host_id, 'a': address, 'p': int(port or 22), 'k': kind, 'l': label, 't': now})


def _network(conn, host_id: int) -> dict:
    from .db import loads
    return loads(conn.scalar('SELECT data_json FROM host_network WHERE host_id = :h', {'h': host_id}) or '{}') or {}


def _interface_of(conn, host_id: int, address: str) -> tuple[str | None, dict | None]:
    for iface in _network(conn, host_id).get('interfaces') or []:
        if any((a.get('ip') or '') == address for a in iface.get('addresses') or []):
            return iface.get('name'), None
    return None, None


def candidates(conn, h: dict, taken: set) -> list[dict]:
    """The host's other interface addresses from its last network reading: offered, never tried until a test proves the key."""
    from . import overlays
    out = []
    for iface in _network(conn, h['host_id']).get('interfaces') or []:
        name = iface.get('name') or ''
        if PLUMBING.fullmatch(name) or overlays.network_of(name) == 'storageforge' or (iface.get('state') or '') == 'down':
            continue
        for a in iface.get('addresses') or []:
            try:
                ip = ipaddress.ip_address(a.get('ip') or '')
            except ValueError:
                continue
            if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or str(ip) in taken:
                continue
            kind, label = classify(str(ip), name)
            out.append({'address': str(ip), 'interface': name, 'kind': kind, 'label': label})
            taken.add(str(ip))
    return out


# ── what an operator sees and changes ───────────────────────────────────────
def host_row(conn, name: str) -> dict:
    rows = conn.dicts('SELECT host_id, hostname, ssh_host, ssh_port, require_sfnet, host_keys FROM hosts WHERE lower(hostname) = lower(:h)', {'h': name})
    if not rows:
        raise LookupError(f'no indexed host {name!r}')
    return rows[0]


def listing(conn, name: str) -> dict:
    """What the host page shows: each path in the order a connection tries them, its state, and the candidates. Reads the index
    only: nothing here connects to anything."""
    h = host_row(conn, name)
    port = int(h['ssh_port'] or 22)
    rows = stored(conn, h['host_id'])
    state = {(r['address'], int(r['port'])): r for r in rows}
    paths = []
    if h['ssh_host']:
        paths.append(_row(state[(h['ssh_host'], port)], canonical=True) if (h['ssh_host'], port) in state
                     else Path(*classify(h['ssh_host']), address=h['ssh_host'], port=port, canonical=True))
    sf = _sfnet(conn, h, port, probe=False)
    if sf:
        paths.append(_sfnet_path(state, sf, port))
    paths += [_row(r) for r in rows if r['kind'] != 'sfnet' and (r['address'], int(r['port'])) != (h['ssh_host'], port)]
    last = max((p for p in paths if p.last_used_for == 'scan' and p.last_used_at), key=lambda p: p.last_used_at, default=None)
    out = []
    for p in ordered(paths):
        d = p.public() | {'own': p.canonical, 'usable': p.verified and (p.kind != 'sfnet' or bool(sf)) and (not h['require_sfnet'] or p.kind == 'sfnet'),
                          'last_scan': last is p, 'cooling': p.cooling(time.time())}
        out.append(d)
    taken = {p.address for p in paths} | {h['ssh_host'] or ''}
    return {'host': h['hostname'], 'require_sfnet': bool(h['require_sfnet']), 'pinned': bool(h['host_keys']), 'cool_seconds': COOL,
            'paths': out, 'candidates': candidates(conn, h, taken)}


def _valid(address: str, port) -> tuple[str, int]:
    address = str(address or '').strip()
    try:
        port = int(port or 22)
    except (TypeError, ValueError):
        raise ValueError('port must be a number') from None
    if not ADDRESS.fullmatch(address) or address.startswith('-'):
        raise ValueError('address must be a hostname or IP address')
    if not 1 <= port <= 65535:
        raise ValueError('port must be between 1 and 65535')
    return address, port


def add(conn, name: str, address: str, port: int | None, actor: str) -> dict:
    """An operator's path: not tried until a test proves the host's pinned key there."""
    h = host_row(conn, name)
    _unlocked(h)
    address, port = _valid(address, port or h['ssh_port'] or 22)
    if (address, port) == (h['ssh_host'], int(h['ssh_port'] or 22)):
        raise ValueError(f'{address} is the address {h["hostname"]} is known by')
    if conn.scalar('SELECT 1 FROM host_paths WHERE host_id = :h AND address = :a AND port = :p', {'h': h['host_id'], 'a': address, 'p': port}):
        raise ValueError(f'{address}:{port} is already a path of {h["hostname"]}')
    kind, label = classify(address, *_interface_of(conn, h['host_id'], address))
    pid = conn.scalar("""INSERT INTO host_paths (host_id, address, port, kind, label, source, verified, added_by, added_at)
                         VALUES (:h, :a, :p, :k, :l, 'operator', 0, :by, :t) RETURNING path_id""",
                      {'h': h['host_id'], 'a': address, 'p': port, 'k': kind, 'l': label, 'by': actor, 't': int(time.time())})
    return {'host': h['hostname'], 'path_id': pid, 'address': address, 'port': port, 'kind': kind, 'label': label}


def _unlocked(h: dict) -> None:
    if h['require_sfnet']:
        raise ValueError(f'{h["hostname"]} is reached over the storage network only: no other path is added or tested while that is set')


def find(conn, name: str, which) -> dict:
    """A stored path by its id or its address (address or address:port)."""
    h = host_row(conn, name)
    rows = [r for r in stored(conn, h['host_id']) if r['kind'] != 'sfnet']
    text = str(which)
    hit = [r for r in rows if str(r['path_id']) == text or r['address'] == text or f'{r["address"]}:{r["port"]}' == text]
    if len(hit) != 1:
        raise LookupError(f'{h["hostname"]} has no path {text}')
    if (hit[0]['address'], int(hit[0]['port'])) == (h['ssh_host'], int(h['ssh_port'] or 22)):
        raise ValueError('that is the address the host is known by: it is changed with hosts rekey, not here')
    return hit[0] | {'host': h['hostname'], 'host_id': h['host_id']}


def remove(conn, name: str, which) -> dict:
    r = find(conn, name, which)
    conn.execute('DELETE FROM host_paths WHERE path_id = :i', {'i': r['path_id']})
    return {'host': r['host'], 'path_id': r['path_id'], 'address': r['address'], 'port': r['port']}


def reorder(conn, name: str, order: list) -> dict:
    """The operator's order of the stored paths and the host's own address, first first; those not named keep the default order
    after them. An empty list goes back to the default."""
    h = host_row(conn, name)
    ids = [_own_id(conn, h, w) or find(conn, name, w)['path_id'] for w in order]
    if len(set(ids)) != len(ids):
        raise ValueError('a path is named twice')
    with conn.tx():
        conn.execute('UPDATE host_paths SET position = NULL WHERE host_id = :h', {'h': h['host_id']})
        for n, i in enumerate(ids, 1):
            conn.execute('UPDATE host_paths SET position = :n WHERE path_id = :i', {'n': n, 'i': i})
    return {'host': h['hostname'], 'order': ids}


def _own_id(conn, h: dict, which) -> int | None:
    """The state row of the host's own address when which names it (address, address:port or its id), made on first use."""
    own, port = h['ssh_host'], int(h['ssh_port'] or 22)
    if not own:
        return None
    row = conn.scalar('SELECT path_id FROM host_paths WHERE host_id = :h AND address = :a AND port = :p', {'h': h['host_id'], 'a': own, 'p': port})
    if str(which) not in (own, f'{own}:{port}') and (row is None or str(which) != str(row)):
        return None
    if row is None:
        _note(conn, h['host_id'], Path(*classify(own), address=own, port=port, canonical=True), verified=1)
        row = conn.scalar('SELECT path_id FROM host_paths WHERE host_id = :h AND address = :a AND port = :p', {'h': h['host_id'], 'a': own, 'p': port})
    return row


def set_require_sfnet(conn, name: str, on: bool) -> dict:
    h = host_row(conn, name)
    conn.execute('UPDATE hosts SET require_sfnet = :v WHERE host_id = :h', {'v': 1 if on else 0, 'h': h['host_id']})
    return {'host': h['hostname'], 'require_sfnet': bool(on)}


def test(db, conn, name: str, which, actor: str) -> dict:
    """Logs in over one stored path with the host's scan key, checking the key pinned for its own name, and runs nothing (Transport.open).
    Success makes the path verified, so connections may use it. A different host key there leaves it unverified."""
    from . import sshcerts
    from .runner import _for_scans, ephemeral_agent, known_hosts_path
    from .vault import AuditLog, NoBinding, Vault
    from .pqpolicy import host_named
    r = find(conn, name, which)
    h = host_row(conn, name)
    _unlocked(h)
    own, port = h['ssh_host'], int(h['ssh_port'] or 22)
    if not own or not known_host_keys(own, port, str(known_hosts_path())):
        raise ValueError(f'{h["hostname"]} has no pinned host key yet: scan it at its own address first')
    p = _row(r)
    with Vault(db, conn).unlock() as v:
        audit = AuditLog(db, conn, v.audit_key)
        b = None
        for action in ('scan', 'checksum'):
            try:
                b = v.resolve(own, action)
                break
            except NoBinding:
                continue
        if b is None:
            raise ValueError(f'no vault key is bound to {own} for scans: a test logs in with it')
        t, now, err = None, int(time.time()), None
        try:
            with sshcerts.login_options(v, address=own, binding=b, purpose='scan', actor=actor, audit_log=audit) as cert, \
                    ephemeral_agent(_for_scans(v.decrypt_key(b.key_id)), ttl=120) as sock:
                t = Transport(host=own, user=b.user, port=b.port or port, agent_sock=sock, extra_opts=cert, known_hosts=str(known_hosts_path()),
                              isolated=True, subject_type='host', subject=host_named(conn, own) or h['hostname'], **_kwargs(p, b.port or port))
                t.open()
        except Exception as exc:
            err = exc
        finally:
            if t:
                t.close()
        if err is None:
            conn.execute('UPDATE host_paths SET verified = 1, last_ok_at = :t, cool_until = NULL WHERE path_id = :i', {'t': now, 'i': r['path_id']})
            res = {'host': h['hostname'], 'path_id': r['path_id'], 'address': r['address'], 'port': r['port'], 'ok': True}
        else:
            kind = failure_kind(err)
            conn.execute('UPDATE host_paths SET last_fail_at = :t, last_fail = :w WHERE path_id = :i',
                         {'t': now, 'w': f'{kind}: {str(err)[:300]}', 'i': r['path_id']})
            res = {'host': h['hostname'], 'path_id': r['path_id'], 'address': r['address'], 'port': r['port'], 'ok': False, 'failure': kind,
                   'error': str(err)[:300]}
        audit.append(actor, 'host.path.test', 'ok' if res['ok'] else 'failed', h['hostname'], b.fingerprint,
                     {k: res[k] for k in ('address', 'port', 'failure') if k in res})
    return res

