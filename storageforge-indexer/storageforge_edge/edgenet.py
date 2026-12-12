"""The edge network, `sfedge`: WireGuard between exits and sites, kept by the edge controller (the SF Edge design, "The network").

A second network beside the storage network (`sfnet`), separate in range, port, interface name and keys: public traffic never goes
over `sfnet`, and nothing of StorageForge's management goes over this one. The network is one dict of the shape storageforge_index's
sfnet.py describes, kept under the setting `sfedge` in the edge controller's own database (not the main controller's: it has to run
without it, owner's answer 9). Its arithmetic is sfnet.py's own (a range, the lowest free address, keys taken once, revoking), shared
by import; the storage network's helpers in sfnetwork.py take the setting key too, but they read the main controller's database,
which the edge controller never opens.

    exits are hubs   each exit peers only with the sites of its own resources, and trusts each for that site's /32
    sites are spokes  each site peers only with the exits its resources use, and trusts each for that exit's /32; it dials out
    interface        sfe-<8 hex>, its own UDP port, a range from sfnet.CANDIDATES taken from the end, never one it is told to avoid

A node's WireGuard key is made on the node and pinned at enrolment (controller.enrol), so a member is active from the moment it joins.

**Preshared keys** (the PQ directive of 2026-12-03). WireGuard's handshake is X25519, which a quantum computer could break on traffic
recorded today: a recorded classical exception (inventory.py). Every pair of peers also shares a 32-byte preshared key, mixed into
the handshake, which a quantum computer does not break. The controller makes it, seals it at once to both ends with each node's
hybrid X25519 + ML-KEM-1024 seal key (seal.py), and forgets it: what is kept and sent are the sealed copies. A peer without a
preshared key is never written: a node enrolled before seal keys existed gets no peers until it is enrolled again.

**What a node gets** is one file in its bundle, `sfedge/net.json`, with its address, port, interface and peers, each peer's key
sealed to it. The node (apply, below) writes the WireGuard configuration with its own private key into a file only it reads, sets
the interface with `ip` and `wg`, and puts the previous configuration back when any step fails.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import secrets
import time
import uuid
from pathlib import Path

from storageforge_index import sfnet

from . import keys, seal, store

KEY = 'sfedge'
PSK_KEY = 'sfedge_psk'
NET_FILE = 'sfedge/net.json'
IFACE = re.compile(r'sfe-[0-9a-f]{8}')
LABEL = 'the edge network'
KINDS = ('exit', 'site')
KEEPALIVE = 25
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
MAX_PEERS = 500


class NetError(sfnet.NetworkError):
    """A change to the edge network that is refused, or a configuration a node will not take. The text says why, for a person."""


def new_iface() -> str:
    return f'sfe-{uuid.uuid4().hex[:8]}'


def pick_range(avoid=()) -> str:
    """The first candidate, from the end of sfnet's list, that overlaps nothing in avoid. The storage network takes its range from
    the start of the same list, so the two do not meet even when neither was told of the other."""
    taken = [sfnet.SHARED]
    for value in avoid:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen > 0:
            taken.append(net)
    for candidate in (*reversed(sfnet.CANDIDATES[:-1]), sfnet.CANDIDATES[-1]):
        if not any(ipaddress.ip_network(candidate).overlaps(t) for t in taken):
            return candidate
    raise NetError('every range the edge network would pick is in use: give it one')


# ── the network, kept ────────────────────────────────────────────────
def load(conn) -> dict | None:
    raw = store.get_setting(conn, KEY)
    return json.loads(raw) if raw else None


def save(conn, network: dict) -> None:
    store.set_setting(conn, KEY, json.dumps(network, sort_keys=True))


def create(conn, range_: str | None = None, port: int | None = None, avoid=()) -> dict:
    """A new network, inside the caller's transaction. avoid: ranges and ports in use where it runs (the storage network's,
    the sites' LANs); a range given here that meets one of them is refused."""
    if load(conn) is not None:
        raise NetError('the edge network exists already')
    nets = [a for a in avoid if not str(a).isdigit()]
    ports = {int(a) for a in avoid if str(a).isdigit()}
    if range_:
        try:
            net = ipaddress.ip_network(range_)
        except ValueError:
            raise NetError(f'{range_!r} is not a network') from None
        for a in nets:
            try:
                other = ipaddress.ip_network(str(a), strict=False)
            except ValueError:
                continue
            if net.version == other.version and net.overlaps(other):
                raise NetError(f'{range_} meets {a}, which is in use')
    if port is not None and not 1024 <= int(port) <= 65535:
        raise NetError('the port is 1024 to 65535')
    while port is None or int(port) in ports:
        port = sfnet.new_port()
    try:
        network = sfnet.new(nets, range_ or pick_range(nets), 'hub', port=int(port))
    except sfnet.NetworkError as exc:
        raise NetError(str(exc)) from None
    network['iface'] = new_iface()
    save(conn, network)
    return network


def ensure(conn) -> dict:
    return load(conn) or create(conn)


def member(network: dict, name: str) -> dict | None:
    return sfnet.member(network, name)


def iface_of(network: dict) -> str:
    name = str(network.get('iface') or '')
    if not IFACE.fullmatch(name):
        raise NetError('the edge network has no interface name')
    return name


def prefix_of(network: dict) -> int:
    return ipaddress.ip_network(network['range']).prefixlen


def enrol(conn, network: dict, name: str, kind: str, wg_public: str) -> dict:
    """The node as an active member with the key it was enrolled with. A node enrolled again with another key gets a new address
    (the old one may still be written on a peer that has not pulled since); its old key stays refused, unless it is this same
    node's key coming back with a new enrolment, which the operator asked for."""
    if kind not in KINDS:
        raise NetError('a member is an exit or a site')
    m = sfnet.member(network, name)
    if m and m['state'] == 'active' and m['public_key'] == wg_public:
        m['kind'], m['hub'] = kind, kind == 'exit'
        return m
    if m and m['state'] != 'revoked':
        sfnet.revoke(network, name)
    for old in network['members']:             # this node's own old key, from a record it left: it is enrolled anew
        if old['state'] == 'revoked' and old['host'].split(' (revoked')[0] == name and old['public_key'] == wg_public:
            old['public_key'] = None
    keep, keep_port = ((m or {}).get('endpoint'), (m or {}).get('endpoint_port')) if kind == 'exit' else (None, None)
    m = sfnet.join(network, name, keep, kind == 'exit')
    m['kind'], m['endpoint_port'] = kind, keep_port
    try:
        sfnet.set_key(network, name, wg_public)
    except sfnet.NetworkError as exc:
        raise NetError(str(exc)) from None
    return m


def remove(network: dict, name: str) -> dict | None:
    m = sfnet.member(network, name)
    if m is None or m['state'] == 'revoked':
        return None
    return sfnet.revoke(network, name)


def parse_endpoint(text) -> tuple[str, int | None]:
    """'203.0.113.7', '203.0.113.7:51820', '2001:db8::7' or '[2001:db8::7]:51820' as (address, port or None). An exit's endpoint
    is an address, never a name: the sites' firewalls are written for it, and a name could be made to point elsewhere."""
    s = str(text or '').strip()
    port = None
    if s.startswith('['):
        host, _, rest = s[1:].partition(']')
        if rest:
            if not rest.startswith(':') or not rest[1:].isdigit():
                raise NetError(f'{s!r}: after [address] comes :port')
            port = int(rest[1:])
        s = host
    elif s.count(':') == 1:
        s, _, p = s.partition(':')
        if not p.isdigit():
            raise NetError(f'{text!r}: the port is a number')
        port = int(p)
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        raise NetError(f'{text!r} is not an IP address: an exit\'s endpoint is the public address the sites call, never a name') from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
        raise NetError(f'{ip} cannot be called from a site')
    if port is not None and not 1 <= port <= 65535:
        raise NetError('the port is 1 to 65535')
    return str(ip), port


def set_endpoint(network: dict, name: str, endpoint) -> dict:
    m = sfnet.member(network, name)
    if m is None or m['state'] != 'active' or m.get('kind') != 'exit':
        raise NetError(f'{name} is not an exit on the edge network')
    address, port = parse_endpoint(endpoint)
    m['endpoint'], m['endpoint_port'] = address, port
    return m


# ── who peers with whom ──────────────────────────────────────────────
def links(conn) -> set[tuple[str, str]]:
    """(exit, site) for every exit a resource uses (as its exit or its standby) and every site one of its targets is on, but a
    retired site's."""
    rows = conn.execute('SELECT r.exit_host, r.standby_host, t.site FROM edge_resources r JOIN edge_targets t ON t.resource = r.name').fetchall()
    retired = {r[0] for r in conn.execute("SELECT name FROM edge_sites WHERE state = 'retired'").fetchall()}
    return {(e, site) for exit_, standby, site in rows for e in (exit_, standby) if e and site not in retired}


def desired_peers(network: dict, links_: set, name: str) -> list[dict]:
    """This member's peers: [{'name', 'public_key', 'allowed', 'endpoint', 'keepalive'}]. Every peer is trusted for its own /32
    and nothing more: an exit is never a route into a site, and two sites never meet."""
    me = sfnet.member(network, name)
    if me is None or me['state'] != 'active' or not me.get('public_key'):
        return []
    out = []
    for m in network['members']:
        if m is me or m['state'] != 'active' or not m.get('public_key'):
            continue
        if me.get('kind') == 'exit' and m.get('kind') == 'site' and (name, m['host']) in links_:
            out.append({'name': m['host'], 'public_key': m['public_key'], 'allowed': [f'{m["address"]}/32'], 'endpoint': None, 'keepalive': None})
        elif me.get('kind') == 'site' and m.get('kind') == 'exit' and (m['host'], name) in links_:
            endpoint = sfnet.format_endpoint(m.get('endpoint'), m.get('endpoint_port') or network['port'])
            out.append({'name': m['host'], 'public_key': m['public_key'], 'allowed': [f'{m["address"]}/32'], 'endpoint': endpoint,
                        'keepalive': KEEPALIVE})
    return out


def pairs(network: dict, links_: set) -> set[str]:
    return {sfnet.pair_key(m['host'], p['name']) for m in network['members'] for p in desired_peers(network, links_, m['host'])}


# ── preshared keys ───────────────────────────────────────────────────
def psk_context(pair: str, gen: int, node: str) -> str:
    return f'storageforge-edge-psk\n{pair}\n{int(gen)}\n{node}'


def psk_state(conn) -> dict:
    raw = store.get_setting(conn, PSK_KEY)
    st = json.loads(raw) if raw else {}
    return {'pairs': st.get('pairs') or {}, 'renew': list(st.get('renew') or [])}


def _psk_save(conn, st: dict) -> None:
    store.set_setting(conn, PSK_KEY, json.dumps(st, sort_keys=True))


def seal_keys(conn) -> dict:
    """{node: its public seal key}, for the nodes that were enrolled with one."""
    out = {}
    for name, raw in conn.execute('SELECT name, seal_public FROM edge_nodes').fetchall():
        if raw:
            try:
                pub = json.loads(raw)
                seal.public_raw(pub)
                out[name] = pub
            except (ValueError, seal.SealError):
                continue
    return out


def renew(conn, network: dict, links_: set, node: str | None = None) -> list[str]:
    """Every pair, or every pair of one node, gets a new key at the next publish. Inside the caller's transaction."""
    st = psk_state(conn)
    want = sorted(p for p in pairs(network, links_) if node is None or node in p.split('\n'))
    st['renew'] = sorted(set(st['renew']) | set(want))
    _psk_save(conn, st)
    return want


def ensure_psk(conn, network: dict, links_: set, now: int | None = None) -> tuple[list[dict], dict]:
    """Every pair of peers has a key sealed to both its ends, and only those pairs: inside the caller's transaction. A pair gets a
    new key when it has none, when renew asked for one, or when an end was enrolled again with another seal key. Returns
    ([{'pair', 'gen'}] made, {pair: why it has none}). The keys themselves exist only here, for as long as it takes to seal them."""
    now = int(now if now is not None else time.time())
    st, pubs, want = psk_state(conn), seal_keys(conn), pairs(network, links_)
    for gone in [p for p in st['pairs'] if p not in want]:
        del st['pairs'][gone]
    made, missing = [], {}
    for p in sorted(want):
        ends = p.split('\n')
        lacking = [n for n in ends if n not in pubs]
        if lacking:
            missing[p] = f'{" and ".join(lacking)} was enrolled without a seal key: enrol it again to give this pair a preshared key'
            st['pairs'].pop(p, None)
            continue
        fps = {n: seal.fingerprint(pubs[n]) for n in ends}
        rec = st['pairs'].get(p)
        if rec and p not in st['renew'] and rec.get('seal') == fps:
            continue
        gen = int((rec or {}).get('gen') or 0) + 1
        psk = bytearray(base64.b64encode(secrets.token_bytes(32)))
        try:
            sealed = {n: seal.seal(pubs[n], bytes(psk), psk_context(p, gen, n)) for n in ends}
        finally:
            psk[:] = bytes(len(psk))
        st['pairs'][p] = {'gen': gen, 'made_at': now, 'sealed': sealed, 'seal': fps}
        made.append({'pair': ends, 'gen': gen})
    st['renew'] = [p for p in st['renew'] if p in want and p not in {'\n'.join(m['pair']) for m in made}]
    _psk_save(conn, st)
    return made, missing


# ── a node's configuration ───────────────────────────────────────────
def node_config(network: dict, links_: set, psks: dict, name: str) -> dict | None:
    """What sfedge/net.json holds for this node, or None when it is not an active member. A peer whose pair has no key is left out."""
    me = sfnet.member(network, name)
    if me is None or me['state'] != 'active':
        return None
    peers = []
    for p in desired_peers(network, links_, name):
        rec = psks.get(sfnet.pair_key(name, p['name']))
        if not rec or name not in rec.get('sealed', {}):
            continue
        peers.append({**p, 'gen': rec['gen'], 'psk': rec['sealed'][name]})
    return {'version': 1, 'node': name, 'iface': iface_of(network), 'address': me['address'], 'prefix': prefix_of(network),
            'port': int(network['port']), 'peers': peers}


def config_text(cfg: dict) -> str:
    return json.dumps(cfg, indent=1, sort_keys=True) + '\n'


def status(conn) -> dict:
    """The network and its members as the page shows it. Keys are public keys; a preshared key is never in it, sealed or not."""
    network = load(conn)
    if network is None:
        return {'network': None, 'label': LABEL, 'members': [], 'pairs': []}
    lk = links(conn)
    st, pubs = psk_state(conn), seal_keys(conn)
    nodes = {r[0]: {'last_pull': r[1], 'applied': r[2], 'made': r[3]}
             for r in conn.execute('SELECT name, last_pull, applied_serial, bundle_serial FROM edge_nodes').fetchall()}
    members = []
    for m in network['members']:
        if m['state'] == 'revoked':
            continue
        peers = desired_peers(network, lk, m['host'])
        members.append({'name': m['host'], 'kind': m.get('kind'), 'address': m['address'], 'public_key': m['public_key'], 'state': m['state'],
                        'endpoint': sfnet.format_endpoint(m.get('endpoint'), m.get('endpoint_port') or network['port']) if m.get('endpoint') else None,
                        'peers': [p['name'] for p in peers], 'seal_key': m['host'] in pubs, 'node': nodes.get(m['host'])})
    out_pairs = []
    for p in sorted(pairs(network, lk)):
        rec = st['pairs'].get(p)
        ends = p.split('\n')
        why = None if rec else next((f'{n} has no seal key: enrol it again' for n in ends if n not in pubs), 'made at the next publish')
        out_pairs.append({'ends': ends, 'psk': bool(rec), 'gen': (rec or {}).get('gen'), 'made_at': (rec or {}).get('made_at'), 'why': why,
                          'renew': p in st['renew']})
    return {'network': {'range': network['range'], 'port': network['port'], 'iface': network.get('iface')}, 'label': LABEL,
            'members': members, 'pairs': out_pairs}


# ── on the node: bringing the interface up ───────────────────────────
_WGKEY = re.compile(r'[A-Za-z0-9+/]{43}=')


def parse_config(text: str, node: str) -> dict:
    """A net.json a node may take, or NetError. Every value that reaches a command or the WireGuard file is checked here."""
    try:
        cfg = json.loads(text)
    except ValueError:
        raise NetError('net.json is not JSON') from None
    if not isinstance(cfg, dict) or set(cfg) != {'version', 'node', 'iface', 'address', 'prefix', 'port', 'peers'} or cfg['version'] != 1:
        raise NetError('net.json has exactly version (1), node, iface, address, prefix, port and peers')
    if cfg['node'] != node:
        raise NetError(f'net.json is for {cfg["node"]!r}, not {node}')
    if not isinstance(cfg['iface'], str) or not IFACE.fullmatch(cfg['iface']):
        raise NetError('the interface is sfe-<8 hex>')
    try:
        address = ipaddress.ip_address(cfg['address'])
    except (ValueError, TypeError):
        raise NetError('the address is not an IP address') from None
    if type(cfg['prefix']) is not int or not 8 <= cfg['prefix'] <= (32 if address.version == 4 else 128):
        raise NetError('the prefix is not a prefix length')
    if type(cfg['port']) is not int or not 1 <= cfg['port'] <= 65535:
        raise NetError('the port is 1 to 65535')
    if not isinstance(cfg['peers'], list) or len(cfg['peers']) > MAX_PEERS:
        raise NetError(f'peers is a list of at most {MAX_PEERS}')
    for p in cfg['peers']:
        if not isinstance(p, dict) or set(p) != {'name', 'public_key', 'allowed', 'endpoint', 'keepalive', 'gen', 'psk'}:
            raise NetError('a peer has exactly name, public_key, allowed, endpoint, keepalive, gen and psk')
        if not isinstance(p['name'], str) or not NAME.fullmatch(p['name']):
            raise NetError('a peer\'s name is a node name')
        if not isinstance(p['public_key'], str) or not _WGKEY.fullmatch(p['public_key']):
            raise NetError(f'{p["name"]}: not a WireGuard public key')
        if not isinstance(p['allowed'], list) or not p['allowed'] or len(p['allowed']) > 8:
            raise NetError(f'{p["name"]}: allowed is a list of 1 to 8 networks')
        for a in p['allowed']:
            try:
                ipaddress.ip_network(a)
            except (ValueError, TypeError):
                raise NetError(f'{p["name"]}: {str(a)[:60]!r} is not a network') from None
        if p['endpoint'] is not None:
            m = re.fullmatch(r'(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([0-9]{1,5})', str(p['endpoint']))
            if not m or not 1 <= int(m[3]) <= 65535:
                raise NetError(f'{p["name"]}: the endpoint is address:port')
            try:
                ipaddress.ip_address(m[1] or m[2])
            except ValueError:
                raise NetError(f'{p["name"]}: the endpoint is address:port') from None
        if p['keepalive'] is not None and (type(p['keepalive']) is not int or not 1 <= p['keepalive'] <= 3600):
            raise NetError(f'{p["name"]}: keepalive is 1 to 3600 seconds')
        if type(p['gen']) is not int or p['gen'] < 1 or not isinstance(p['psk'], dict):
            raise NetError(f'{p["name"]}: every peer has a preshared key (gen and psk): none is written without one')
    return cfg


def wg_conf(cfg: dict, private_key: str, seal_key: seal.SealKey) -> str:
    """The file `wg setconf` reads. The private key and each preshared key are in it, so it is written 0600 and removed at once."""
    lines = ['[Interface]', f'PrivateKey = {private_key}', f'ListenPort = {cfg["port"]}']
    for p in cfg['peers']:
        psk = seal_key.open(p['psk'], psk_context(sfnet.pair_key(cfg['node'], p['name']), p['gen'], cfg['node'])).decode('ascii')
        if not _WGKEY.fullmatch(psk):
            raise NetError(f'{p["name"]}: the preshared key opened to something that is not one')
        lines += ['', '[Peer]', f'PublicKey = {p["public_key"]}', f'PresharedKey = {psk}', f'AllowedIPs = {", ".join(p["allowed"])}']
        if p['endpoint']:
            lines.append(f'Endpoint = {p["endpoint"]}')
        if p['keepalive']:
            lines.append(f'PersistentKeepalive = {p["keepalive"]}')
    return '\n'.join(lines) + '\n'


def _must(run, argv: list[str], cwd: str, what: str) -> None:
    code, out = run(argv, cwd, {})
    if code != 0:
        raise NetError(f'{what} failed (exit {code}): {" ".join(argv)}\n{out}'.strip())


def _down(iface: str, run, cwd: str) -> None:
    code, _ = run(['ip', 'link', 'show', 'dev', iface], cwd, {})
    if code == 0:
        run(['ip', 'link', 'del', 'dev', iface], cwd, {})


def _up(cfg: dict, state: Path, run) -> None:
    cwd, iface = str(state), cfg['iface']
    private = keys.read_private(state / 'wg.key', 128).decode('ascii', 'replace').strip()
    if not _WGKEY.fullmatch(private):
        raise NetError(f'{state / "wg.key"} does not hold a WireGuard private key')
    try:
        seal_key = seal.load(state / 'seal.key')
    except FileNotFoundError:
        raise NetError('this node has no seal key, so it cannot open its preshared keys: enrol it again') from None
    try:
        text = wg_conf(cfg, private, seal_key)
    except seal.SealError as exc:
        raise NetError(f'a preshared key did not open: {exc}') from None
    if run(['ip', 'link', 'show', 'dev', iface], cwd, {})[0] != 0:
        _must(run, ['ip', 'link', 'add', 'dev', iface, 'type', 'wireguard'], cwd, 'making the interface')
    folder = state / 'run'
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    conf = folder / f'{iface}.{secrets.token_hex(4)}.conf'
    try:
        keys.write_private(conf, text.encode('ascii'))
        _must(run, ['wg', 'setconf', iface, str(conf)], cwd, 'setting its keys and peers')
    finally:
        conf.unlink(missing_ok=True)
    _must(run, ['ip', 'address', 'flush', 'dev', iface], cwd, 'clearing its address')
    _must(run, ['ip', 'address', 'add', f'{cfg["address"]}/{cfg["prefix"]}', 'dev', iface], cwd, 'giving it its address')
    _must(run, ['ip', 'link', 'set', 'dev', iface, 'up'], cwd, 'bringing it up')


def apply(want: str | None, had: str | None, state, node: str, run) -> tuple[bool, str]:
    """Brings the node's interface to want (a net.json's text), from had (the one in use, or None). want None takes had's down.
    When a step fails, had is put back (or the new interface removed when there was none), and (False, why) is returned."""
    state = Path(state)
    try:
        had_cfg = parse_config(had, node) if had else None
    except NetError:
        had_cfg = None
    if want is None:
        if had_cfg:
            _down(had_cfg['iface'], run, str(state))
        return True, 'the edge network is no longer set up here'
    try:
        cfg = parse_config(want, node)
    except NetError as exc:
        return False, f'the edge network\'s configuration is refused: {exc}'
    existed = run(['ip', 'link', 'show', 'dev', cfg['iface']], str(state), {})[0] == 0
    try:
        _up(cfg, state, run)
    except (NetError, OSError, keys.EdgeSignError, seal.SealError) as exc:
        back = ''
        if had_cfg:
            try:
                _up(had_cfg, state, run)
                back = '; the previous configuration is back'
            except (NetError, OSError, keys.EdgeSignError, seal.SealError) as again:
                back = f'; the previous configuration could not be put back either: {again}'
            if had_cfg['iface'] != cfg['iface'] and not existed:
                _down(cfg['iface'], run, str(state))
        elif not existed:
            _down(cfg['iface'], run, str(state))
        return False, f'the edge network could not be set up: {exc}{back}'
    if had_cfg and had_cfg['iface'] != cfg['iface']:
        _down(had_cfg['iface'], run, str(state))
    n = len(cfg['peers'])
    return True, f'{cfg["iface"]} is up as {cfg["address"]}/{cfg["prefix"]}, {n} peer{"" if n == 1 else "s"}, each with a preshared key'
