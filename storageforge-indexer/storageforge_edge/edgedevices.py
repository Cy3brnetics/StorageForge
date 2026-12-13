"""Remote devices (the SF Edge design, "Remote devices: an always-on, zero-trust VPN", owner's answers 14 and 15): a phone, laptop or
tablet connects to an exit with the WireGuard it already has, no app of ours, and reaches the private resources its rules allow, from
anywhere, always on, as a zero-trust proxy: it reaches services, never networks.

    the client network   one range for every exit (a /20 from sfnet's candidates, never the edge network's), a /24 of it per exit
                         (slot), the exit at .1 of its /24 on an interface of its own, sfc-<8 hex>, on its own UDP port; every
                         device one /32 of its exit's /24. Kept under the setting sfclients
    a device             belongs to a person (the Authelia username it is for) and to one exit (its home exit). It is identified by
                         its WireGuard key: machine identity, not a sign-in. Added by pasting the public key the device made (the
                         private key never leaves it), or by "make it for me": the controller makes the key, shows it once in a
                         .conf and a QR code, and keeps only the public half (a recorded exception, inventory.py)
    its preshared key    every device has one (the PQ directive of 2026-12-03: WireGuard's handshake is classical). It is made when
                         the device is added, shown once in its .conf, and kept only sealed to its exit's seal key (seal.py)
    split tunnel         the .conf's AllowedIPs is the exit's one client address: every private resource and the DNS are there. No
                         internet goes through the exit, and the exit's firewall drops and logs whatever else a device sends,
                         whatever its own config says (compile_nginx.nft_ruleset)
    private names        a private resource is <name>.edge.internal, served by the exit's nginx on its client address only; the
                         exit answers DNS for edge.internal there (clientdns.py), and the .conf sets that DNS and search domain
    the path             device ──WireGuard (sfc-*)──► the exit's proxy (rules, WAF) ──sfedge──► site connector ──► the service.
                         Never routed into a LAN: the exit never forwards anything from sfc-*

The edge controller's own page (ADMIN): a built-in private resource, edge-admin.edge.internal on ADMIN_PORT of the exit's client
address, that the operator turns on (admin-page-set). The exit passes the connection on as bytes, over sfedge, to the controller's
link, which passes it to the controller's sign-in proxy: TLS stays end to end (the controller's own certificate) and the sign-in
service with its second factor is in front, as on the LAN. Only the devices of people with an admin, operator or viewer role on the
controller (their sign-in name is the device's owner) reach it, and the devices of an admin client (the main controller's own way
in, add_admin_client): every other device's connection is closed.

Access rules gain `device` (a device, or group:<name>) and `user` (the person a device belongs to), matched by the device's address
on the client network, which WireGuard ties to its key. They compile to nginx geo blocks of this exit's devices' addresses, for
HTTP and stream resources alike.

Adding a device and revoking it are plans (device-add, device-revoke): review, the Authelia re-confirm, the audit; revoking takes
its peer off the exit at the next bundle, which the plan publishes at once.

What the exit gets is exit/clients.json in its bundle (0600): its interface, address, port, the names it answers, and its peers with
their sealed preshared keys. The exit (apply, below) sets the interface up with `wg syncconf`, so the devices that stay keep their
sessions.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import secrets
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import x25519

from storageforge_index import accessrules, sfnet

from . import edgenet, keys, seal, store

KEY = 'sfclients'
SUFFIX = 'edge.internal'
FILE = 'clients.json'                # under exit/ in an exit's bundle
IFACE = re.compile(r'sfc-[0-9a-f]{8}')
NAME = accessrules.DEVICE_NAME
GROUP = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
OWNER = accessrules.WORD
SLOT_PREFIX = 24
KEEPALIVE = 25
REUSE_AFTER = 14 * 86400             # a revoked device's address is not given again for the logs' retention, so no count is misread
MAX_GROUPS = 16
MAX_PEERS = 253
TTL = 60
_WGKEY = re.compile(r'[A-Za-z0-9+/]{43}=')
ADMIN = 'edge-admin'                 # the built-in private resource: the controller's own page, for its staff's devices
ADMIN_PORT = 8443                    # where the exit serves it on its client address, and the link takes it on the edge network
ADMIN_KEY = 'admin_page'             # {'on': bool}: the operator's switch (admin-page-set)
CLIENTS_KEY = 'admin_clients'        # {device: client}: devices of an admin client (the main controller), set on the controller's host only


class DeviceError(ValueError):
    """A device, or a client network configuration, that is refused. The text says why, for a person."""


def private_name(resource: str) -> str:
    return f'{resource}.{SUFFIX}'


# ── the controller's own page, as a private resource ───────────────
def admin_on(conn) -> bool:
    try:
        return bool(json.loads(store.get_setting(conn, ADMIN_KEY) or '{}').get('on'))
    except (ValueError, AttributeError):
        return False


def set_admin(conn, on: bool) -> None:
    store.set_setting(conn, ADMIN_KEY, json.dumps({'on': bool(on)}))


def admin_clients(conn) -> dict:
    try:
        v = json.loads(store.get_setting(conn, CLIENTS_KEY) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def admin_addresses(conn, exit_: str, staff) -> list[str]:
    """The addresses on this exit's client network that may reach the controller's page: with the page turned on, the active devices
    whose owner is one of staff (the sign-in names with an admin, operator or viewer role); and always the admin clients' devices."""
    staff = set(staff or ())
    clients = admin_clients(conn)
    on = admin_on(conn)
    return sorted({d['address'] for d in rows(conn, exit_) if d['state'] == 'active' and (d['name'] in clients or (on and d['owner'] in staff))},
                  key=ipaddress.IPv4Address)


def admin_served(conn, exit_: str) -> bool:
    """Whether this exit serves the page on its client address: the operator turned it on, or an admin client's device is on it."""
    if admin_on(conn):
        return True
    clients = admin_clients(conn)
    return any(d['name'] in clients for d in rows(conn, exit_))


# ── the client network ──────────────────────────────────────────────
def load(conn) -> dict | None:
    raw = store.get_setting(conn, KEY)
    return json.loads(raw) if raw else None


def save(conn, net: dict) -> None:
    store.set_setting(conn, KEY, json.dumps(net, sort_keys=True))


def ensure(conn, avoid=()) -> dict:
    """The client network, made the first time a device is added: a range that meets neither the edge network's nor anything in
    avoid (the storage network's, the sites' LANs), and a port that is not the edge network's. Inside the caller's transaction."""
    net = load(conn)
    if net is not None:
        return net
    edge = edgenet.load(conn)
    taken = [str(a) for a in avoid] + ([edge['range']] if edge else [])
    range_ = edgenet.pick_range(taken)
    port = None
    while port is None or (edge and port == int(edge['port'])):
        port = sfnet.new_port()
    net = {'range': range_, 'port': port, 'exits': {}, 'retired': {}}
    save(conn, net)
    return net


def slots(net: dict) -> list[ipaddress.IPv4Network]:
    return list(ipaddress.ip_network(net['range']).subnets(new_prefix=SLOT_PREFIX))


def slot_of(net: dict, exit_: str, create: bool = False) -> dict | None:
    """{'slot', 'iface'} of an exit on the client network; with create, a new one when it has none."""
    rec = (net.get('exits') or {}).get(exit_)
    if rec or not create:
        return rec
    used = {int(r['slot']) for r in net['exits'].values()}
    free = [i for i in range(len(slots(net))) if i not in used]
    if not free:
        raise DeviceError(f'the client network {net["range"]} has a place for {len(slots(net))} exits, and every one is taken')
    rec = {'slot': free[0], 'iface': f'sfc-{uuid.uuid4().hex[:8]}'}
    net.setdefault('exits', {})[exit_] = rec
    return rec


def subnet_of(net: dict, exit_: str) -> ipaddress.IPv4Network:
    rec = slot_of(net, exit_)
    if rec is None:
        raise DeviceError(f'{exit_} has no place on the client network yet')
    return slots(net)[int(rec['slot'])]


def exit_address(net: dict, exit_: str) -> str:
    return str(subnet_of(net, exit_)[1])


def allocate(conn, net: dict, exit_: str, now: int) -> str:
    """The lowest free address of the exit's /24 for a new device: never .0, the exit's .1 or .255, never one a device holds, and
    never one a revoked device held in the last 14 days (the visitors' counts still name it)."""
    sub = subnet_of(net, exit_)
    held = {r[0] for r in conn.execute('SELECT address FROM edge_devices WHERE exit = ?', (exit_,)).fetchall()}
    recent = {a for a, at in ((net.get('retired') or {}).get(exit_) or {}).items() if now - int(at) < REUSE_AFTER}
    for host in list(sub.hosts())[1:]:
        a = str(host)
        if a not in held and a not in recent:
            return a
    raise DeviceError(f'exit {exit_} has no free address for another device on {sub}: revoke one first')


def retire_address(net: dict, exit_: str, address: str, now: int) -> None:
    gone = net.setdefault('retired', {}).setdefault(exit_, {})
    gone[address] = int(now)
    for a in [a for a, at in gone.items() if now - int(at) >= REUSE_AFTER]:
        del gone[a]


# ── keys ────────────────────────────────────────────────────────────
def make_keypair() -> tuple[str, str]:
    """(private, public) WireGuard keys, base64: "make it for me". The private half exists only in the answer that shows it once."""
    key = x25519.X25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return base64.b64encode(raw).decode('ascii'), base64.b64encode(key.public_key().public_bytes_raw()).decode('ascii')


def psk_context(exit_: str, device: str, gen: int) -> str:
    return f'storageforge-edge-device-psk\n{exit_}\n{device}\n{int(gen)}'


# ── a device's configuration file ───────────────────────────────────
def conf_text(*, address: str, dns: str, exit_public: str, psk: str, endpoint: str, private_key: str | None = None,
              public_key: str | None = None) -> str:
    """The WireGuard .conf a device imports: its address, the exit's DNS with the edge.internal search domain, and one peer, the exit,
    with the preshared key and AllowedIPs of the exit's one client address (a split tunnel), kept alive for an always-on tunnel. It
    names no product. With no private key (the device made its own), the line says where it goes."""
    lines = ['[Interface]']
    if private_key:
        lines.append(f'PrivateKey = {private_key}')
    else:
        lines.append(f'# PrivateKey = the private key this device made (its public key is {public_key})')
    lines += [f'Address = {address}/32', f'DNS = {dns}, {SUFFIX}', '', '[Peer]', f'PublicKey = {exit_public}', f'PresharedKey = {psk}',
              f'AllowedIPs = {dns}/32', f'Endpoint = {endpoint}', f'PersistentKeepalive = {KEEPALIVE}']
    return '\n'.join(lines) + '\n'


def qr_svg(text: str) -> str:
    """The QR code of a .conf as SVG, or '' when it does not fit one."""
    from storageforge_index import qrsvg
    return qrsvg.svg(text)


def filename(device: str) -> str:
    """The file's name: the WireGuard apps name the tunnel after it, and an interface name is at most 15 characters."""
    return f'{device[:15].rstrip("-")}.conf'


# ── on the controller: rows, plans ──────────────────────────────────
COLUMNS = ('name', 'owner', 'exit', 'address', 'wg_public', 'key_made_here', 'groups_json', 'state', 'psk_json', 'psk_seal',
           'last_handshake', 'rx_bytes', 'tx_bytes', 'created_at', 'created_by')


def _row(r) -> dict:
    d = dict(zip(COLUMNS, r))
    d['groups'] = json.loads(d.pop('groups_json') or '[]')
    d['key_made_here'] = bool(d['key_made_here'])
    return d


def rows(conn, exit_: str | None = None) -> list[dict]:
    sql = f'SELECT {", ".join(COLUMNS)} FROM edge_devices' + (' WHERE exit = ?' if exit_ else '') + ' ORDER BY owner, name'
    return [_row(r) for r in conn.execute(sql, (exit_,) if exit_ else ()).fetchall()]


def get(conn, name: str) -> dict | None:
    r = conn.execute(f'SELECT {", ".join(COLUMNS)} FROM edge_devices WHERE name = ?', (name,)).fetchone()
    return _row(r) if r else None


def on_exit(conn, exit_: str) -> bool:
    net = load(conn)
    return bool(net and slot_of(net, exit_))


def current(conn, name: str) -> dict | None:
    """The device as a plan's diff shows it: never a key but the public one, never the preshared key."""
    d = get(conn, name)
    if d is None:
        return None
    return {'owner': d['owner'], 'exit': d['exit'], 'address': d['address'], 'public key': d['wg_public'],
            'key': 'made here and shown once (a recorded exception)' if d['key_made_here'] else 'made on the device',
            'groups': d['groups'] or '(none)', 'preshared key': 'yes, sealed to its exit'}


def _exit_ready(conn, exit_: str) -> tuple[dict, dict]:
    """(the exit's member of the edge network, its public seal key), or DeviceError saying what it lacks."""
    if not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (exit_,)).fetchone():
        raise DeviceError(f'{exit_} is not an enrolled exit')
    network = edgenet.load(conn)
    m = edgenet.member(network, exit_) if network else None
    if m is None or m['state'] != 'active' or not m.get('public_key'):
        raise DeviceError(f'{exit_} has no place on the edge network')
    if not m.get('endpoint'):
        raise DeviceError(f'{exit_} has no public address yet (its endpoint, on the Network tab): a device would not know where to call')
    pub = edgenet.seal_keys(conn).get(exit_)
    if pub is None:
        raise DeviceError(f'{exit_} was enrolled without a seal key, so a device\'s preshared key cannot reach it: enrol it again')
    return m, pub


def check_add(conn, p: dict) -> dict:
    """What a device-add plan keeps: name, owner, exit, groups, and the public key or make (true for "make it for me")."""
    name, owner, exit_ = p.get('name'), p.get('owner'), p.get('exit')
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise DeviceError('a device is named by lower-case letters, digits and -, as alex-phone')
    if get(conn, name):
        raise DeviceError(f'there is a device {name} already')
    if conn.execute('SELECT 1 FROM edge_nodes WHERE name = ?', (name,)).fetchone():
        raise DeviceError(f'{name} is a node\'s name')
    if not isinstance(owner, str) or not OWNER.fullmatch(owner):
        raise DeviceError('the owner is the sign-in name of the person the device is for')
    if not isinstance(exit_, str) or not NAME.fullmatch(exit_):
        raise DeviceError('the exit is an exit\'s name')
    _exit_ready(conn, exit_)
    groups = p.get('groups') or []
    if isinstance(groups, str):
        groups = [g for g in re.split(r'[\s,]+', groups) if g]
    if not isinstance(groups, list) or len(groups) > MAX_GROUPS or any(not isinstance(g, str) or not GROUP.fullmatch(g) for g in groups):
        raise DeviceError(f'groups are at most {MAX_GROUPS} names of lower-case letters, digits and -')
    make = p.get('make') is True
    public = str(p.get('public_key') or '').strip()
    if make and public:
        raise DeviceError('either paste the device\'s public key, or have it made here: not both')
    if not make:
        if not keys.wireguard_public_ok(public):
            raise DeviceError('the public key is the 44 characters the WireGuard app shows for the tunnel (base64, ending in =)')
        if conn.execute('SELECT name FROM edge_devices WHERE wg_public = ?', (public,)).fetchone() or \
                conn.execute('SELECT name FROM edge_nodes WHERE wg_public = ?', (public,)).fetchone():
            raise DeviceError('that public key is in use already: every device has its own')
    kept = {'name': name, 'owner': owner, 'exit': exit_, 'groups': sorted(set(groups)), 'make': make}
    if not make:
        kept['public_key'] = public
    return kept


def plan_after(kept: dict) -> dict:
    return {'owner': kept['owner'], 'exit': kept['exit'], 'address': 'the next free one on the exit\'s client network, picked when applied',
            'public key': kept.get('public_key') or 'made when this plan is applied',
            'key': ('made here, shown once with the configuration and a QR code, never kept (a recorded exception)' if kept['make']
                    else 'made on the device: its private key never leaves it'),
            'groups': kept['groups'] or '(none)',
            'preshared key': 'made when applied, shown once in the configuration, kept only sealed to the exit',
            'reaches': 'what the access rules allow it: deny by default'}


def add(conn, kept: dict, actor: str, now: int, avoid=()) -> tuple[dict, dict]:
    """The device, inside the caller's transaction: its address, its preshared key sealed to its exit, and with make, its key pair.
    Returns (the row as stored, what is shown once: the .conf, its QR code and the file's name). The private key and the preshared
    key are in the second only."""
    member, seal_pub = _exit_ready(conn, kept['exit'])
    net = ensure(conn, avoid)
    slot_of(net, kept['exit'], create=True)
    address = allocate(conn, net, kept['exit'], now)
    save(conn, net)
    private = None
    if kept['make']:
        private, public = make_keypair()
    else:
        public = kept['public_key']
    psk = base64.b64encode(secrets.token_bytes(32)).decode('ascii')
    sealed = seal.seal(seal_pub, psk.encode('ascii'), psk_context(kept['exit'], kept['name'], 1))
    conn.execute('INSERT INTO edge_devices (name, owner, exit, address, wg_public, key_made_here, groups_json, state, psk_json, psk_seal, '
                 "created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)",
                 (kept['name'], kept['owner'], kept['exit'], address, public, int(kept['make']), json.dumps(kept['groups']),
                  json.dumps({'gen': 1, 'sealed': sealed}, sort_keys=True), seal.fingerprint(seal_pub), now, actor))
    endpoint = sfnet.format_endpoint(member['endpoint'], int(net['port']))
    text = conf_text(address=address, dns=exit_address(net, kept['exit']), exit_public=member['public_key'], psk=psk, endpoint=endpoint,
                     private_key=private, public_key=public)
    shown = {'name': kept['name'], 'filename': filename(kept['name']), 'conf': text, 'private_key_included': bool(private),
             'qr_svg': qr_svg(text) if private else ''}
    return get(conn, kept['name']), shown


def revoke(conn, name: str, now: int) -> dict:
    """The device taken out, inside the caller's transaction; its address is not given again for 14 days."""
    d = get(conn, name)
    if d is None:
        raise DeviceError(f'no device {name}')
    conn.execute('DELETE FROM edge_devices WHERE name = ?', (name,))
    net = load(conn)
    if net:
        retire_address(net, d['exit'], d['address'], now)
        save(conn, net)
    return d


def admin_device_name(client: str) -> str:
    return f'admin-{client}'[:63]


def add_admin_client(conn, client: str, exit_: str, public: str, psk: str, actor: str, now: int, avoid=()) -> dict:
    """The device of an admin client (the main controller: its host's WireGuard, admin_clients), inside the caller's transaction, on
    the controller's own host only (`storageforge-edge admin client-device`, run by the main controller's deploy): its key pair and
    preshared key were made by the main controller, which keeps them in its vault; the preshared key is sealed here to the exit at
    once, as every device's is, and nothing keeps it in the clear. It reaches the controller's page on the exit's client address
    (and through the page's proxy, the admin API the main controller signs its requests to), whether or not the page is turned on
    for people's devices, and nothing else: no access rule names it. The same key again changes only the preshared key; another
    key, or another exit, replaces the device. Returns what the main controller's host needs for its tunnel (nothing secret)."""
    from . import admin as admin_
    admin_._check_name(client)
    name = admin_device_name(client)
    if not keys.wireguard_public_ok(public):
        raise DeviceError('the admin client\'s WireGuard public key is not one')
    if not _WGKEY.fullmatch(psk or ''):
        raise DeviceError('the preshared key is 32 bytes in base64, as wg genpsk prints it')
    clients = admin_clients(conn)
    d = get(conn, name)
    if d and name not in clients:
        raise DeviceError(f'{name} is someone\'s device: revoke it first')
    if conn.execute('SELECT name FROM edge_devices WHERE wg_public = ? AND name != ?', (public, name)).fetchone() or \
            conn.execute('SELECT name FROM edge_nodes WHERE wg_public = ?', (public,)).fetchone():
        raise DeviceError('that public key is in use already: every device has its own')
    if d and (d['wg_public'] != public or d['exit'] != exit_):
        revoke(conn, name, now)
        d = None
    member, seal_pub = _exit_ready(conn, exit_)
    net = ensure(conn, avoid)
    slot_of(net, exit_, create=True)
    sealed = seal.seal(seal_pub, psk.encode('ascii'), psk_context(exit_, name, 1))
    if d is None:
        address = allocate(conn, net, exit_, now)
        save(conn, net)
        conn.execute('INSERT INTO edge_devices (name, owner, exit, address, wg_public, key_made_here, groups_json, state, psk_json, psk_seal, '
                     "created_at, created_by) VALUES (?, ?, ?, ?, ?, 0, '[]', 'active', ?, ?, ?, ?)",
                     (name, client, exit_, address, public, json.dumps({'gen': 1, 'sealed': sealed}, sort_keys=True), seal.fingerprint(seal_pub),
                      now, actor))
    else:
        save(conn, net)
        address = d['address']
        conn.execute('UPDATE edge_devices SET psk_json = ?, psk_seal = ? WHERE name = ?',
                     (json.dumps({'gen': 1, 'sealed': sealed}, sort_keys=True), seal.fingerprint(seal_pub), name))
    store.set_setting(conn, CLIENTS_KEY, json.dumps({**clients, name: client}, sort_keys=True))
    return {'device': name, 'client': client, 'exit': exit_, 'address': address, 'exit_address': exit_address(net, exit_), 'port': ADMIN_PORT,
            'endpoint': sfnet.format_endpoint(member['endpoint'], int(net['port'])), 'exit_public': member['public_key']}


def remove_admin_client(conn, client: str, now: int) -> bool:
    """An admin client's device taken out (the client is no longer trusted), inside the caller's transaction."""
    name = admin_device_name(client)
    clients = admin_clients(conn)
    if name not in clients:
        return False
    if get(conn, name):
        revoke(conn, name, now)
    clients.pop(name, None)
    store.set_setting(conn, CLIENTS_KEY, json.dumps(clients, sort_keys=True))
    return True


def client_map(conn, exit_: str) -> dict:
    """{device: {'address', 'owner', 'groups'}} of an exit's active devices: what `device` and `user` rules compile to. An admin
    client's device is not one of them: it reaches the controller's page and nothing else."""
    clients = admin_clients(conn)
    return {d['name']: {'address': d['address'], 'owner': d['owner'], 'groups': d['groups']}
            for d in rows(conn, exit_) if d['state'] == 'active' and d['name'] not in clients}


def by_address(conn, exit_: str | None = None) -> dict:
    return {d['address']: d['name'] for d in rows(conn, exit_)}


# ── what an exit's bundle holds ─────────────────────────────────────
def exit_clients(conn, network: dict | None, exit_: str, served: list[dict], admin: bool = False) -> dict | None:
    """The exit's client network, or None when it has none yet (no device was ever added on it):

        {'cfg': what exit/clients.json holds, 'firewall': its part of firewall.json, 'skipped': [{name, why}]}

    served: the resources the exit serves, [{name, protocol, audience, port}], for the names its DNS answers and the ports devices
    may reach. admin: the exit serves the controller's page too (edge-admin.edge.internal, ADMIN_PORT). A device whose preshared key was
    sealed to a seal key the exit no longer has is left out, and says so."""
    net = load(conn)
    rec = slot_of(net, exit_) if net else None
    if rec is None:
        return None
    me = edgenet.member(network, exit_) if network else None
    pub = edgenet.seal_keys(conn).get(exit_)
    fp = seal.fingerprint(pub) if pub else None
    peers, skipped = [], []
    for d in rows(conn, exit_):
        if d['state'] != 'active':
            continue
        if d['psk_seal'] != fp:
            skipped.append({'name': d['name'], 'why': 'its preshared key was sealed to a seal key the exit no longer has (it was '
                                                      'enrolled again): revoke the device and add it again'})
            continue
        psk = json.loads(d['psk_json'])
        peers.append({'name': d['name'], 'public_key': d['wg_public'], 'address': d['address'], 'gen': int(psk['gen']), 'psk': psk['sealed']})
    sub = subnet_of(net, exit_)
    addr = str(sub[1])
    names, tcp, udp = {}, set(), set()
    for r in served:
        if r.get('audience') not in ('private', 'both'):
            continue
        names[private_name(r['name'])] = addr
        if r['protocol'] == 'tcp':
            tcp.add(int(r['port']))
        elif r['protocol'] == 'udp':
            udp.add(int(r['port']))
    if admin:
        names[private_name(ADMIN)] = addr
        tcp.add(ADMIN_PORT)
    cfg = {'version': 1, 'exit': exit_, 'iface': rec['iface'], 'address': addr, 'prefix': SLOT_PREFIX, 'port': int(net['port']),
           'range': str(sub), 'names': dict(sorted(names.items())), 'peers': peers}
    fw = {'iface': rec['iface'], 'address': addr, 'range': net['range'], 'port': int(net['port']), 'tcp': sorted(tcp), 'udp': sorted(udp)}
    if me is None or me['state'] != 'active':
        cfg['peers'] = []
    return {'cfg': cfg, 'firewall': fw, 'skipped': skipped}


def config_text(cfg: dict) -> str:
    return json.dumps(cfg, indent=1, sort_keys=True) + '\n'


# ── monitoring: what the exit says of its devices ───────────────────
def take_status(conn, exit_: str, status: dict) -> int:
    """The handshakes and bytes an exit's status gives for its devices, kept on each device (the latest handshake ever seen).
    Inside the caller's transaction. Returns how many devices it named."""
    n = 0
    for h in ((status or {}).get('devices') or [])[:MAX_PEERS * 4]:
        if not isinstance(h, dict) or not isinstance(h.get('peer'), str) or type(h.get('at')) is not int:
            continue
        rx, tx = h.get('rx'), h.get('tx')
        n += conn.execute('UPDATE edge_devices SET last_handshake = max(coalesce(last_handshake, 0), ?), rx_bytes = ?, tx_bytes = ? '
                          'WHERE exit = ? AND wg_public = ?',
                          (h['at'], rx if type(rx) is int else None, tx if type(tx) is int else None, exit_, h['peer'][:44])).rowcount
    return n


def hits(conn, device: str | None = None, since: int | None = None) -> list[dict]:
    """Per device and resource: requests, refusals and bytes over the days kept."""
    where, args = [], []
    if device:
        where.append('device = ?')
        args.append(device)
    if since:
        where.append('day >= ?')
        args.append(since - since % 86400)
    sql = ('SELECT device, resource, sum(requests), sum(denied), sum(bytes_in), sum(bytes_out), max(last_at) FROM edge_device_hits'
           + (' WHERE ' + ' AND '.join(where) if where else '') + ' GROUP BY device, resource ORDER BY device, sum(requests) DESC')
    return [{'device': r[0], 'resource': r[1], 'requests': r[2], 'denied': r[3], 'bytes_in': r[4], 'bytes_out': r[5], 'last_at': r[6]}
            for r in conn.execute(sql, args).fetchall()]


def unseen(conn, days: int, now: int | None = None) -> list[dict]:
    """Devices with no handshake for days (or none since they were added that long ago)."""
    now = int(now if now is not None else time.time())
    cutoff = now - int(days) * 86400
    return [d for d in rows(conn) if d['state'] == 'active' and (d['last_handshake'] or d['created_at']) < cutoff]


def listing(conn, now: int | None = None, days: int = 14) -> dict:
    """The devices tab: per person, their devices with handshake age and what they reached; the client network; the private
    resources and their names."""
    now = int(now if now is not None else time.time())
    net = load(conn)
    got = {}
    for h in hits(conn, since=now - days * 86400):
        got.setdefault(h['device'], []).append(h)
    people: dict = {}
    for d in rows(conn):
        seen = d['last_handshake']
        people.setdefault(d['owner'], []).append({
            'name': d['name'], 'exit': d['exit'], 'address': d['address'], 'public_key': d['wg_public'], 'groups': d['groups'],
            'key_made_here': d['key_made_here'], 'state': d['state'], 'last_handshake': seen,
            'handshake_age': now - seen if seen else None, 'rx_bytes': d['rx_bytes'], 'tx_bytes': d['tx_bytes'],
            'created_at': d['created_at'], 'created_by': d['created_by'], 'hits': got.get(d['name'], [])})
    from . import resourceexits
    private = []
    for name, protocol, audience, port in conn.execute(
            "SELECT name, protocol, audience, public_port FROM edge_resources WHERE audience IN ('private', 'both') ORDER BY name").fetchall():
        on = resourceexits.names_of(conn, name)
        # a device on any exit reaches it: through its own exit, passed on to one of these when its own does not serve it
        private.append({'name': name, 'host': private_name(name), 'protocol': protocol, 'audience': audience, 'port': port, 'exits': on,
                        'addresses': {e: exit_address(net, e) for e in sorted(net['exits']) if slot_of(net, e)} if net else {}})
    return {'network': {'range': net['range'], 'port': net['port'],
                        'exits': {e: {'iface': r['iface'], 'subnet': str(slots(net)[int(r['slot'])]), 'address': exit_address(net, e)}
                                  for e, r in sorted(net['exits'].items())}} if net else None,
            'people': [{'owner': o, 'devices': ds} for o, ds in sorted(people.items())], 'private': private, 'suffix': SUFFIX,
            'keep_days': days}


# ── on the exit: its client interface ───────────────────────────────
def parse_clients(text: str, node: str | None = None) -> dict:
    """A clients.json the exit may take, or DeviceError. Every value that reaches a command, the WireGuard file or the DNS is checked."""
    try:
        cfg = json.loads(text)
    except ValueError:
        raise DeviceError('clients.json is not JSON') from None
    want = {'version', 'exit', 'iface', 'address', 'prefix', 'port', 'range', 'names', 'peers'}
    if not isinstance(cfg, dict) or set(cfg) != want or cfg['version'] != 1:
        raise DeviceError(f'clients.json has exactly {", ".join(sorted(want))} (version 1)')
    if node is not None and cfg['exit'] != node:
        raise DeviceError(f'clients.json is for {cfg["exit"]!r}, not {node}')
    if not isinstance(cfg['iface'], str) or not IFACE.fullmatch(cfg['iface']):
        raise DeviceError('the client interface is sfc-<8 hex>')
    try:
        sub = ipaddress.IPv4Network(cfg['range'])
        addr = ipaddress.IPv4Address(cfg['address'])
    except (ValueError, TypeError):
        raise DeviceError('the client network\'s range and address are IPv4') from None
    if type(cfg['prefix']) is not int or cfg['prefix'] != sub.prefixlen or addr not in sub or addr in (sub.network_address, sub.broadcast_address):
        raise DeviceError('the exit\'s client address is inside its range')
    if type(cfg['port']) is not int or not 1 <= cfg['port'] <= 65535:
        raise DeviceError('the port is 1 to 65535')
    if not isinstance(cfg['names'], dict) or len(cfg['names']) > 1000:
        raise DeviceError('names is a map of at most 1000')
    for n, a in cfg['names'].items():
        if not isinstance(n, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}\.' + re.escape(SUFFIX), n) or a != cfg['address']:
            raise DeviceError(f'{str(n)[:80]!r}: a private name is <resource>.{SUFFIX}, at the exit\'s client address')
    if not isinstance(cfg['peers'], list) or len(cfg['peers']) > MAX_PEERS:
        raise DeviceError(f'peers is a list of at most {MAX_PEERS}')
    seen = set()
    for p in cfg['peers']:
        if not isinstance(p, dict) or set(p) != {'name', 'public_key', 'address', 'gen', 'psk'}:
            raise DeviceError('a device has exactly name, public_key, address, gen and psk')
        if not isinstance(p['name'], str) or not NAME.fullmatch(p['name']):
            raise DeviceError('a device\'s name is lower-case letters, digits and -')
        if not isinstance(p['public_key'], str) or not _WGKEY.fullmatch(p['public_key']):
            raise DeviceError(f'{p["name"]}: not a WireGuard public key')
        try:
            a = ipaddress.IPv4Address(p['address'])
        except (ValueError, TypeError):
            raise DeviceError(f'{p["name"]}: its address is not IPv4') from None
        if a not in sub or a in (addr, sub.network_address, sub.broadcast_address) or a in seen:
            raise DeviceError(f'{p["name"]}: its address is not a free one of the exit\'s client range')
        seen.add(a)
        if type(p['gen']) is not int or p['gen'] < 1 or not isinstance(p['psk'], dict):
            raise DeviceError(f'{p["name"]}: every device has a preshared key: none is written without one')
    return cfg


def wg_conf(cfg: dict, private_key: str, seal_key: seal.SealKey) -> str:
    """The file `wg syncconf` reads: the exit's key and port, and each device with its preshared key, trusted for its /32 only."""
    lines = ['[Interface]', f'PrivateKey = {private_key}', f'ListenPort = {cfg["port"]}']
    for p in cfg['peers']:
        psk = seal_key.open(p['psk'], psk_context(cfg['exit'], p['name'], p['gen'])).decode('ascii')
        if not _WGKEY.fullmatch(psk):
            raise DeviceError(f'{p["name"]}: the preshared key opened to something that is not one')
        lines += ['', '[Peer]', f'PublicKey = {p["public_key"]}', f'PresharedKey = {psk}', f'AllowedIPs = {p["address"]}/32']
    return '\n'.join(lines) + '\n'


def _must(run, argv: list[str], cwd: str, what: str) -> None:
    code, out = run(argv, cwd, {})
    if code != 0:
        raise DeviceError(f'{what} failed (exit {code}): {" ".join(argv)}\n{out}'.strip())


def _down(iface: str, run, cwd: str) -> None:
    if run(['ip', 'link', 'show', 'dev', iface], cwd, {})[0] == 0:
        run(['ip', 'link', 'del', 'dev', iface], cwd, {})


def _up(cfg: dict, state: Path, run) -> None:
    cwd, iface = str(state), cfg['iface']
    private = keys.read_private(state / 'wg.key', 128).decode('ascii', 'replace').strip()
    if not _WGKEY.fullmatch(private):
        raise DeviceError(f'{state / "wg.key"} does not hold a WireGuard private key')
    try:
        seal_key = seal.load(state / 'seal.key')
    except FileNotFoundError:
        raise DeviceError('this exit has no seal key, so it cannot open its devices\' preshared keys: enrol it again') from None
    try:
        text = wg_conf(cfg, private, seal_key)
    except seal.SealError as exc:
        raise DeviceError(f'a device\'s preshared key did not open: {exc}') from None
    if run(['ip', 'link', 'show', 'dev', iface], cwd, {})[0] != 0:
        _must(run, ['ip', 'link', 'add', 'dev', iface, 'type', 'wireguard'], cwd, 'making the client interface')
    folder = state / 'run'
    folder.mkdir(mode=0o700, exist_ok=True)
    conf = folder / f'{iface}.{secrets.token_hex(4)}.conf'
    try:
        keys.write_private(conf, text.encode('ascii'))
        _must(run, ['wg', 'syncconf', iface, str(conf)], cwd, 'setting its devices')
    finally:
        conf.unlink(missing_ok=True)
    _must(run, ['ip', 'address', 'replace', f'{cfg["address"]}/{cfg["prefix"]}', 'dev', iface], cwd, 'giving it its address')
    _must(run, ['ip', 'link', 'set', 'dev', iface, 'up'], cwd, 'bringing it up')


def apply(want: str | None, had: str | None, state, node: str | None, run) -> tuple[bool, str]:
    """The exit's client interface brought to want (a clients.json's text) from had (the one in use, or None); want None takes it
    down. When a step fails, had is put back (or the new interface removed), and (False, why) is returned."""
    state = Path(state)
    try:
        had_cfg = parse_clients(had, node) if had else None
    except DeviceError:
        had_cfg = None
    if want is None:
        if had_cfg:
            _down(had_cfg['iface'], run, str(state))
        return True, 'no client network here'
    try:
        cfg = parse_clients(want, node)
    except DeviceError as exc:
        return False, f'the client network\'s configuration is refused: {exc}'
    existed = run(['ip', 'link', 'show', 'dev', cfg['iface']], str(state), {})[0] == 0
    try:
        _up(cfg, state, run)
    except (DeviceError, OSError, keys.EdgeSignError, seal.SealError) as exc:
        back = ''
        if had_cfg:
            try:
                _up(had_cfg, state, run)
                back = '; the previous one is back'
            except (DeviceError, OSError, keys.EdgeSignError, seal.SealError) as again:
                back = f'; the previous one could not be put back either: {again}'
        if not existed and (not had_cfg or had_cfg['iface'] != cfg['iface']):
            _down(cfg['iface'], run, str(state))
        return False, f'the client network could not be set up: {exc}{back}'
    if had_cfg and had_cfg['iface'] != cfg['iface']:
        _down(had_cfg['iface'], run, str(state))
    n = len(cfg['peers'])
    return True, f'{cfg["iface"]} is up as {cfg["address"]}/{cfg["prefix"]}, {n} device{"" if n == 1 else "s"}, each with a preshared key'
