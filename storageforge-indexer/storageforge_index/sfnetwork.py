"""StorageForge's own encrypted network, kept (roadmap section 2.1): sfnet.py's arithmetic against the index.

The network is one setting, the dict sfnet.py describes. It holds ranges, addresses and public keys, and no secret: each host's
private key is made on that host by the `wg-interface` step and stays there. The one secret of the network is each pair's WireGuard
preshared key (sfnet.pairs), against traffic recorded now and decrypted by a quantum computer later: both ends must hold it, so the
controller makes it (32 bytes from `secrets`), seals it in the vault as a step's secret bound to the two hosts, and the wg-peer step
gets it on the runner's stdin when the plan runs, like every vault secret a step names. The setting PSK_KEY says which vault secret
is which pair's; the key itself is in no plan, directory, reading, log or page. What this module does:

    create(conn, actor)            a network with a range no scanned host uses
    join(conn, host, actor)        the host as a member, pending until a reading shows the key it made
    leave(conn, host, actor)       the host revoked: its key comes off every other member at the next plan
    observe(conn)                  pending members whose interface a reading has seen become active, with that key
    rotate(conn, host, actor)      a person asks for the member's key to change: the plans that follow do it in two halves
    join_controller, apply_controller   the controller itself as a member, through its link (sfcontroller.py)
    controller_on(conn, host, actor)    or: the controller runs on a member, and uses that host's interface
    status(conn)                   the network, and per member what the readings confirm
    plan(conn, actor, open_vault)  a change plan that takes every member from what was read to what should be, making the pairs'
                                   preshared keys it needs first
    renew_psk(conn, actor, host)   new preshared keys for every pair, or every pair of one host, at the next plan (a key rotation
                                   asks for this too); both ends are staged
    psk_pairs(conn) / pairs_without_psk(conn)   each pair and whether both ends hold its preshared key, for the page and the inventory
    via(conn, host, port)          the host's address on the network, for a connection from here that can go over it
    paths(conn)                    relay paths (ringpath.py): what each member's path probe saw, which relay each pair with the
                                   controller would take, and the relays staged for it; set_measure() and set_relay() say who probes
                                   and relays. It only reads: keep_paths(), each minute and after a reading, keeps choose()'s hysteresis
    relay_work, paths_section      what a relay member carries (the sfnet-relay step), and the signed paths of the directory

Nothing here reaches a host. A plan is a change plan like any other: a person reads it, confirms their password and runs it.
A member's key is taken from a reading once, when it joins. A different key on an active member afterwards is never accepted
here: it is a finding (`key_changed`), because it is either a rotation nobody planned or another machine. The one way a key
changes is a rotation a person asked for: then, and only then, the next key the host made is taken from a reading, once.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import re
import time

from . import alerts, changes, overlays, ringpath, secretstore, security, sfcontroller, sfnet
from .db import Conn
from .when import now_text

KEY = 'sfnet'
NAME = re.compile(r'[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?){0,8}')
# The networks kept with these helpers, each under a setting of its own, and the words a person reads for it. 'sfnet' is the storage
# and management network; 'sfedge' is SF Edge's (docs/superpowers/specs/2026-12-12-sf-edge-design.md), whose own copy is the edge
# controller's (storageforge_edge/edgenet.py). The main controller keeps one under 'sfedge' only as it is read back from there.
NETWORKS = {'sfnet': 'the storage network', 'sfedge': 'the edge network'}
IFACE_OF = {'sfnet': sfnet.IFACE_RE, 'sfedge': re.compile(r'sfe-[0-9a-f]{8}')}


def _named(key: str) -> str:
    if key not in NETWORKS:
        raise ValueError(f'{key!r} is not a network this controller keeps')
    return NETWORKS[key]


DEVICE_COLUMNS = ('id', 'username', 'name', 'public_key', 'key_made_here', 'address_a', 'address_b', 'hub_a', 'hub_b', 'profile_a_at', 'profile_b_at',
                  'profile_a_key', 'profile_b_key', 'created', 'created_by', 'revoked')


def account_lapse(conn: Conn, username: str) -> str | None:
    """Why the person a device was enrolled for may not have one now: no such account, the account is off, or its role no longer
    holds sfnet.devices. None when they may."""
    from . import users
    row = conn.dicts('SELECT role, disabled_at FROM users WHERE lower(username) = lower(:n)', {'n': str(username or '')})
    if not row:
        return f'there is no account {username}'
    if row[0]['disabled_at']:
        return f'the account {username} is turned off'
    if 'sfnet.devices' not in users.permissions_of(conn, row[0]['role']):
        return f'the role of {username}, {row[0]["role"]}, does not hold operator devices'
    return None


def device_rows(conn: Conn) -> list[dict]:
    """Every operator device on record (sfnetdevices.py), revoked ones too, oldest first. `suspended` says why its person may not have
    one now (account_lapse): such a device is not in use (sfnet.devices), so the next device plan takes it off its hubs, and it is
    back once the account is."""
    rows = conn.dicts(f'SELECT {", ".join(DEVICE_COLUMNS)} FROM sfnet_operators ORDER BY id')
    lapse: dict = {}
    for d in rows:
        if d['username'] not in lapse:
            lapse[d['username']] = account_lapse(conn, d['username'])
        d['suspended'] = None if d['revoked'] else lapse[d['username']]
    return rows


def load(conn: Conn, key: str = KEY) -> dict | None:
    """The network. The storage network comes with the operator devices on record as `devices`: they are rows of their own, and
    _save never stores them. The edge network has none."""
    _named(key)
    network = alerts.get_setting(conn, key) or None
    if network is None:
        return None
    if key != KEY:
        return network
    return {**network, 'devices': device_rows(conn)}


def _save(conn: Conn, network: dict, actor: str, key: str = KEY):
    _named(key)
    alerts.set_setting(conn, key, {k: v for k, v in network.items() if k != 'devices'}, actor[:60])



def _network(conn: Conn, key: str = KEY) -> dict:
    network = load(conn, key)
    if network is None:
        raise sfnet.NetworkError(f'there is no {_named(key).removeprefix("the ")} yet')
    return network


def in_use(conn: Conn) -> list[str]:
    """Every address and route the scanned hosts have, as their last network reading saw them."""
    from . import netfacts
    out = []
    for (name,) in conn.all('SELECT hostname FROM hosts'):
        facts = netfacts.reading(conn, name) or {}
        for i in facts.get('interfaces') or []:
            if i.get('name') == sfnet.INTERFACE:
                continue
            out += [f'{a.get("ip")}/{a.get("prefix")}' for a in i.get('addresses') or [] if a.get('ip') and a.get('prefix') is not None]
        out += [str(r.get('dst')) for r in facts.get('routes') or [] if isinstance(r, dict) and r.get('dst') and r.get('dst') != 'default']
    return out


def create(conn: Conn, actor: str, range_: str | None = None, topology: str = 'mesh',
           iface: str | None = None, port: int | None = None, key: str = KEY) -> dict:
    """key: the setting the network is kept under (NETWORKS). A network other than sfnet never takes a range another one has."""
    name = _named(key)
    if iface is not None and not IFACE_OF[key].fullmatch(str(iface)):
        raise sfnet.NetworkError(f'interface {iface!r} is not a name {name} uses')
    with conn.tx():
        if load(conn, key) is not None:
            raise sfnet.NetworkError(f'{name} already exists')
        others = [n['range'] for k in NETWORKS if k != key and (n := load(conn, k))]
        network = sfnet.new(in_use(conn) + others, range_ or None, topology, iface=iface if key == KEY else None, port=port)
        if iface is not None and key != KEY:
            network['iface'] = str(iface)
        _save(conn, network, actor, key)
    return network


def _normalize_endpoint(where: str | None) -> str | None:
    if not where:
        return None
    s = str(where).strip()
    if s.startswith('[') and s.endswith(']'):
        s = s[1:-1].strip()
    return s or None


def _callable(where: str) -> bool:
    """A host name, IPv4 address, or IPv6 address (with or without []), and no port."""
    clean = _normalize_endpoint(where) or ''
    try:
        ip = ipaddress.ip_address(clean)
        return not (ip.is_unspecified or ip.is_multicast or ip.is_link_local)
    except ValueError:
        return bool(NAME.fullmatch(where)) and not where.replace('.', '').isdigit()


def _called_at(conn: Conn, host: str) -> str | None:
    row = conn.all('SELECT ssh_host, ip_address FROM hosts WHERE hostname = :h', {'h': host})
    return (row[0][0] or row[0][1] or None) if row else None


def join(conn: Conn, host, actor: str, endpoint: str | None = None, hub: bool = False, reachable: bool = True, key: str = KEY) -> dict:
    """endpoint: where the other members call this host; by default the address scans reach it at. reachable=False: nobody can
    call it (it is behind a NAT of its own), so it calls the others and keeps the path open."""
    name = security.known_host(conn, host)
    with conn.tx():
        network = _network(conn, key)
        where = _normalize_endpoint(endpoint) if endpoint else (_called_at(conn, name) if reachable else None)
        if where and not _callable(where):
            raise sfnet.NetworkError('where to call it is a host name, IPv4 or IPv6 address, without a port')
        member = dict(sfnet.join(network, name, where if reachable else None, hub))
        _save(conn, network, actor, key)
    return member


def _guard(conn: Conn, before: dict, after: dict, what: str) -> None:
    """The lockdown's dependency guard (lockdown.guard): a change that takes a locked host below two ways in, or leaves locked hosts
    with no operator device, hub or membership, is refused, as a NetworkError."""
    from . import lockdown
    try:
        lockdown.guard(conn, before, after, what)
    except lockdown.LockdownError as exc:
        raise sfnet.NetworkError(str(exc)) from None


def _no_move_while_locked(conn: Conn, what: str) -> None:
    """The controller's key and addresses are written into every locked host's lockdown (its admin rule, its lifeline's
    configuration, its negative test): moving the controller or changing its key is refused while any host is locked."""
    from . import lockdown
    locked = lockdown.locked_hosts(conn)
    if locked:
        raise sfnet.NetworkError(f'{what} is refused while {", ".join(locked[:5])}{" and others" if len(locked) > 5 else ""} '
                                 f'{"is" if len(locked) == 1 else "are"} under lockdown: their lockdown names the controller\'s key and addresses. '
                                 'Take the lockdown off first (Unlock all), then enforce again')


def leave(conn: Conn, host, actor: str, key: str = KEY) -> dict:
    with conn.tx():
        network = _network(conn, key)
        before = copy.deepcopy(network)
        name = next((m['host'] for m in network['members'] if m['host'].lower() == str(host or '').strip().lower()), str(host or ''))
        homed = sorted({d['name'] for d in sfnet.devices(network) for s in ('a', 'b') if d.get(f'hub_{s}') == name})
        if homed:
            # a path through a member that is gone is a path nobody is told is gone
            raise sfnet.NetworkError(f'{name} is the access hub of operator device{"s" if len(homed) > 1 else ""} {", ".join(homed)}: revoke '
                                     f'{"them" if len(homed) > 1 else "it"} and enrol again through another hub first')
        subnets = [r['subnet'] for r in sfnet.gateway_records(network, name)]
        if subnets:
            # a gateway that is gone keeps its subnet on record as carried by nobody, and its rules on the host
            raise sfnet.NetworkError(f'{name} is a management gateway of {", ".join(subnets)}: take it off as the gateway first')
        member = dict(sfnet.revoke(network, name))
        if key == KEY:
            _guard(conn, before, network, f'taking {name} off the storage network')
        _save(conn, network, actor, key)
    return member


def seen(conn: Conn, network: dict) -> dict:
    """{host: its WireGuard interfaces} for each member a reading exists for. A host whose reading had no `wg` is {host: []}. The
    controller's own comes from its link (sfcontroller.py), which reports the same lines a scan reads."""
    out = {}
    for m in network['members']:
        if '(revoked' in m['host']:
            continue
        if m['host'] == sfcontroller.NAME:
            mine = sfcontroller.reading()
            if mine is not None:
                out[m['host']] = mine
            continue
        reading = security.measurement(conn, m['host'], 'infra')
        if reading is not None:
            out[m['host']] = (reading.get('access') or {}).get('wireguard') or []
    return out


def observe(conn: Conn, actor: str = 'reading') -> list[str]:
    """What the readings may change, and nothing else may: a pending member whose interface was read becomes active with that key;
    a member a person asked to rotate gets the next key its host made; a member whose interface now uses its next key has switched.
    Returns the hosts something was taken for. A key that fits none of the three is left to status() to report."""
    network = load(conn)
    if network is None or not any(m['state'] == 'pending' or m.get('rotation') or m.get('next_public_key') for m in network['members']):
        return []
    readings = seen(conn, network)
    if not _take(network, readings):
        return []
    with conn.tx():
        # Read again inside the transaction: a join, leave or rotation committed since the first read must not be saved over.
        network = load(conn)
        took = _take(network, readings) if network is not None else []
        if took:
            _save(conn, network, actor)
    return took


def _take(network: dict, readings: dict) -> list[str]:
    """Apply what the readings may change to this network, and return the hosts something was taken for."""
    took = []
    for m in network['members']:
        iface = sfnet._seen(readings.get(m['host']), sfnet.iface_of(network)) if m['state'] != 'revoked' else None
        if not iface or not iface.get('public_key'):
            continue
        try:
            if m['state'] == 'pending':
                sfnet.set_key(network, m['host'], iface['public_key'])
            elif m.get('next_public_key') and iface['public_key'] == m['next_public_key']:
                sfnet.rotated(network, m['host'])
            elif m.get('rotation') == 'asked' and not m.get('next_public_key') and iface.get('next_public_key') and iface['public_key'] == m['public_key']:
                sfnet.rotate(network, m['host'], iface['next_public_key'])
            else:
                continue
            took.append(m['host'])
        except sfnet.NetworkError:
            pass                      # a key another member already has: nothing is taken, and status() says why
    return took


def _stage(network: dict, m: dict, readings: dict) -> dict | None:
    """Where a member's rotation stands, for the page: what the next plan does about it, and who it waits for."""
    if m['state'] != 'active' or not (m.get('rotation') or m.get('next_public_key')):
        return None
    if not m.get('next_public_key'):
        iface = sfnet._seen(readings.get(m['host']), sfnet.iface_of(network))
        refused = bool(iface and iface.get('next_public_key'))             # observe() would have taken it
        return {'step': 'key refused' if refused else 'make the key', 'waiting': []}
    waiting = sfnet.waiting_for(network, m['host'], readings)
    return {'step': 'tell the peers', 'waiting': waiting} if waiting else {'step': 'switch', 'waiting': []}


def _controller_want(network: dict, readings: dict, psk: dict | None = None, ui: dict | None = None) -> str | None:
    """What the controller's link should be asked for now, or None when the controller is not a member through a link. psk: {peer
    host: the vault secret of that pair's preshared key}, which the want file names and the link finds beside it (psk_files). ui: the
    lock of the controller's own UI (lockdown.ui_section), written as the want file's uilock section."""
    name = sfcontroller.NAME
    me = sfnet.member(network, name) if network.get('controller') == name else None
    if me is None:
        return None
    then, ready = sfnet.after_switch(network, readings)
    iface = sfnet._seen(readings.get(name), sfnet.iface_of(network))
    rotation = None
    if me['state'] == 'active':
        if me.get('next_public_key'):
            rotation = ('switch', me['next_public_key']) if name in ready else ('prepare', None)
        elif me.get('rotation') == 'asked':
            rotation = ('prepare', None)
        elif iface and iface.get('next_public_key'):
            rotation = ('cancel', None)
    # its peers are worked out as a host's are: against the network as it is once those ready to switch have
    return sfcontroller.want(network, me, sfnet.desired_peers(then, name) if me['state'] == 'active' else [], rotation, psk=psk,
                             ui=ui if me['state'] == 'active' else None)


def _ui_section(conn: Conn, network: dict) -> dict | None:
    from . import lockdown
    return lockdown.ui_section(conn, network)


def link_path_conf(conn: Conn, network: dict) -> str | None:
    """The path probe's configuration for the controller's link (sfcontroller.LINK, version 3 and later runs it): its peers, and the
    pairs it is the caller of with their relays, from the paths the controller signs. None while the network does not measure."""
    if network.get('controller') != sfcontroller.NAME or not relay_of(network)['measure']:
        return None
    ring = ring_of(network, conn)
    me = ring['nodes'].get(sfcontroller.NAME)
    if me is None:
        return None
    ring['nodes'][sfcontroller.NAME] = {**me, 'agent': True}
    steer = steer_of(current_paths(conn, network), network, sfcontroller.NAME)
    return ringpath.agent_conf(ring, sfcontroller.NAME, sfnet.INTERFACE, sfcontroller.PATH_STATE, relay_of(network)['policy'], steer=steer or None)


def controller(conn: Conn) -> dict:
    """The controller's own end. member: the member it is, the link's (sfcontroller.NAME) or the scanned host it runs on. For the
    link: whether one is there and running, what it last could not do, and whether what it was asked for is what it should be. old:
    the link is from an earlier release (sfcontroller.OLD_LINK says what to do), and remedy says it."""
    network = load(conn)
    said = sfcontroller.report()
    out = {'configured': said['configured'], 'running': said['running'], 'error': said['error'], 'member': None, 'link': False, 'pending': False,
           'version': said['version'], 'old': said['old'], 'remedy': sfcontroller.OLD_LINK if said['old'] else None}
    if network is None or not network.get('controller'):
        return out
    out['member'], out['link'] = network['controller'], network['controller'] == sfcontroller.NAME
    out['pending'] = out['link'] and out['configured'] and _controller_want(network, seen(conn, network), _psk_of(conn).get(sfcontroller.NAME),
                                                                            _ui_section(conn, network)) != sfcontroller.wanted()
    return out


def controller_on(conn: Conn, host, actor: str) -> dict:
    """The controller runs on this member, a scanned host, and uses that host's interface: there is no link, and the host is
    planned like any other. host None: the controller is on no member. Refused while the controller is a member through its link."""
    with conn.tx():
        network = _network(conn)
        mine = sfnet.member(network, sfcontroller.NAME)
        if network.get('controller') == sfcontroller.NAME and mine and mine['state'] != 'revoked':
            raise sfnet.NetworkError('the controller is on the network through its link: remove that member first')
        _no_move_while_locked(conn, 'moving the controller')
        if host is None:
            network['controller'] = None
            _save(conn, network, actor)
            return {'host': None}
        m = next((x for x in network['members'] if x['host'].lower() == str(host).strip().lower() and x['state'] != 'revoked' and x['host'] != sfcontroller.NAME), None)
        if m is None:
            raise sfnet.NetworkError(f'{host} is not a member')
        network['controller'] = m['host']
        _save(conn, network, actor)
    return dict(m)


def join_controller(conn: Conn, actor: str, endpoint: str | None = None, hub: bool = False) -> dict:
    """The controller as a member of its own, through its link. endpoint: where hosts call it (in Docker, the Docker host's
    address, with the UDP port published); without one the controller calls the hosts and keeps the paths open."""
    if not sfcontroller.configured():
        raise sfnet.NetworkError('this controller was not started with a link for the storage network: see docs/infrastructure-map.md')
    where = _normalize_endpoint(endpoint)
    if where and not _callable(where):
        raise sfnet.NetworkError('where to call it is a host name, IPv4 or IPv6 address, without a port')
    with conn.tx():
        network = _network(conn)
        if network.get('controller') != sfcontroller.NAME:
            _no_move_while_locked(conn, 'moving the controller onto its link')
        member = dict(sfnet.join(network, sfcontroller.NAME, where, hub))
        network['controller'] = sfcontroller.NAME
        _save(conn, network, actor)
    return member


def apply_controller(conn: Conn, actor: str, open_vault=None) -> dict:
    """Hand the link what the controller's interface should be. This is the controller's half of a plan: the link makes the
    interface and the key, and sets the peers and their preshared keys. The keys are released from the vault for the link
    (step sfnet-link) and written beside the want file, readable by the link and the controller only; a key no peer names any
    more is removed. Returns {'changed': whether anything was asked that had not been before}."""
    observe(conn)
    network = _network(conn)
    if _controller_want(network, {}) is None:
        raise sfnet.NetworkError('the controller is not on the network through a link')
    _ensure_psk(conn, network, actor, open_vault, only=sfcontroller.NAME)
    refs = _psk_of(conn).get(sfcontroller.NAME) or {}
    text = _controller_want(network, seen(conn, network), refs, _ui_section(conn, network))
    named = sorted({ref for line in text.splitlines() if line.startswith('p\t') for ref in line.split('\t')[5:6] if ref != '-'})
    values = {}
    try:
        if named:
            with _opened(open_vault) as v:
                for ref in named:
                    values[ref] = v.credential(ref, host=sfcontroller.NAME, step='sfnet-link')['password']
        sfcontroller.write_psk(values)             # before the want file, so the link never meets a name with no key beside it
    finally:
        values.clear()
    changed = text != sfcontroller.wanted()
    if changed:
        sfcontroller.write(text)
    probe = link_path_conf(conn, network)
    if probe != sfcontroller.wanted_path():
        sfcontroller.write_path(probe)
        changed = True
    out = {'changed': changed, 'peers': sum(1 for line in text.splitlines() if line.startswith('p\t'))}
    if text.startswith('v\t2') and sfcontroller.report()['old']:
        # written all the same: a link from before preshared keys refuses this file rather than set the peers without them
        out['warning'] = f'the controller\'s peers have preshared keys, and {sfcontroller.OLD_LINK}'
    return out


def rotate(conn: Conn, host, actor: str, cancel: bool = False) -> dict:
    """A person asks for a member's key to change, or takes that back before the host has switched. This alone lets a new key be
    taken from a reading, once."""
    with conn.tx():
        network = _network(conn)
        name = next((m['host'] for m in network['members'] if m['host'].lower() == str(host or '').strip().lower()), str(host or ''))
        if not cancel and name == network.get('controller'):
            _no_move_while_locked(conn, 'rotating the controller\'s key')
        member = dict(sfnet.cancel_rotation(network, name) if cancel else sfnet.ask_rotation(network, name))
        _save(conn, network, actor)
        if not cancel:              # a member's key rotates: its pairs get new preshared keys at the next plan, both ends staged
            _renew(conn, network, name, actor)
    return member


def status(conn: Conn) -> dict:
    observe(conn)
    network = load(conn)
    if network is None:
        return {'network': None, 'members': [], 'controller': controller(conn)}
    readings = seen(conn, network)
    confirmed = sfnet.confirm(network, readings)
    members = []
    for m in network['members']:
        iface = sfnet._seen(readings.get(m['host']), sfnet.iface_of(network))
        row = {**m, **(confirmed.get(m['host']) or {'state': m['state'], 'confirmed': [], 'missing': [], 'unknown': [], 'key_changed': False})}
        row['rotation'], row['is_controller'], row['link'] = _stage(network, m, readings), m['host'] == network.get('controller'), m['host'] == sfcontroller.NAME
        if m['state'] == 'pending' and iface and iface.get('public_key'):
            row['state'] = 'key refused'           # observe() would have taken it: another member holds the same key
        if m['state'] == 'revoked':
            row['still_up'] = iface is not None
        # a next key waiting on a host nobody asked to rotate: not taken, and said
        row['key_unasked'] = bool(m['state'] == 'active' and not m.get('rotation') and not m.get('next_public_key') and iface and iface.get('next_public_key'))
        members.append(row)
    return {'network': {k: network[k] for k in ('range', 'port', 'topology')}, 'interface': sfnet.iface_of(network), 'members': members, 'controller': controller(conn),
            'label': overlays.label('storageforge'), 'psk': {'pairs': psk_pairs(conn, network, readings), 'renew': sorted(_psk_state(conn)['renew'])}}


def _forwarding(conn: Conn, host: str):
    """1 or 0 as the host's last infra reading says net.ipv4.ip_forward is, None when there is no reading or it did not say."""
    reading = security.measurement(conn, host, 'infra')
    return ((reading or {}).get('access') or {}).get('ip_forward')


def placed(network: dict, readings: dict) -> dict:
    """The network with each operator device's paths cut to the ones its hub already has, as the last reading of that hub shows:
    the device's key as a peer with that path's /32. Only the operator device plan places a path (sfnetdevices.plan), because only it
    brings the hub's forward rules with it under a rollback timer; any other plan keeps what is placed and adds nothing."""
    ifname = sfnet.iface_of(network)
    out = []
    for d in network.get('devices') or []:
        d = dict(d)
        for side in ('a', 'b'):
            hub = d.get(f'hub_{side}')
            iface = sfnet._seen(readings.get(hub), ifname) if hub else None
            if not any(isinstance(p, dict) and p.get('public_key') == d.get('public_key') and f'{d.get(f"address_{side}")}/32' in (p.get('allowed_ips') or [])
                       for p in (iface or {}).get('peers') or []):
                d[f'hub_{side}'] = None
        out.append(d)
    return {**network, 'devices': out}


def tasks(conn: Conn, devices: bool = False, staged_out: list | None = None, kept_out: list | None = None) -> list[dict]:
    """The steps of the plan, host by host: the interface where a host has none yet, the half of a rotation that is due, then its
    peers. A host that is ready to switch to its next key does so first, and its peers move its address to that key in the same
    plan. The controller's own member is not in a plan: its link is asked instead (apply_controller). devices: the operator device
    plan's own call, which places every device's paths; any other plan keeps only the paths already placed (placed()).
    While the network relays, a relay member whose ports are not the ones staged gets sfnet-relay, with a rollback timer; staged_out,
    a list, is given those allocations, which plan() keeps for the steps' scripts; kept_out, those of them kept only because a host
    under lockdown rests on them (lockdown.keep_for_locked)."""
    observe(conn)
    network = _network(conn)
    readings = seen(conn, network)
    if not devices:
        network = placed(network, readings)
    then, ready = sfnet.after_switch(network, readings)
    prefix = network['range'].split('/')[1]
    psk, restage = _psk_of(conn), _psk_restage(conn)
    ifname = sfnet.iface_of(network)
    infra = _infra(network, conn)
    ring = ring_of(network, conn, infra)
    want: list = []
    if relaying(network) or any(isinstance(x.get('relay_units'), dict) and x['relay_units'].get('ports') for x in network['members']):
        cring, _, _, _, _, choice = _choose(conn, network, int(time.time()))
        want, _ = _staged(network, cring, choice)
        # the guard's automatic side: an allocation a locked host's second path rests on stays (lockdown.keep_for_locked)
        from . import lockdown
        want, kept = lockdown.keep_for_locked(conn, network, [x for x in network.get('allocations') or [] if isinstance(x, dict)], want)
        if kept_out is not None:
            kept_out.extend(kept)
    if staged_out is not None:
        staged_out.extend(want)
    first, out = [], []
    doc = signed_paths(conn) if relaying(network) else None
    for m in network['members']:
        host = m['host']
        if '(revoked' in host or host == sfcontroller.NAME:
            continue
        iface = sfnet._seen(readings.get(host), ifname)
        interface = {'iface': ifname, 'address': f'{m["address"]}/{prefix}', 'port': str(network['port'])}
        if m['state'] == 'revoked':
            if iface is not None:
                out.append({'type': 'wg-interface', 'host': host, 'params': {**interface, 'state': 'absent'}})
            continue
        if iface is None:
            out.append({'type': 'wg-interface', 'host': host, 'params': {**interface, 'state': 'present'}})
        elif m['state'] == 'pending' and iface.get('public_key'):
            # observe() did not take this key, so another record holds it: a host that left and joined again before its old interface
            # was removed. The interface is made again, with a new key.
            out.append({'type': 'wg-interface', 'host': host, 'params': {**interface, 'state': 'absent'}})
            out.append({'type': 'wg-interface', 'host': host, 'params': {**interface, 'state': 'present'}})
        elif m['state'] == 'active':
            waits = iface.get('next_public_key')
            if host in ready and iface.get('public_key') != m['next_public_key']:
                first.append({'type': 'wg-rotate', 'host': host, 'params': {'iface': ifname, 'phase': 'switch', 'pubkey': m['next_public_key']}})
            elif m.get('rotation') == 'asked' and not m.get('next_public_key') and not waits:
                out.append({'type': 'wg-rotate', 'host': host, 'params': {'iface': ifname, 'phase': 'prepare'}})
            elif waits and not m.get('rotation') and not m.get('next_public_key'):
                out.append({'type': 'wg-rotate', 'host': host, 'params': {'iface': ifname, 'phase': 'cancel'}})
        # a member with no key yet has no peers and is nobody's peer: its peers are written by the plan after the reading that takes its key
        out += [{'type': s['kind'], 'host': host, 'params': {k: v for k, v in s['params'].items() if v != ''}}
                for s in sfnet.steps(then, host, readings.get(host), psk.get(host), restage.get(host, ()), (infra.get(host) or (None, None))[1])]
        out += _path_tasks(network, m, infra.get(host), ring)
        out += _relay_tasks(network, m, want)
        out += _steer_tasks(conn, network, m, infra.get(host), doc)
        # only where the reading says forwarding is off or unknown: the step also writes a drop-in, so a host that already forwards has nothing to plan.
        # An access hub of operator devices in a mesh forwards too, but its sfnet-rules step turns that on and back with its forward rules
        if m['state'] == 'active' and network.get('topology') == 'hub' and m.get('hub') and _forwarding(conn, host) != 1:
            out.append({'type': 'wg-forward', 'host': host, 'params': {'iface': ifname, 'range': network['range'], 'state': 'present'}})
    return first + out


# ── relay paths (ringpath.py; the ring design's phases 2 and 4: measured, then relayed) ──
RING_KEY = 'sfnet.ring'           # what choose() said last, for its hysteresis: per pair the mode, primary and a better relay waiting
DOMAIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._:-]{0,62}')


def relay_of(network: dict) -> dict:
    """network['relay']: whether the members run the path probe (measure), the relay ports, the policy, and the rollback timer of
    the relays' plan steps in minutes."""
    r = network.get('relay') if isinstance(network.get('relay'), dict) else {}
    roll = r.get('rollback') if type(r.get('rollback')) is int and 1 <= r['rollback'] <= 9999 else RELAY_ROLLBACK
    return {'measure': bool(r.get('measure')), 'ports': list(ringpath.RELAY_PORTS['sfnet']), 'policy': ringpath.policy_of(r.get('policy')),
            'rollback': roll}


RELAY_ROLLBACK = 10


def _infra(network: dict, conn: Conn) -> dict:
    """{member: (its last infra reading, when the controller took it)} for each active member but the controller's own."""
    from . import readings as taken
    out = {}
    for m in network['members']:
        if m['state'] != 'active' or m['host'] == sfcontroller.NAME:
            continue
        reading = security.measurement(conn, m['host'], 'infra')
        if reading:
            out[m['host']] = (reading, taken.last_at(conn, m['host'], 'infra'))
    return out


def _path_states(infra: dict, link: bool = False) -> tuple[dict, dict]:
    """({member: what its path probe saw}, {member: when the reading that carried it was taken}), from the readings _infra() gives.
    A state the reading could not parse (path: {'unreadable': True}) is in neither. link: the controller's link probes too, and what
    it wrote last is taken with the time it wrote it."""
    states, at = {}, {}
    for host, (reading, when) in infra.items():
        st = reading.get('path')
        if st and not st.get('unreadable'):
            states[host], at[host] = st, when
    if link:
        got = sfcontroller.path_state()
        if got is not None and got[0]['self'] == sfcontroller.NAME:
            states[sfcontroller.NAME], at[sfcontroller.NAME] = got
    return states, at


def probe_how(reading: dict | None, ssh_port) -> str:
    """How the peers of a member probe it: icmp where its reading shows the network's echo rule (sfnet-self-echo) or nothing that
    drops echo, else a TCP SYN to its SSH port (an answer or a refusal both count), where the storage network table without the
    echo rule, a storageforge-fwrules older than v2 or an input chain that drops by default would drop the pings."""
    from . import accessrules, inframeasure
    if not reading:
        return 'icmp'
    if 'sfnet-self-echo' in accessrules.counters_of(reading):
        return 'icmp'
    v = inframeasure.fwrules_version(reading)
    policy = (((reading.get('firewall') or {}).get('policies')) or {}).get('input')
    if accessrules.loaded(reading) or (v is not None and v < 2) or policy == 'drop':
        return f'tcp:{int(ssh_port or 22)}'
    return 'icmp'


def ring_of(network: dict, conn: Conn | None = None, infra: dict | None = None) -> dict:
    """The network as a ring (ringpath.sfnet_ring). With conn, each member is probed the way its last reading allows (probe_how)."""
    how = {}
    if conn is not None:
        infra = _infra(network, conn) if infra is None else infra
        ports = {r[0]: r[1] for r in conn.all('SELECT hostname, ssh_port FROM hosts')}
        how = {h: probe_how(reading, ports.get(h)) for h, (reading, _) in infra.items()}
    return ringpath.sfnet_ring(network, sfcontroller.NAME, how=how, link_agent=link_probes(network))


def link_probes(network: dict) -> bool:
    """Whether the controller's link runs the path probe: a link of version 3 or later, running, while the network measures."""
    if network.get('controller') != sfcontroller.NAME or not relay_of(network)['measure']:
        return False
    said = sfcontroller.report()
    return bool(said['running'] and (said['version'] or 0) >= sfcontroller.LINK_PROBE)


def relaying(network: dict) -> bool:
    """Whether the network relays: it measures, and a member has the relay role. Then the members' probes steer by the signed paths
    they take, the relays' ports are staged by the network plan, and the directory carries the paths."""
    return relay_of(network)['measure'] and any(m.get('relay') and m.get('state') == 'active' and m['host'] != sfcontroller.NAME
                                                for m in network.get('members') or [])


def path_conf(network: dict, host: str, conn: Conn | None = None, ring: dict | None = None) -> str | None:
    """The path probe's configuration for this member, or None when it is not an active member with a key, or its name is not one
    the probe can carry (ringpath.unprobed)."""
    ring = ring if ring is not None else ring_of(network, conn)
    if host not in ring['nodes'] or host == sfcontroller.NAME or host in ringpath.unprobed(ring):
        return None
    return ringpath.agent_conf(ring, host, sfnet.iface_of(network), ringpath.STATE_FILE, relay_of(network)['policy'],
                               steer_file=ringpath.STEER_FILE if relaying(network) else None)


def _path_tasks(network: dict, m: dict, infra: tuple | None, ring: dict) -> list[dict]:
    """sfnet-path for an active member while the network measures and its probe does not run the configuration wanted, or is a
    program older than this release's (its state's agent version below ringpath.VERSION: the step puts the new one in place and
    restarts it, so a probe installed before learn lines, or before their clock-free slots, is upgraded in place), and absent where
    it runs while the network does not measure. What runs is what the last reading's state says (its conf hash and version), or what
    the last apply put in place (m['path_probe'], record_path) while no reading has been taken since. Nothing for a member whose reading
    says it has no systemd: its peers probe it."""
    if m['state'] != 'active' or not m.get('public_key'):
        return []
    reading, when = infra or (None, None)
    have = (reading or {}).get('path')
    put = m.get('path_probe') if isinstance(m.get('path_probe'), dict) else {}
    since_put = when is None or type(put.get('at')) is not int or when > put['at']
    if relay_of(network)['measure']:
        if (reading or {}).get('init') == 'other':
            return []
        want = path_conf(network, m['host'], ring=ring)
        if not want:
            return []
        wid = ringpath.conf_id(want)
        current = bool(have) and (have.get('agent') or 1) >= ringpath.VERSION
        if (current and have.get('conf') == wid) or (put.get('conf') == wid and not since_put):
            return []
        return [{'type': 'sfnet-path', 'host': m['host'], 'params': {'state': 'present'}}]
    if (have is not None and not (put.get('conf') == '' and not since_put)) or put.get('conf'):
        return [{'type': 'sfnet-path', 'host': m['host'], 'params': {'state': 'absent'}}]
    return []


def signed_paths(conn: Conn) -> dict | None:
    """The payload of the directory signed last when it carries relay paths (and so both signatures), else None."""
    import json
    rec = cached_directory(conn)
    try:
        doc = json.loads(rec['directory_json']) if rec and rec.get('directory_json') else None
    except ValueError:
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get('paths'), dict) and type(doc.get('seq')) is int else None


def steer_file_of(doc: dict, host: str) -> str:
    """The steer file a member holds by the signed paths of this directory payload: the pairs it is the caller of, by the keys the
    directory lists; with none, only the seq and expiry, which clears what an older one steered."""
    keys = {p['host']: p.get('public_key') for p in doc.get('peers') or [] if isinstance(p, dict) and isinstance(p.get('host'), str)}
    eps = {p['host']: p.get('endpoint') for p in doc.get('peers') or [] if isinstance(p, dict) and isinstance(p.get('host'), str) and p.get('endpoint')}
    ring = {'nodes': {h: {'public_key': k} for h, k in keys.items()}}
    return ringpath.steer_text(ringpath.steer_lines(ring, steer_of(doc['paths'], {}, host, eps)), doc['seq'], int(doc.get('expires') or 0),
                               made_by='the sfnet-directory step')


def _steer_tasks(conn: Conn, network: dict, m: dict, infra: tuple | None, doc: dict | None) -> list[dict]:
    """sfnet-directory on a member whose probe steers by an older steer file than the signed paths, where it is the caller of a
    pair in them or its steer file still names an older seq: the step writes the directory and, from its ML-DSA-87-checked payload,
    the steer file. Only where the member's runner is known to verify ML-DSA-87: elsewhere the step would write no steer file, and
    paths() says so (steer_behind)."""
    if doc is None or m['state'] != 'active' or m['host'] == sfcontroller.NAME or not relay_of(network)['measure']:
        return []
    st = ((infra or (None,))[0] or {}).get('path')
    if not st or st.get('unreadable'):
        return []
    have = (st.get('paths') or {}).get('seq') or 0
    caller = any(e.get('caller') == m['host'] or (e.get('learn') and m['host'] in (e.get('pair') or [])) for e in doc['paths'].get('pairs') or []
                 if isinstance(e, dict))
    if have == doc['seq'] or not (caller or have):
        return []
    return [{'type': 'sfnet-directory', 'host': m['host'], 'params': {'state': 'present'}}] if _verifies_mldsa(conn, m['host']) else []


def _verifies_mldsa(conn: Conn, host: str) -> bool:
    """Whether the host's deploy runner last said its openssl verifies ML-DSA-87 (deploy.record_run_pq)."""
    from . import pqsign
    from .deploy import canonical
    row = pqsign.pinned(conn, 'deploy', canonical(conn, host))
    return bool(row and row.get('mldsa_capable'))


def steer_behind(conn: Conn, network: dict, infra: dict) -> list[str]:
    """The problems of the steer files: a caller in the signed paths whose probe steers by an older seq."""
    doc = signed_paths(conn)
    if doc is None or not relay_of(network)['measure']:
        return []
    out = []
    steering = set()
    for e in doc['paths'].get('pairs') or []:
        if isinstance(e, dict) and isinstance(e.get('caller'), str):
            steering |= {e['caller']} | (set(e.get('pair') or []) if e.get('learn') else set())     # both ends steer a learning pair
    for host in sorted(h for h in steering if isinstance(h, str)):
        if host == sfcontroller.NAME or host not in infra:
            continue
        st = (infra[host][0] or {}).get('path') or {}
        have = (st.get('paths') or {}).get('seq') or 0
        if have != doc['seq']:
            why = ('the next plan gives it the signed directory and its steer file' if _verifies_mldsa(conn, host) else
                   'its openssl cannot verify ML-DSA-87 (OpenSSL 3.5 or later can), so no steer file is written there: its relays are not used')
            out.append(f'{host}: its path probe steers by signed paths seq {have}, not seq {doc["seq"]}: {why}')
    return out


def record_path(conn: Conn, host: str, conf: str | None, actor: str = 'system', now: int | None = None) -> bool:
    """After an apply: the configuration the member's sfnet-path step put in place (its conf hash; '' once removed), so the plans
    that follow do not plan it again before a reading shows it."""
    with conn.tx():
        network = load(conn)
        m = sfnet.member(network, host) if network else None
        if m is None:
            return False
        m['path_probe'] = {'conf': conf or '', 'at': int(now if now is not None else time.time())}
        _save(conn, network, actor)
    return True


def set_measure(conn: Conn, on: bool, actor: str) -> dict:
    """Whether every member runs the path probe, in observe mode: it pings its peers and writes what it saw, and changes nothing.
    The next plan installs or removes it."""
    with conn.tx():
        network = _network(conn)
        before = copy.deepcopy(network)
        r = network.get('relay') if isinstance(network.get('relay'), dict) else {}
        network['relay'] = {**r, 'measure': bool(on)}
        if not on:
            _guard(conn, before, network, 'turning relaying off')
        _save(conn, network, actor)
    return relay_of(network)


def set_relay(conn: Conn, host, actor: str, relay: bool | None = None, domain: str | None = None) -> dict:
    """A member's relay role (opt-in per host, decision 5) and its failure domain (a site or an uplink: two relays of one pair are
    picked from different ones where they can be). While the network measures, the next plan puts relay ports on it (sfnet-relay)."""
    name = security.known_host(conn, host)
    with conn.tx():
        network = _network(conn)
        m = sfnet.member(network, name)
        if m is None or m['state'] == 'revoked':
            raise sfnet.NetworkError(f'{name} is not a member of the storage network')
        before = copy.deepcopy(network)
        if relay is not None:
            m['relay'] = bool(relay)
        if domain is not None:
            d = str(domain).strip()
            if d and not DOMAIN.fullmatch(d):
                raise sfnet.NetworkError('a failure domain is a short name: letters, digits, space, dot, colon, dash or underscore')
            if d:
                m['domain'] = d
            else:
                m.pop('domain', None)
        _guard(conn, before, network, f'taking the relay role from {name}' if relay is False else f'moving {name} to another failure domain')
        _save(conn, network, actor)
    return {'host': m['host'], 'relay': bool(m.get('relay')), 'domain': m.get('domain')}


def _choose(conn: Conn, network: dict, now: int) -> tuple:
    """(ring, infra, states, matrix, kept, choice): what choose() says now from the members' last readings and what it said last."""
    relay = relay_of(network)
    infra = _infra(network, conn)
    ring = ring_of(network, conn, infra)
    states, at = _path_states(infra, ring['nodes'].get(sfcontroller.NAME, {}).get('agent') is True)
    m = ringpath.matrix(states, now, relay['policy'], ring, at)
    kept = alerts.get_setting(conn, RING_KEY) or {}
    prev = dict(kept.get('choice') or {}) if isinstance(kept, dict) and isinstance(kept.get('choice'), dict) else {}
    # a pair its caller already steers through a relay is relayed, through that relay, as far as the hysteresis goes: the member acted
    # on its own probe (about 6 s) long before down_after, and the controller follows it rather than pulling it to another relay
    for node, st in states.items():
        for peer, p in (st.get('peers') or {}).items():
            k = ringpath.pair_key(node, peer)
            if p.get('mode') == 'relay' and p.get('via') and (prev.get(k) or {}).get('mode') != 'relay':
                prev[k] = {'mode': 'relay', 'primary': p['via'], 'better': None}
    choice = ringpath.choose(ring, m, prev, relay['policy'], now)
    return ring, infra, states, m, kept, choice


# addresses a relay never forwards to, unless it shares the callee's failure domain (the same site, the same LAN): private, shared
# (carrier-grade NAT), loopback, link-local, unique local, multicast, unspecified and reserved
LOCAL = tuple(ipaddress.ip_network(n) for n in ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
                                                 '192.168.0.0/16', '224.0.0.0/3', '::/127', '::ffff:0:0/96', 'fc00::/7', 'fe80::/10', 'ff00::/8'))


def target_refusal(ring: dict, relay: str, callee: str, learn: bool = False) -> str | None:
    """Why this relay may not forward to this callee's endpoint, or None: the controller's link (it runs no relay), an endpoint that
    is no IP address, two addresses of different families (an IPv4 relay never reaches an IPv6 endpoint), or an address the internet
    does not route unless the relay and the callee share a failure domain (else a relay would send UDP into a LAN of its own). A
    learning relay (learn: a pair with both ends behind NAT) sends to no endpoint of the network, only back to where the ends called
    it from, so only the link is refused."""
    r, c = ring['nodes'].get(relay) or {}, ring['nodes'].get(callee) or {}
    if r.get('kind') == 'link':
        return 'the controller\'s link runs no relay'
    if learn:
        return None
    got, mine = sfnet.split_endpoint(c.get('endpoint')), sfnet.split_endpoint(r.get('endpoint'))
    if not got or not mine or got[1] is None:
        return 'no address to forward to'
    to, at = ipaddress.ip_address(got[0]), ipaddress.ip_address(mine[0])
    if to.version != at.version:
        return f'{relay} is IPv{at.version} and {callee}\'s endpoint IPv{to.version}'
    if any(to in n for n in LOCAL if n.version == to.version) and not (r.get('domain') and r.get('domain') == c.get('domain')):
        return f'{callee}\'s endpoint {to} is not a public address, and {relay} is not in its failure domain'
    return None


def _staged(network: dict, ring: dict, choice: dict) -> tuple[list[dict], list[str]]:
    """(allocations, why some were refused): a port on each relay choose() ranks for every pair a relay could carry, staged ahead of
    need while the network relays; one already staged for the same pair and relay keeps its port and generation."""
    if not relaying(network):
        return [], []
    why, want = [], {}
    for k, c in choice.items():
        if not c['possible'] or not c['candidates']:
            continue
        keep = []
        for r in c['candidates']:
            t = target_refusal(ring, r, c['callee'], bool(c.get('learn')))
            if t:
                why.append(f'{r} for {c["a"]} and {c["b"]}: {t}')
            else:
                keep.append(r)
        if keep:
            want[k] = {**c, 'mode': 'relay', 'primary': keep[0], 'backups': keep[1:]}
    had = [x for x in network.get('allocations') or [] if isinstance(x, dict)]
    try:
        allocs = ringpath.allocations(ring, want, had)
    except ringpath.RingError as exc:
        return [], why + [str(exc)]
    allocs, refused = ringpath.checked(ring, allocs, {k for k, c in choice.items() if c['mode'] == 'relay'})
    return allocs, why + refused


def staged(conn: Conn, network: dict | None = None, now: int | None = None) -> tuple[list[dict], list[str]]:
    """What the network plan stages now (_staged): the allocations, and why some pairs or relays are left out."""
    network = network or _network(conn)
    ring, _, _, _, _, choice = _choose(conn, network, int(now if now is not None else time.time()))
    return _staged(network, ring, choice)


def relay_work(network: dict, relay: str) -> list[dict]:
    """What this relay member carries, from the allocations the last network plan staged: [{'port', 'to', 'pair', 'caller', 'callee',
    'gen', 'pin'}]. to is the callee's own endpoint from the network (never one learnt); pin the caller's address where it has a fixed
    one (no NAT), from which alone the port then takes datagrams. An allocation whose callee has no IP endpoint, or of another family
    than the relay's, is left out. A pair only a learning relay can carry has 'learn': True, no target and no pin, and 'keys': each
    end's public keys (its key, and its next one while it rotates), caller first: what the learning relay knows the ends by."""
    me = sfnet.member(network, relay)
    if me is None or me.get('state') != 'active' or not me.get('relay'):
        return []
    mine = sfnet.split_endpoint(sfnet.format_endpoint(me.get('endpoint'), 1)) if me.get('endpoint') else None
    out = []
    for x in network.get('allocations') or []:
        if not isinstance(x, dict) or x.get('relay') != relay or type(x.get('port')) is not int:
            continue
        lo, hi = ringpath.RELAY_PORTS['sfnet']
        callee, caller = sfnet.member(network, x.get('callee') or ''), sfnet.member(network, x.get('caller') or '')
        if not lo <= x['port'] <= hi or callee is None or caller is None:
            continue
        if x.get('learn'):
            keys = [[k for k in (m.get('public_key'), m.get('next_public_key')) if k and sfnet.WGKEY.fullmatch(k)] for m in (caller, callee)]
            if mine is None or not all(keys) or set(keys[0]) & set(keys[1]):
                continue
            out.append({'port': x['port'], 'to': None, 'learn': True, 'keys': keys, 'pair': x['pair'], 'caller': x['caller'],
                        'callee': x['callee'], 'gen': int(x.get('gen') or 1), 'pin': None})
            continue
        to = sfnet.format_endpoint(callee.get('endpoint'), callee.get('endpoint_port') or network['port'])
        got = sfnet.split_endpoint(to)
        if got is None or mine is None or (':' in got[0]) != (':' in mine[0]):
            continue
        pin = None
        if caller.get('endpoint') and not caller.get('nat'):
            c = sfnet.split_endpoint(sfnet.format_endpoint(caller['endpoint'], 1))
            pin = c[0] if c and (':' in c[0]) == (':' in got[0]) else None
        out.append({'port': x['port'], 'to': to, 'pair': x['pair'], 'caller': x['caller'], 'callee': x['callee'], 'gen': int(x.get('gen') or 1), 'pin': pin})
    return sorted(out, key=lambda x: x['port'])


def record_relay(conn: Conn, host: str, ports: list[int], sha: str | None = None, actor: str = 'system', now: int | None = None) -> bool:
    """After an apply: the relay ports the member's sfnet-relay step said run there, and the SHA-256 of what it was given: the signed
    paths name a relay's port only once it is in place, and the plans that follow do not plan the step again while it holds."""
    with conn.tx():
        network = load(conn)
        m = sfnet.member(network, host) if network else None
        if m is None:
            return False
        m['relay_units'] = {'ports': sorted({int(p) for p in ports}), 'sha': sha or '', 'at': int(now if now is not None else time.time())}
        _save(conn, network, actor)
    return True


def relay_sha(network: dict, relay: str) -> str | None:
    """The SHA-256 of what the sfnet-relay step gives this relay for the allocations the network holds (the units and the table it
    reports back as RELAY-UNITS), or None when it carries nothing."""
    from . import steps_sfnetpath
    import hashlib as _h
    work = relay_work(network, relay)
    return _h.sha256(steps_sfnetpath.relay_blob(work).encode()).hexdigest() if work else None


def _relay_tasks(network: dict, m: dict, want: list[dict]) -> list[dict]:
    """sfnet-relay for a relay member whose ports or their targets are not the ones staged, always with a rollback timer; absent
    where ports were put and none are staged now."""
    from . import steps_sfnetpath
    import hashlib as _h
    if m['state'] != 'active' or m['host'] == sfcontroller.NAME:
        return []
    put = m.get('relay_units') if isinstance(m.get('relay_units'), dict) else {}
    roll = str(relay_of(network)['rollback'])
    work = relay_work({**network, 'allocations': want}, m['host'])
    if work and m.get('relay'):
        sha = _h.sha256(steps_sfnetpath.relay_blob(work).encode()).hexdigest()
        if put.get('sha') == sha and put.get('ports') == [x['port'] for x in work]:
            return []
        return [{'type': 'sfnet-relay', 'host': m['host'], 'params': {'state': 'present', 'rollback': roll}}]
    if put.get('ports'):
        return [{'type': 'sfnet-relay', 'host': m['host'], 'params': {'state': 'absent', 'rollback': roll}}]
    return []


def paths_section(network: dict, ring: dict, choice: dict) -> dict | None:
    """The signed paths of the directory (sfnet.check_paths): per pair with relays in place, its caller and callee, whether it is
    relayed, the callee's own endpoint, whether its address answers a ping outside the tunnel, and its relays, the primary first when
    the controller relays the pair. Only allocations the last plan staged whose relay said its port is in place, and that validate()
    still takes. None when there are none."""
    if not relaying(network):
        return None
    relayed = {k for k, c in choice.items() if c['mode'] == 'relay'}
    allocs, current = [], {}
    for x in network.get('allocations') or []:
        c = choice.get(x.get('pair')) if isinstance(x, dict) else None
        r = sfnet.member(network, x.get('relay') or '') if c else None
        put = (r or {}).get('relay_units') if isinstance((r or {}).get('relay_units'), dict) else {}
        # in place as these allocations have it: the ports and where each forwards, not only that a port of that number runs there
        if r is not None and r['host'] not in current:
            current[r['host']] = bool(put.get('sha')) and put.get('sha') == relay_sha(network, r['host'])
        if c is None or not c['possible'] or c['caller'] != x.get('caller') or not current.get((r or {}).get('host')) \
                or x['port'] not in (put.get('ports') or []) \
                or ringpath.eligible(ring, x['relay'], c['a'], c['b']) or target_refusal(ring, x['relay'], c['callee'], bool(c.get('learn'))) \
                or bool(x.get('learn')) != bool(c.get('learn')):
            continue
        allocs.append(x)
    allocs, _ = ringpath.checked(ring, allocs, relayed)
    by_pair: dict = {}
    for i, x in enumerate(allocs):
        by_pair.setdefault(x['pair'], []).append((i, x))
    pairs = []
    for key in sorted(by_pair):
        c = choice[key]
        direct = ring['nodes'][c['callee']].get('endpoint')
        if not ringpath.endpoint_ok(direct):
            if not c.get('learn'):
                continue
            direct = None                  # a learning pair's callee may have no endpoint at all: both ends call the relay
        xs = [x for _, x in sorted(by_pair[key], key=lambda ix: (0 if c['mode'] == 'relay' and ix[1]['relay'] == c['primary'] else 1, ix[0]))]
        relays = [{'relay': x['relay'], 'endpoint': ep, 'port': x['port'], 'gen': int(x.get('gen') or 1),
                   **({'near': True} if sfnet.relay_near(network, x['relay'], c['callee']) else {})}
                  for x in xs[:sfnet.MAX_PATH_RELAYS] if (ep := sfnet.relay_endpoint(network, x['relay'], x['port']))]
        if relays:
            pairs.append({'pair': [c['a'], c['b']], 'caller': c['caller'], 'callee': c['callee'], 'mode': c['mode'], 'direct': direct,
                          'underlay': None, 'relays': relays,
                          **({'learn': True, 'anchor': ringpath.learn_anchor(c['caller'], c['callee'], sfcontroller.NAME)} if c.get('learn') else {})})
    if not pairs:
        return None
    pol = relay_of(network)['policy']
    return sfnet.check_paths({'policy': {k: pol[k] for k in ('probe_every', 'misses', 'up_after', 'trial_backoff')}, 'pairs': pairs})


def current_paths(conn: Conn, network: dict | None = None, now: int | None = None) -> dict | None:
    """paths_section() as choose() says now."""
    network = network or _network(conn)
    ring, _, _, _, _, choice = _choose(conn, network, int(now if now is not None else time.time()))
    return paths_section(network, ring, choice)


def steer_of(section: dict | None, network: dict, host: str, endpoints: dict | None = None) -> dict:
    """What a node steers by, from a paths section: the pairs it is the caller of, as agent_conf takes them, and on either end a pair
    only a learning relay can carry ({'learn': True, 'via': ..., and with the paths' anchor, 'anchor': whether this end is it and
    'direct': the other end's own endpoint when both ends have one, else None}). endpoints: {member: its endpoint as the directory
    gives it}; by default from the network."""
    if endpoints is None:
        endpoints = {m['host']: sfnet.format_endpoint(m.get('endpoint'), m.get('endpoint_port') or network.get('port'))
                     for m in network.get('members') or [] if m.get('endpoint') and m.get('state') == 'active'}
    out = {}
    for e in (section or {}).get('pairs') or []:
        if e.get('learn') and host in e['pair']:
            other = e['callee'] if e['caller'] == host else e['caller']
            out[other] = {'learn': True, 'via': [(r['relay'], r['endpoint']) for r in e['relays']]}
            if 'anchor' in e:
                out[other].update(anchor=e['anchor'] == host, direct=endpoints.get(other) if endpoints.get(host) else None)
        elif e['caller'] == host:
            out[e['callee']] = {'direct': e['direct'], 'underlay': e.get('underlay'), 'via': [(r['relay'], r['endpoint']) for r in e['relays']]}
    return out


def drill_lines(network: dict, host: str) -> list[str]:
    """For the sfnet-path-drill step: a line per peer this member is the caller of with a relay staged (peer KEY ADDRESS NAME), a
    line per pair only a learning relay can carry whose anchor this member is (learn KEY ADDRESS HOLD NAME: both ends steer such a
    pair, and the other end comes round to the relay the drill holds this one on within HOLD seconds), and each of those relays'
    failure domains (domain RELAY DOMAIN), so relays in one domain count as one path."""
    out, relays, learning = [], set(), {}
    for x in network.get('allocations') or []:
        if not isinstance(x, dict):
            continue
        if x.get('learn'):
            if ringpath.learn_anchor(x.get('caller'), x.get('callee'), sfcontroller.NAME) != host or host not in (x.get('caller'), x.get('callee')):
                continue
            other = sfnet.member(network, x['caller'] if x.get('callee') == host else x.get('callee') or '')
            if other and other.get('public_key') and other['state'] == 'active':
                learning.setdefault(other['host'], (other, []))[1].append(x.get('relay'))
                relays.add(x.get('relay'))
            continue
        if x.get('caller') != host:
            continue
        callee = sfnet.member(network, x.get('callee') or '')
        if callee and callee.get('public_key') and callee['state'] == 'active':
            line = f'peer {callee["public_key"]} {callee["address"]} {callee["host"]}'
            if line not in out:
                out.append(line)
        relays.add(x.get('relay'))
    pol = relay_of(network)['policy']
    for name in sorted(learning):
        other, rs = learning[name]
        hold = ringpath.learn_hold(min(len(set(rs)), sfnet.MAX_PATH_RELAYS), pol['probe_every'], pol['misses'])
        out.append(f'learn {other["public_key"]} {other["address"]} {hold} {other["host"]}')
    for r in sorted(x for x in relays if x):
        d = (sfnet.member(network, r) or {}).get('domain')
        if d and ' ' not in str(r) and DOMAIN.fullmatch(str(d)) and ' ' not in str(d):
            out.append(f'domain {r} {d}')
    return out


def keep_paths(conn: Conn, now: int | None = None) -> bool:
    """Keep what choose() says now for its hysteresis, when it changed: from the controller's minute loop (server.security_pass),
    so the hysteresis moves with time and not with who looks. True when it was written."""
    now = int(now if now is not None else time.time())
    network = load(conn)
    if network is None:
        return False
    _, _, _, _, kept, choice = _choose(conn, network, now)
    if ringpath.kept(choice) == (kept or {}).get('choice'):
        return False
    alerts.set_setting(conn, RING_KEY, {'choice': ringpath.kept(choice), 'at': now}, 'paths')
    return True


def tick_paths(db) -> bool:
    """keep_paths() for the controller's minute loop. A failure is traced and the next minute tries again."""
    from . import errlog
    conn = db.connect()
    try:
        return keep_paths(conn)
    except Exception:                              # noqa: BLE001  measurement never holds up the loop
        errlog.trace()
        return False
    finally:
        conn.close()


def paths(conn: Conn, now: int | None = None) -> dict:
    """The relay paths of the storage network: each member's probe as its last reading carried it, the matrix of pairs, per pair
    with the controller whether it is relayed and through which relays (ringpath.choose), and while the network relays, the relay
    ports the last plan staged (relays: whether each is in place on its relay, and so in the signed paths) and the problems of what
    would be staged now. A pair is switched by its caller's probe, from the paths of the directory it pulled last, not from here:
    nothing is written here, and keep_paths() keeps the hysteresis. The readings come every 6 hours unless a host is read sooner, so
    a row is often stale: then it is shown, and choose() does not act on it."""
    now = int(now if now is not None else time.time())
    network = load(conn)
    if network is None:
        return {'network': None, 'observe': True, 'relaying': False, 'measure': False, 'nodes': [], 'matrix': [], 'pairs': [], 'allocations': [],
                'relays': [], 'problems': []}
    relay = relay_of(network)
    ring, infra, states, m, _, choice = _choose(conn, network, now)
    try:
        allocs, problems = ringpath.checked(ring, ringpath.allocations(ring, choice))
    except ringpath.RingError as exc:
        allocs, problems = [], [str(exc)]
    on = relaying(network)
    if on:
        _, why = _staged(network, ring, choice)
        problems += [w for w in why if w not in problems]
    placed_ports = {m['host']: set(m['relay_units'].get('ports') or []) for m in network['members']
                    if isinstance(m.get('relay_units'), dict) and m['relay_units'].get('sha') and m['relay_units']['sha'] == relay_sha(network, m['host'])} if on else {}
    relays = [{'relay': x['relay'], 'port': x['port'], 'pair': sorted(str(x['pair']).split('\n')), 'caller': x['caller'], 'callee': x['callee'],
               'gen': int(x.get('gen') or 1), 'placed': x['port'] in placed_ports.get(x['relay'], set()), 'learn': bool(x.get('learn'))}
              for x in network.get('allocations') or [] if isinstance(x, dict) and type(x.get('port')) is int] if on else []
    problems += steer_behind(conn, network, infra) if on else []
    for name in ringpath.unprobed(ring):
        problems.append(f'{name}: the path probe takes names of letters, digits, space, dot, dash and underscore, up to 63, '
                        'so it runs none and its peers do not probe it')
    nodes = []
    for name, n in sorted(ring['nodes'].items()):
        st = states.get(name)
        reading = (infra.get(name) or (None,))[0] or {}
        want = path_conf(network, name, ring=ring)
        nodes.append({'name': name, 'link': n['kind'] == 'link', 'endpoint': n['endpoint'], 'nat': n['nat'], 'relay': n['relay'],
                      'domain': n['domain'], 'probes': ringpath.probes_of(ring, name) if name not in ringpath.unprobed(ring) else [],
                      'how': n.get('probe') or 'icmp',
                      'probe': None if n['kind'] == 'link' else {
                          'seen': st is not None, 'written': (st or {}).get('written'),
                          'unreadable': bool((reading.get('path') or {}).get('unreadable')),
                          'no_systemd': reading.get('init') == 'other', 'refused': name in ringpath.unprobed(ring),
                          'current': bool(st and want and st.get('conf') == ringpath.conf_id(want))}})
    return {'network': {'range': network['range'], 'interface': sfnet.iface_of(network)}, 'observe': not on, 'relaying': on, 'measure': relay['measure'],
            'policy': relay['policy'], 'ports': relay['ports'], 'nodes': nodes, 'matrix': ringpath.rows(m),
            'pairs': [choice[k] for k in sorted(choice)], 'allocations': allocs, 'relays': relays, 'problems': problems, 'now': now}


def plan(conn: Conn, actor: str, open_vault=None) -> dict:
    """Save the plan and return {'plan_id', 'tasks'}; plan_id is None when every member is already as it should be. A pair of
    peers without a preshared key, or one asked to have a new one, gets it from open_vault() first: without the vault the plan is
    refused, never saved with a peer that has no preshared key."""
    observe(conn)
    _ensure_psk(conn, _network(conn), actor, open_vault)
    want: list = []
    kept: list = []
    todo = tasks(conn, staged_out=want, kept_out=kept)
    _keep_allocations(conn, want, actor)
    if not todo:
        return {'plan_id': None, 'tasks': 0, 'kept': kept}
    name = f'Storage network {now_text(seconds=True)}'
    return {'plan_id': changes.save_plan(conn, {'name': name, 'tasks': todo}, actor), 'tasks': len(todo), 'name': name, 'kept': kept}


def _keep_allocations(conn: Conn, want: list[dict], actor: str) -> None:
    """The allocations a plan staged, kept on the network for its sfnet-relay steps' scripts and the signed paths."""
    with conn.tx():
        network = load(conn)
        if network is None or (network.get('allocations') or []) == want:
            return
        network['allocations'] = want
        _save(conn, network, actor)


def _holds(network: dict, holder: dict, other: dict, readings: dict) -> bool:
    """Whether holder's interface, as last read, uses the key on record and has other as a peer by its key with its address."""
    iface = sfnet._seen(readings.get(holder['host']), sfnet.iface_of(network))
    if iface is None or iface.get('public_key') != holder['public_key']:
        return False
    want = next((p for p in sfnet.desired_peers(network, holder['host']) if p['host'] == other['host'] and p['public_key'] == other['public_key']), None)
    have = next((p for p in iface.get('peers', []) if isinstance(p, dict) and want and p.get('public_key') == want['public_key']), None)
    return bool(want and have) and sorted(have.get('allowed_ips') or []) == sorted(want['allowed'])


def route(conn: Conn, host: str, port: int | None = None) -> str | None:
    """The host's address on the StorageForge network, when a connection from this controller can go over it: the controller is an
    active member, the host is another, and the readings confirm each as the other's peer by the key on record, with its address.
    host is a scanned host's name, or with a port the address and port scans reach it at (then exactly one host must have them).
    None in every other case, and the caller uses the normal address. In the hub topology two spokes are not peers, so a
    controller that is a spoke reaches only the hubs this way."""
    network = load(conn)
    name = (network or {}).get('controller')
    me = sfnet.member(network, name) if name else None
    if me is None or me['state'] != 'active':
        return None
    if port is None:
        names = [r[0] for r in conn.all('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': str(host)})]
    else:
        names = [r[0] for r in conn.all('SELECT hostname FROM hosts WHERE (ssh_host = :h OR lower(hostname) = lower(:h)) AND coalesce(ssh_port, 22) = :p', {'h': str(host), 'p': int(port)})]
    if len(names) != 1:
        return None                # two hosts behind one address and port: which one a connection means cannot be told
    m = sfnet.member(network, names[0])
    if m is None or m is me or m['state'] != 'active':
        return None
    readings = {}
    for x in (me, m):
        if x['host'] == sfcontroller.NAME:
            mine = sfcontroller.reading()
            if mine is not None:
                readings[x['host']] = mine
        else:
            reading = security.measurement(conn, x['host'], 'infra')
            if reading is not None:
                readings[x['host']] = (reading.get('access') or {}).get('wireguard') or []
    return m['address'] if _holds(network, me, m, readings) and _holds(network, m, me, readings) else None


_UNREACHED: dict = {}              # (address, port) -> when a connection over the network last failed
RETRY = 60
LOCKED_RETRY = 5                   # a host under lockdown (require_sfnet) has no other path: it is tried again after seconds, not a minute


def _locked(conn: Conn, host: str, port: int | None) -> bool:
    """Whether the host takes administration over the storage network only (hosts.require_sfnet, set by a confirmed lockdown)."""
    if port is None:
        got = conn.scalar('SELECT max(require_sfnet) FROM hosts WHERE lower(hostname) = lower(:h)', {'h': str(host)})
    else:
        got = conn.scalar('SELECT max(require_sfnet) FROM hosts WHERE (ssh_host = :h OR lower(hostname) = lower(:h)) AND coalesce(ssh_port, 22) = :p',
                          {'h': str(host), 'p': int(port)})
    return bool(got)


def via(conn: Conn, host: str, port: int | None = None, probe=None) -> str | None:
    """route(), and the address answers on the host's SSH port. A connection that fails is not tried again for a minute, so a
    network that is down costs one short wait and not one per connection; for a host under lockdown, which has no other path,
    after LOCKED_RETRY seconds. The SSH host key is checked as it always is: the address is only the path."""
    try:
        address = route(conn, host, port)
        if address is None:
            return None
        retry = LOCKED_RETRY if _locked(conn, host, port) else RETRY
        if port is None:
            port = (conn.all('SELECT ssh_port FROM hosts WHERE lower(hostname) = lower(:h)', {'h': str(host)}) or [[22]])[0][0]
    except Exception:
        return None                # the network is an extra path: nothing about it may stop a scan
    at = (address, int(port or 22))
    if time.time() - _UNREACHED.get(at, 0) < retry:
        return None
    try:
        (probe or _answers)(*at)
    except OSError:
        _UNREACHED[at] = time.time()
        return None
    _UNREACHED.pop(at, None)
    return address


def _answers(address: str, port: int):
    import socket
    socket.create_connection((address, port), timeout=2).close()


def carry(db):
    """From now on every SSH connection StorageForge makes from this process (remote.Transport: scans, deploys, key work, plan
    runs) goes over the network where via() says it can, and to the normal address where it cannot. Sends, Moves and sync are not
    carried: they run between two hosts with a tunnel of their own per transfer."""
    from . import remote

    def path_of(host, port):
        conn = db.connect()
        try:
            if load(conn) is None:
                return None
            return via(conn, host, port or 22)
        finally:
            conn.close()
    remote.PATH_OF = path_of


def problems(conn: Conn) -> dict:
    """What cannot wait for someone to open the page: a member whose key changed under it, a next key nobody asked for, a peer
    nobody asked for, and the controller's link reporting what it could not do or being from an earlier release."""
    out = {}
    try:
        members = status(conn)['members']
    except Exception:
        return out
    try:
        network = load(conn)
        said = sfcontroller.report() if network and network.get('controller') == sfcontroller.NAME else None
    except Exception:
        said = None
    if said and (said['error'] or said['old']):
        # the controller's own end: its pairs and its connections over the network wait on the link, whose word is otherwise only on the page
        out['sfnet-link'] = ('sfnet-link', sfcontroller.NAME, 'The controller\'s link on the storage network is from an earlier release' if said['old']
                             else 'The controller\'s link on the storage network reports a problem',
                             (f'It reports: {said["error"]}. ' if said['error'] else '') + (sfcontroller.OLD_LINK[0].upper() + sfcontroller.OLD_LINK[1:] if said['old'] else
                             'Until it is put right the controller\'s own peers are not what the network plan says. The link\'s log says more '
                             '(docker compose -f docker-compose.yml -f docker-compose.sfnet.yml logs sfnet in Docker, journalctl -u storageforge-sfnet-link on a host), and the controller\'s section '
                             'of the network page shows what it has; once it is put right, apply the controller again'), 'warn')
    for m in members:
        if m.get('key_changed'):
            out[f'sfnet-key:{m["host"]}'] = ('sfnet-key', m['host'], f'{m["host"]} has a different key on the storage network',
                                           'Nobody planned a rotation: either the interface was made again by hand, or this is another machine. Its peers still hold the key on record', 'crit')
        elif m.get('key_unasked'):
            out[f'sfnet-key:{m["host"]}'] = ('sfnet-key', m['host'], f'{m["host"]} has a second key waiting on the storage network that nobody asked for',
                                           'A rotation was started on the host and not from here. The key is not taken, and the next plan removes it', 'warn')
        elif m.get('unknown'):
            out[f'sfnet-peer:{m["host"]}'] = ('sfnet-peer', m['host'], f'{m["host"]} has a peer on {sfnet.iface_of(network)} that nobody asked for',
                                            f'{len(m["unknown"])} key(s) not on record. The next plan revokes them', 'warn')
    try:
        bare = pairs_without_psk(conn)
    except Exception:
        bare = []
    # an operator device's end waits on its profile, not on a plan: the device's own page says so (sfnetdevices.listing)
    bare = [p for p in bare if not any(sfnet.is_device(h) and all(v is True for o, v in p['ends'].items() if o != h) for h in p['hosts'])]
    waiting = [p for p in bare if p.get('pending')]
    bare = [p for p in bare if not p.get('pending')]
    if bare:
        out['sfnet-psk'] = ('sfnet-psk', 'storageforge', f'{len(bare)} pair(s) on the storage network without a preshared key'
                            + (f', {len(waiting)} not yet confirmed' if waiting else ''),
                            'Their WireGuard handshake is X25519 alone, which a quantum computer could break on traffic recorded today. '
                            'Save and run the network plan (and apply the controller), which gives each pair its key', 'warn')
    elif waiting:
        # both ends show a key, and no apply has said wg took the current one: so every pair reads after the upgrade to the release
        # that records it, until the plan runs again on every member
        out['sfnet-psk'] = ('sfnet-psk', 'storageforge', f'{len(waiting)} pair(s) on the storage network with a preshared key not yet confirmed',
                            'Each end shows a preshared key, but no apply has said wg took the pair\'s current one, so it may be an old key. '
                            'Save the network plan, deploy it to every member, and apply the controller', 'warn')
    return out


# ── preshared keys, one per pair ─────────────────────────────────────
# PSK_KEY is {'pairs': {pair: {'secret', 'gen', 'made_at'}}, 'renew': [pair, ...]}. A pair is sfnet.pair_key(a, b). The secret is a vault
# secret of kind wireguard named after the pair and its generation, with a policy that releases it only to the two hosts and only for
# the wg-peer step or the controller's link. A new key is a new secret under a new name, so a plan saved before it cannot send the old.
PSK_KEY = 'sfnet_psk'
PSK_STEPS = ('wg-peer', 'sfnet-link')
DEVICE_PSK_STEPS = ('wg-peer', 'operator-profile')      # a pair of a hub and an operator device: its profile carries the key (sfnetdevices.py)


def _psk_state(conn: Conn) -> dict:
    st = alerts.get_setting(conn, PSK_KEY) or {}
    return {'pairs': {k: v for k, v in (st.get('pairs') or {}).items() if isinstance(v, dict) and secretstore.NAME.fullmatch(str(v.get('secret') or ''))},
            'renew': [p for p in st.get('renew') or [] if isinstance(p, str)]}


def _psk_save(conn: Conn, st: dict, actor: str):
    alerts.set_setting(conn, PSK_KEY, st, actor[:60])


def psk_secret_name(pair: str, gen: int) -> str:
    return f'sfnet-psk-{hashlib.sha256(pair.encode()).hexdigest()[:16]}-{int(gen)}'


def _psk_of(conn: Conn) -> dict:
    """{host: {peer host: the vault secret of their pair's preshared key}}."""
    out: dict = {}
    for pair, rec in _psk_state(conn)['pairs'].items():
        a, _, b = pair.partition('\n')
        out.setdefault(a, {})[b] = rec['secret']
        out.setdefault(b, {})[a] = rec['secret']
    return out


INSTALLED = re.compile(r'^storageforge-psk-set (' + secretstore.NAME.pattern + r')\r?$', re.M)


def record_installs(db, host: str, names, output: str) -> list[str]:
    """After an apply on host: each of names (the preshared keys its wg-peer steps named) that the run said wg took, with the line the
    step prints once wg has it, kept in secret_installs. A release alone (secret_deliveries) is no proof: a step can fail after it.
    Only SFNet pair keys (sfnet-psk-*) are kept, since nothing reads another's, and a key's rows go with it (secretstore.remove)."""
    said = sorted({m for m in INSTALLED.findall(output or '')} & {str(n) for n in names if str(n).startswith('sfnet-psk-')})
    if said:
        conn = db.connect()
        try:
            with conn.tx():
                for name in said:
                    conn.execute('DELETE FROM secret_installs WHERE name = :n AND host = :h AND step = :s', {'n': name, 'h': host, 's': 'wg-peer'})
                    conn.execute('INSERT INTO secret_installs (name, host, step, installed_at) VALUES (:n, :h, :s, :t)',
                                 {'n': name, 'h': host, 's': 'wg-peer', 't': int(time.time())})
        finally:
            conn.close()
    return said


def _link_refs() -> tuple[dict, set, dict]:
    """({peer public key: (the name of a preshared key, when)}, every peer public key the link has, {allowed IP: the peer keys wg
    routes it to}): the keys the controller's link says wg took from it, in its report, the peers it reports at all, and which of
    them carries each address. The want file proves nothing: it is what was asked, and the link may have stopped before it took it.
    A link from before it reported these says none, so the controller's end of its pairs stays unconfirmed until the new link is
    installed."""
    said = sfcontroller.report()
    carries: dict = {}
    for iface in said['interfaces'] or []:
        if iface['name'] == sfnet.INTERFACE:
            for peer in iface['peers']:
                for ip in peer['allowed_ips']:
                    carries.setdefault(ip, set()).add(peer['public_key'])
    return said['refs'], said['listed'], carries


def _carriers(carries: dict, address) -> set:
    """The peer keys whose allowed IPs on the link hold this address: its own /32, or a range that holds it. Nothing for an
    address or an allowed IP that does not read as one."""
    try:
        ip = ipaddress.ip_address(str(address))
    except ValueError:
        return set()
    out: set = set()
    for net, keys in carries.items():
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                out |= keys
        except ValueError:
            continue
    return out


def _psk_given(conn: Conn, network: dict | None = None) -> set:
    """(secret, host) for each pair key a host has proved it holds: the wg-peer step said wg took it (record_installs), since the
    key was made (a pair made again reuses its first name). The controller's link proves it the same way: its report names the key
    it gave the other member's peer entry, and when (_link_refs). A release (secret_deliveries) is not enough: the step may fail after
    it, and neither is the link's want file, which it may have refused."""
    pairs = _psk_state(conn)['pairs']
    made = {rec['secret']: int(rec.get('made_at') or 0) for rec in pairs.values()}
    given = {(n, h) for n, h, at in conn.all("SELECT name, host, installed_at FROM secret_installs WHERE step = 'wg-peer' AND name LIKE 'sfnet-psk-%'")
             if n in made and int(at or 0) >= made[n]}
    name = sfcontroller.NAME
    network = network or load(conn)
    if network and network.get('controller') == name and any(name in p.split('\n') for p in pairs):
        refs, listed, carries = _link_refs()
        # every entry the other member has on the link, as the link lists them: in a rotation that is its key and its next key while
        # its peers prepare, and its next key alone once the plan switches it (after_switch), before a reading of the member says it
        # switched. Whichever it is, the entry that carries the member's address has the handshake, so it must be one of them: the
        # entry with its /32, or with the whole range when the member is a hub and the controller a spoke (sfnet.desired_peers). An
        # entry of another member that the range reaches it through is not one of its own. One set that failed leaves its entry with
        # the old key, whichever entry it was.
        members = {m['host']: m for m in network['members'] if m.get('public_key')}
        for p, rec in pairs.items():
            a, _, b = p.partition('\n')
            m = members.get(b if a == name else a)
            if name not in (a, b) or m is None:
                continue
            entries = {k for k in (m['public_key'], m.get('next_public_key')) if k and k in listed}
            others = {k for o in members.values() if o is not m for k in (o['public_key'], o.get('next_public_key')) if k}
            carrier = _carriers(carries, m.get('address'))
            holder = carrier - others
            if entries and carrier and holder <= entries \
                    and all(refs.get(k, ('', 0))[0] == rec['secret'] and refs[k][1] >= made[rec['secret']] for k in entries):
                given.add((rec['secret'], name))
    return given


def _psk_restage(conn: Conn) -> dict:
    """{host: peers whose pair key this host has not proved it took}: the wg-peer step for those peers runs again even where the
    reading shows a preshared key, because the one there may be the old key. The controller's own end is the link's (apply_controller)."""
    given, out = _psk_given(conn), {}
    for host, peers in _psk_of(conn).items():
        for peer, secret in peers.items():
            if (secret, host) not in given:
                out.setdefault(host, set()).add(peer)
    return out


def _renew(conn: Conn, network: dict, host: str | None, actor: str) -> list[str]:
    with conn.tx():
        st = _psk_state(conn)
        want = sorted(p for p in sfnet.pairs(network) if host is None or host in p.split('\n'))
        st['renew'] = sorted(set(st['renew']) | set(want))
        _psk_save(conn, st, actor)
    return want


def renew_psk(conn: Conn, actor: str, host=None) -> dict:
    """New preshared keys for every pair, or for every pair of one member: made at the next plan (or controller apply), which stages
    the wg-peer step at both ends of each. Returns {'pairs': [[a, b], ...]} that will get a new key."""
    network = _network(conn)
    name = None
    if host:
        name = next((m['host'] for m in network['members'] if m['host'].lower() == str(host).strip().lower() and m['state'] == 'active'), None)
        if name is None:
            raise sfnet.NetworkError(f'{host} is not an active member')
    return {'pairs': [p.split('\n') for p in _renew(conn, network, name, actor)]}


class _opened:
    """open_vault() as a context, refused in words when there is none to open."""

    def __init__(self, open_vault):
        self.open_vault, self.v = open_vault, None

    def __enter__(self):
        from .vault import VaultError
        if self.open_vault is None:
            raise sfnet.NetworkError('the peers of the storage network need preshared keys, which are made and kept in the vault: unlock it')
        try:
            self.v = self.open_vault()
        except VaultError as exc:
            raise sfnet.NetworkError(f'the peers of the storage network need preshared keys, which are made and kept in the vault: {exc}') from None
        return self.v.__enter__()

    def __exit__(self, *exc):
        return self.v.__exit__(*exc)


def _ensure_psk(conn: Conn, network: dict, actor: str, open_vault=None, only: str | None = None) -> list[str]:
    """Every pair of peers has its key, and only those: a pair that is no longer one loses its secret, which takes no vault. A pair
    without a key, or asked to have a new one, gets a new secret from open_vault(); only: just the pairs of this member (the
    controller's, for its link). Returns the pairs given a key."""
    from .vault import release_name
    want = sfnet.pairs(network)
    with conn.tx():
        st = _psk_state(conn)
        gone = [p for p in st['pairs'] if p not in want]
        for p in gone:
            secretstore.remove(conn, st['pairs'].pop(p)['secret'])
        st['renew'] = [p for p in st['renew'] if p in want]
        if gone:
            _psk_save(conn, st, actor)
        # proof of keys that are gone: secretstore.remove takes a key's rows with it, and these are what a release before it left
        current = {rec['secret'] for rec in st['pairs'].values()}
        for (stale,) in conn.all('SELECT DISTINCT name FROM secret_installs'):
            if stale not in current:
                conn.execute('DELETE FROM secret_installs WHERE name = :n', {'n': stale})
    todo = sorted(p for p in want if (p not in st['pairs'] or p in st['renew']) and (only is None or only in p.split('\n')))
    if not todo:
        return []
    with _opened(open_vault) as v:
        for p in todo:
            old = st['pairs'].get(p)
            gen = int((old or {}).get('gen') or 0) + 1
            name = psk_secret_name(p, gen)
            if secretstore.held_as(conn, name) == 'secret':
                secretstore.remove(conn, name)          # made by a run that stopped before it was put on record
            _, value = secretstore.make(v, conn, name, secretstore.WG_PSK, policy={'hosts': [release_name(h) for h in p.split('\n')], 'steps': list(DEVICE_PSK_STEPS if any(sfnet.is_device(h) for h in p.split('\n')) else PSK_STEPS)}, internal=True)
            value = None
            with conn.tx():
                st = _psk_state(conn)
                old = st['pairs'].get(p)
                st['pairs'][p] = {'secret': name, 'gen': gen, 'made_at': int(time.time())}
                st['renew'] = [x for x in st['renew'] if x != p]
                _psk_save(conn, st, actor)
            if old and old['secret'] != name:
                secretstore.remove(conn, old['secret'])
    return todo


def psk_pairs(conn: Conn, network: dict | None = None, readings: dict | None = None) -> list[dict]:
    """Each pair of peers: {'hosts': [a, b], 'secret': the vault secret's name or None, 'made_at', 'ends': {host: True | False | None}}.
    An end is True when its reading shows a preshared key on the other's peer entry and it proved it took the pair's current key: a
    scanned host's wg-peer step said so in an apply, the controller's link reported wg took it from it. False while it has
    not (it is restaged, or waits for controller/apply or a link that can take it); None when nothing has said yet. 'ok' when the pair has a key and both ends hold it.
    'unconfirmed': the ends whose reading shows a key that nothing has proved is the current one; 'pending' when every end that is not
    True is one of those, as every pair is right after the upgrade that started recording proof, until a plan runs on every member."""
    network = network or load(conn)
    if network is None:
        return []
    readings = seen(conn, network) if readings is None else readings
    confirmed, st, given = sfnet.confirm(network, readings), _psk_state(conn), _psk_given(conn, network)
    devices = {sfnet.device_name(d): d for d in sfnet.devices(network)}
    out = []
    for p in sorted(sfnet.pairs(network)):
        a, _, b = p.partition('\n')
        rec = st['pairs'].get(p)
        ends, unconfirmed = {}, []
        for me, other in ((a, b), (b, a)):
            if me in devices:
                ends[me] = _device_end(devices[me], sfnet.member(network, other), rec)
                continue
            on = (confirmed.get(me) or {}).get('psk', {}).get(other)
            if on and rec and (rec['secret'], me) not in given:
                on = False                      # a key is there, and nothing proves it is the one made last
                unconfirmed.append(me)
            ends[me] = on
        ok = bool(rec) and all(v is True for v in ends.values())
        out.append({'hosts': [a, b], 'secret': rec['secret'] if rec else None, 'made_at': rec['made_at'] if rec else None, 'ends': ends,
                    'ok': ok, 'unconfirmed': unconfirmed,
                    'pending': not ok and bool(rec) and all(v is True or h in unconfirmed for h, v in ends.items())})
    return out


def _device_end(device: dict, hub: dict | None, rec: dict | None) -> bool | None:
    """An operator device's end of a pair with its hub: it holds the key once the profile of that path, which carries it, was given
    out after the key was made, with the hub's key as it is now. No reading ever shows a device's own end."""
    side = 'a' if device.get('hub_a') == (hub or {}).get('host') else 'b'
    at = device.get(f'profile_{side}_at')
    if not rec or not at:
        return None if not rec else False
    if device.get(f'profile_{side}_key') != (hub or {}).get('public_key'):
        return False                    # the hub's key changed since: the profile names a key the hub no longer answers to
    return int(at) >= int(rec.get('made_at') or 0)


def pairs_without_psk(conn: Conn) -> list[dict]:
    """For the inventory: the pairs of peers whose handshake is X25519 alone, or may be: no key made, or an end that does not show it."""
    return [p for p in psk_pairs(conn) if not p['ok']]


DIR_KEY = 'sfnet_directory'
DIR_SEQ_KEY = 'sfnet_directory_seq'


def cached_directory(conn: Conn) -> dict | None:
    return alerts.get_setting(conn, DIR_KEY) or None


TTL = (3600, 720 * 3600)                # how long a signed directory lasts: an hour to 30 days


def sign_directory(conn: Conn, signer, signer_public: str, *, pq, pq_public: str, ttl: int = 86400, now: int | None = None,
                   actor: str = 'system', public: bool = False) -> dict:
    """Build and sign the management network head/route directory with a monotonic sequence number, with the Ed25519 key and its
    ML-DSA-87 twin (pq, whose public line is pq_public): the signature is the SSHSIG block, then the ML-DSA block (pqsign.py). public:
    anyone may fetch its signed fields from /sfnet/directory.json without signing in, which is how a roaming peer pulls it."""
    import json
    from . import pqsign
    observe(conn)
    network = _network(conn)
    with conn.tx():
        cur_seq = int((alerts.get_setting(conn, DIR_SEQ_KEY) or {}).get('seq') or 0) + 1
        alerts.set_setting(conn, DIR_SEQ_KEY, {'seq': cur_seq}, actor[:60])
    payload = sfnet.directory_payload(network, seq=cur_seq, issued=now, ttl=ttl, paths=current_paths(conn, network, now))
    text = json.dumps(payload, separators=(',', ':'), sort_keys=True)
    sig = pqsign.hybrid(signer, pq, text.encode(), sfnet.DIRECTORY_NS, pqsign.public_raw(pq_public))
    record = {
        'directory': payload,
        'directory_json': text,
        'signature': sig,
        'signer_public': signer_public,
        'signer_mldsa87': pq_public,
        'namespace': sfnet.DIRECTORY_NS,
        'signed': True,
        'public': bool(public),
    }
    with conn.tx():
        alerts.set_setting(conn, DIR_KEY, record, actor[:60])
    return record


def public_record(conn: Conn) -> dict | None:
    """What /sfnet/directory.json gives anyone who asks: the signed text, its signature and the namespace, and nothing else, and only
    when the directory was signed to be published. It holds public keys, addresses and endpoints, which a roaming peer needs and
    an outsider could map the network with: so it is a choice made when signing, not the default."""
    rec = cached_directory(conn)
    if not rec or not rec.get('public') or not rec.get('directory_json') or not rec.get('signature'):
        return None
    return {'directory_json': rec['directory_json'], 'signature': rec['signature'], 'namespace': rec.get('namespace') or sfnet.DIRECTORY_NS}


def directory_plan(conn: Conn, actor: str) -> dict:
    """Save a plan with an sfnet-directory step for each active member, which writes the signed directory, as it is when the plan
    runs, to /var/lib/storageforge-sfnet/directory.json there: the copy a roaming peer falls back on, and a member serves as a mirror."""
    if not cached_directory(conn):
        raise sfnet.NetworkError('sign the directory first: there is nothing to give the members yet')
    network = _network(conn)
    hosts = sorted(m['host'] for m in network.get('members') or [] if m.get('state') == 'active')
    if not hosts:
        return {'plan_id': None, 'tasks': 0, 'name': None}
    name = f'SFNet signed directory {now_text(seconds=True)}'
    tasks = [{'type': 'sfnet-directory', 'host': h, 'params': {'state': 'present'}} for h in hosts]
    return {'plan_id': changes.save_plan(conn, {'name': name, 'tasks': tasks}, actor), 'tasks': len(tasks), 'name': name, 'hosts': hosts}


def _public_ipv4(conn: Conn, host: str) -> str | None:
    """First globally routable IPv4 address seen on host's interfaces, if any."""
    from .db import loads
    row = conn.all('SELECT data_json FROM host_network n JOIN hosts h USING (host_id) WHERE lower(h.hostname) = lower(:h)', {'h': host})
    if not row:
        return None
    data = loads(row[0][0] or '{}') or {}
    for iface in data.get('interfaces') or []:
        for a in iface.get('addresses') or []:
            try:
                ip = ipaddress.ip_address(a.get('ip') or '')
            except ValueError:
                continue
            if ip.version == 4 and ip.is_global:
                return str(ip)
    return None


def ensure_members(conn: Conn, host_names: list[str], actor: str, extra_allowed: dict[str, list[str]] | None = None) -> dict[str, str]:
    """Ensure the StorageForge network exists and every named host is a member (creating the network and joining missing hosts).
    Remote nodes (127.77.x.y tunnels) join with reachable=False so they dial out and keep the tunnel alive.
    extra_allowed: optional {host: ['10.20.0.13/32', ...]} host-owned IPs routed through the tunnel (e.g. GlusterFS brick IP).
    Returns {canonical_host: sf0_ip}."""
    from . import remotes
    if load(conn) is None:
        create(conn, actor, iface=sfnet.new_iface(), port=sfnet.new_port())
    out: dict[str, str] = {}
    extra_map = extra_allowed or {}
    for raw in host_names:
        name = security.known_host(conn, raw)
        net = _network(conn)
        m = sfnet.member(net, name)
        if m is None or m.get('state') == 'revoked':
            ssh_host = _called_at(conn, name)
            reachable = not remotes.is_tunnel(ssh_host)
            ep = _public_ipv4(conn, name) if reachable else None
            m = join(conn, name, actor, endpoint=ep, reachable=reachable)
        want_extra = extra_map.get(name) or extra_map.get(raw) or []
        if want_extra:
            with conn.tx():
                net = _network(conn)
                m2 = sfnet.member(net, name)
                if m2:
                    cur = list(m2.get('extra_allowed') or [])
                    added = [x for x in want_extra if x not in cur]
                    if added:
                        m2['extra_allowed'] = cur + added
                        _save(conn, net, actor)
        out[name] = str(m['address'])
    return out


def pair_ready(conn: Conn, host_a: str, host_b: str) -> bool:
    """True when both hosts are active StorageForge network members and each already holds the other as a peer."""
    network = load(conn)
    if not network:
        return False
    ma, mb = sfnet.member(network, host_a), sfnet.member(network, host_b)
    if not (ma and mb and ma.get('state') == 'active' and mb.get('state') == 'active'):
        return False
    readings = seen(conn, network)
    return _holds(network, ma, mb, readings) and _holds(network, mb, ma, readings)


NAT_PROBE_SH = r'''#!/usr/bin/env bash
# Written by StorageForge: discovers this host's external UDP endpoint for sf0 via UPnP/NAT-PMP and STUN (RFC 5389).
set -u
IFACE=${1:-sf0}
PORT=${2:-51820}
UPNP=0
if command -v upnpc >/dev/null 2>&1; then
  upnpc -e "StorageForge-$IFACE" -r "$PORT" UDP >/dev/null 2>&1 && UPNP=1
elif command -v natpmpc >/dev/null 2>&1; then
  natpmpc -a "$PORT" "$PORT" udp 3600 >/dev/null 2>&1 && UPNP=1
fi
HELD=0
if command -v wg >/dev/null 2>&1 && wg show "$IFACE" >/dev/null 2>&1; then
  wg set "$IFACE" listen-port 0 >/dev/null 2>&1 && HELD=1
fi
restore_wg() { ((HELD)) && wg set "$IFACE" listen-port "$PORT" >/dev/null 2>&1 || true; }
trap restore_wg EXIT
python3 - "$PORT" "$UPNP" <<'PY'
import os, socket, struct, sys

port, upnp = int(sys.argv[1]), int(sys.argv[2])
servers = [('stun.cloudflare.com', 3478), ('stun.l.google.com', 19302)]
COOKIE = 0x2112A442
hits = []
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.5)
try:
    try:
        s.bind(('0.0.0.0', port))
    except OSError:
        s.bind(('0.0.0.0', 0))
    for host, sport in servers:
        try:
            addr = socket.gethostbyname(host)
            tx = os.urandom(12)
            req = struct.pack('!HHI12s', 0x0001, 0, COOKIE, tx)
            s.sendto(req, (addr, sport))
            data, _ = s.recvfrom(1024)
            if len(data) < 20 or data[8:20] != tx:
                continue
            pos = 20
            while pos + 4 <= len(data):
                atype, alen = struct.unpack('!HH', data[pos:pos + 4])
                val = data[pos + 4:pos + 4 + alen]
                pos += 4 + ((alen + 3) & ~3)
                if atype == 0x0020 and len(val) >= 8 and val[1] == 1:
                    mp = struct.unpack('!H', val[2:4])[0] ^ (COOKIE >> 16)
                    mip = socket.inet_ntoa(struct.pack('!I', struct.unpack('!I', val[4:8])[0] ^ COOKIE))
                    hits.append((mip, mp))
                    break
                if atype == 0x0001 and len(val) >= 8 and val[1] == 1:
                    mp = struct.unpack('!H', val[2:4])[0]
                    mip = socket.inet_ntoa(val[4:8])
                    hits.append((mip, mp))
                    break
        except OSError:
            continue
finally:
    s.close()

if hits:
    ip, mp = hits[0]
    sym = 1 if len(hits) >= 2 and len({p for _, p in hits}) > 1 else 0
    print(f'SFNET_NAT ip={ip} port={mp} symmetric={sym} upnp={upnp}')
else:
    print(f'SFNET_NAT ip= port=0 symmetric=0 upnp={upnp}')
PY
'''


def parse_nat_probe(output: str) -> dict | None:
    """Parse SFNET_NAT ip=... port=... symmetric=... upnp=... from NAT_PROBE_SH output."""
    m = re.search(r'SFNET_NAT\s+ip=([0-9.]+)\s+port=([0-9]+)\s+symmetric=([01])\s+upnp=([01])', output or '')
    if not m:
        return None
    try:
        ip = ipaddress.ip_address(m.group(1))
        port = int(m.group(2))
    except ValueError:
        return None
    if ip.version != 4 or not ip.is_global or not (1 <= port <= 65535):
        return None
    return {'ip': str(ip), 'port': port, 'symmetric': m.group(3) == '1', 'upnp': m.group(4) == '1'}


def _needs_nat_endpoint(m: dict) -> bool:
    """True when a member has no endpoint, a NAT-discovered endpoint, or a private RFC1918/CGNAT endpoint."""
    ep = m.get('endpoint')
    if not ep or m.get('nat'):
        return True
    try:
        return not ipaddress.ip_address(str(ep).strip('[]')).is_global
    except ValueError:
        return False


def probe_nat(db, conn: Conn, host_names: list[str], actor: str, out: list[str]) -> dict[str, dict]:
    """Discover external UDP endpoints for host_names via UPnP/NAT-PMP + STUN and update sfnet endpoints for NAT traversal."""
    from concurrent.futures import ThreadPoolExecutor
    from . import deploy
    network = _network(conn)
    ifname, port = sfnet.iface_of(network), int(network['port'])
    targets = [h for h in host_names if (m := sfnet.member(network, h)) and _needs_nat_endpoint(m)]
    if not targets:
        return {}
    out.append(f'  ->        probing NAT traversal (UPnP/STUN) on {", ".join(targets)} ({ifname}:{port})\n')
    found: dict[str, dict] = {}

    def one(h: str):
        res = deploy.run(db, host=h, script=NAT_PROBE_SH, args=[ifname, str(port)],
                         kind='sfnet', ref=h, mode='apply', actor=actor)
        return h, res

    with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
        results = list(pool.map(one, targets))

    changed = False
    with conn.tx():
        network = _network(conn)
        for h, res in results:
            info = parse_nat_probe(res.get('output') or '')
            if not info:
                out.append(f'  info      {h}: STUN probe did not return a public UDP endpoint (leaving endpoint as-is)\n')
                continue
            found[h] = info
            m = sfnet.member(network, h)
            if m and _needs_nat_endpoint(m):
                m['endpoint'] = info['ip']
                m['endpoint_port'] = info['port']
                m['nat'] = True
                m['forwarded'] = bool(info['upnp'])        # a port the router forwards: a relay can send to it (ringpath.callable_)
                changed = True
                via = 'UPnP+STUN' if info['upnp'] else 'STUN'
                out.append(f'  ok        {h} external UDP endpoint {info["ip"]}:{info["port"]} ({via})\n')
                if info['symmetric']:
                    out.append(f'  warning   {h} is behind symmetric NAT (port varies per destination): direct hole-punching may fail; use an SFNet hub if it does\n')
        if changed:
            _save(conn, network, actor)
    return found


def bootstrap_hosts(db, conn: Conn, host_names: list[str], actor: str, out: list[str]) -> int:
    """Bring up sf0 and WireGuard peering for host_names with NAT traversal (interface -> keys -> UPnP/STUN probe -> parallel peers + PSKs).
    Used when a share deploy needs a StorageForge network path to a remote node without routing bulk files over Tailscale."""
    from concurrent.futures import ThreadPoolExecutor
    from . import deploy, inframeasure
    from .vault import Vault
    names = sorted({security.known_host(conn, h) for h in host_names})
    addrs = ensure_members(conn, names, actor)
    ifname = sfnet.iface_of(_network(conn))
    out.append(f'== Storage network ({ifname}) setup for {", ".join(names)} ==\n')
    for h, ip in sorted(addrs.items()):
        out.append(f'  ok        {h} assigned {ip} on {ifname}\n')
    want = set(names)

    def run_pass(label: str, parallel: bool = False) -> tuple[int, str]:
        observe(conn, actor)
        _ensure_psk(conn, _network(conn), actor, lambda: Vault(db, conn).unlock())
        # the path probe is measurement: it is never what a share deploy waits on, nor what stops one
        todo = [t for t in tasks(conn) if t.get('host') in want and t['type'] != 'sfnet-path']
        if not todo:
            return 0, ''
        out.append(f'  ->        {label} ({len(todo)} step(s))\n')
        pid = changes.save_plan(conn, {'name': f'Auto sfnet ({label}) {now_text(seconds=True)}', 'tasks': todo}, actor)
        items = changes.deploy_items(db, conn, changes.get_plan(conn, pid), 'apply', actor)

        def exec_one(it):
            args = {k: v for k, v in it.items() if k not in ('on_ok', 'on_fail', 'phase')}
            res = deploy.run(db, actor=actor, **args)
            hook = it.get('on_ok' if res['status'] in deploy.FINISHED else 'on_fail')
            if hook:
                hook(res)
            return it['host'], res

        if parallel and len(items) > 1:
            with ThreadPoolExecutor(max_workers=len(items)) as pool:
                results = list(pool.map(exec_one, items))
        else:
            results = [exec_one(it) for it in items]

        for h, res in results:
            if res['status'] not in deploy.FINISHED:
                err_text = (res.get('output') or '').strip()
                out.append(f'  conflict  {h} failed during {label}:\n{err_text}\n')
                return 1, err_text
            out.append(f'  ok        {h} {label}\n')
        return 0, ''

    rc, err_text = run_pass(f'{ifname} interface')
    if rc != 0 and ('is not a WireGuard interface' in err_text or 'StorageForge did not make it' in err_text):
        from . import lockdown
        locked = lockdown.locked_hosts(conn)
        if locked:
            # a new interface name resets every member: a locked host would take SSH only on an interface nothing has a key for yet
            out.append(f'  conflict  the interface name {ifname} is in use on a host, and switching to another is refused while '
                       f'{", ".join(locked[:5])} {"is" if len(locked) == 1 else "are"} under lockdown: '
                       'free the name on that host, or take the lockdown off first\n')
            return 1
        # Another StorageForge instance or bridge owns this interface name: tear down any host that just brought up the old
        # interface (otherwise its duplicate subnet route shadows the new one), switch to a fresh UUID-based sf-<hex> + port, and retry.
        old_iface, old_net = ifname, _network(conn)
        old_prefix = old_net['range'].split('/')[1]
        cleanup = [{'type': 'wg-interface', 'host': h,
                    'params': {'iface': old_iface, 'address': f'{addrs[h]}/{old_prefix}', 'port': str(old_net['port']), 'state': 'absent'}}
                   for h in names]
        try:
            pid = changes.save_plan(conn, {'name': f'Auto sfnet (cleanup {old_iface}) {now_text(seconds=True)}', 'tasks': cleanup}, actor)
            for it in changes.deploy_items(db, conn, changes.get_plan(conn, pid), 'apply', actor):
                args = {k: v for k, v in it.items() if k not in ('on_ok', 'on_fail', 'phase')}
                deploy.run(db, actor=actor, **args)
        except Exception:
            pass
        with conn.tx():
            net = _network(conn)
            net['iface'] = sfnet.new_iface()
            net['port'] = sfnet.new_port()
            for m in net['members']:
                if m.get('state') != 'revoked':
                    m['state'], m['public_key'], m['next_public_key'] = 'pending', None, None
            _save(conn, net, actor)
        ifname = sfnet.iface_of(_network(conn))
        out.append(f'  ->        interface name in use on a host: cleaned up {old_iface} and switched to dedicated {ifname} (port {_network(conn)["port"]})\n')
        rc, _ = run_pass(f'{ifname} interface')
    if rc != 0:
        return 1
    out.append(f'  ->        measuring WireGuard keys on {", ".join(names)}\n')
    for h in names:
        try:
            inframeasure.measure(db, conn, h, actor)
        except Exception as exc:
            out.append(f'  conflict  could not read WireGuard key from {h}: {exc}\n')
            return 1
    probe_nat(db, conn, names, actor, out)
    rc, _ = run_pass(f'{ifname} peers (NAT punch)', parallel=True)
    if rc != 0:
        return 1
    out.append(f'  ok        Storage network ({ifname}) ready\n')
    return 0
