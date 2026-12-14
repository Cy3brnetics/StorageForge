"""StorageForge's own encrypted network (roadmap section 2.1): the arithmetic, with no database and no host in it.

A WireGuard network between the controller and the hosts it is turned on for. Each host makes its key pair itself and the private
half never leaves it; the controller holds public keys and addresses, and writes peers as plan steps (`wg-peer`). This module decides
four things and does nothing else:

    pick_range(in_use)            a range that meets nothing the site already uses, and never 100.64.0.0/10
    join(network, host, …)        a member with the lowest free address; an address once given is not given to another host
    desired_peers(network, host)  who that host should have as peers, by public key
    steps(network, host, seen)    the plan steps that take the host from what a scan saw to that
    confirm(network, seen)        per host: which peers a scan confirmed by key, which are missing, which nobody asked for

A network is a plain dict, as it will be stored:

    {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh' | 'hub', 'controller': None | the member that is the controller,
     'members': [{'host', 'address', 'public_key', 'next_public_key', 'endpoint', 'hub', 'state': 'pending' | 'active' | 'revoked',
                  'rotation': None | 'asked'}]}

A key changes in one way only: a person asks for a rotation (ask_rotation), the host makes a second pair, a reading shows its public
half (rotate), every peer is told to know both, the host switches (rotated), and the old key comes off every peer. A new key that
nobody asked for is never taken: confirm() reports it.

A peer is trusted for its own address and nothing more (`/32`), so one host that is taken over cannot answer for another's address.
In the hub topology a hub is trusted for the whole range, because traffic between two spokes goes through it.

Relays (the ring design, section 3) change none of that: a pair one end of which cannot reach the other directly is carried by a
third member that copies its sealed datagrams, one hop, and AllowedIPs never change. What changes is a peer's endpoint, and it has
one writer on each end: the caller of the pair steers it (the path probe, ringpath.AGENT), and the callee's WireGuard follows the
authenticated packets to the relay by itself. So an endpoint seen at a relay allocated to the pair (network['allocations']: the
relay address and port on the caller, the relay address with any port on the callee) is the network as it should be, not drift:
steps() writes no peer for it, and the pull script (mirror_pull_script) leaves the endpoint of a pair the signed paths say is
relayed, or that is at one of its relays now, as it is. The signed paths are a section of the directory (directory_payload), and a
directory with one is taken only with both signatures, Ed25519 and ML-DSA-87.

Operator devices (sfnetdevices.py) are people's laptops and phones. They are not members: each has two /32s from the operator slice
(the top /26 of a range of /24 or larger, which join() never hands to a member), one homed to access hub A and one to hub B, and a
peer entry on its two hubs only. Every other member trusts hub A's peer for the /32s homed to A as well, and hub B's for B's: the one
exception to the /32 rule, and a hub never carries the other hub's. The network dict carries them as `devices` while it is worked out
(sfnetwork.load), never stored with it.

Management gateways (mgmtgw.py) are members on a management LAN of switches, routers and BMCs that are no members. The network dict
keeps them as `mgmt`: per subnet its one or two gateways and the one that carries it now. The member the controller is and every access
hub trust that gateway's peer for the whole subnet beside its /32 (desired_peers): the other exception to the /32 rule, and no other
member is given a subnet.

Every pair of peers also shares a WireGuard preshared key, mixed into the X25519 handshake: WireGuard's own answer to traffic
recorded now and decrypted by a quantum computer later. It is the one secret the controller makes for this network, one per pair
(pairs), kept in the vault by sfnetwork.py; here a pair's key is only a vault secret's name, which steps() hands to the wg-peer step
and confirm() checks a reading for, by set or not set: a reading never carries the key itself.
"""
from __future__ import annotations

import ipaddress
import re
import uuid

INTERFACE = 'sf0'
IFACE_RE = re.compile(r'sf(?:\d+|-[0-9a-f]{6,12})')


def new_iface() -> str:
    """A unique WireGuard interface name (sf-<8 hex>, 11 chars <= Linux IFNAMSIZ 15) so multiple StorageForge instances coexist."""
    return f'sf-{uuid.uuid4().hex[:8]}'


def new_port() -> int:
    """A unique WireGuard UDP port in 52000-59999 so multiple StorageForge instances on one host do not collide on 51903."""
    return 52000 + (uuid.uuid4().int % 8000)


def iface_of(network: dict | None) -> str:
    name = (network or {}).get('iface')
    return str(name) if name and IFACE_RE.fullmatch(str(name)) else INTERFACE
PORT = 51903
KEEPALIVE = 25                       # seconds, towards a peer that has to be reached through its own NAT
DIRECTORY_NS = 'storageforge-sfnet-directory'
WGKEY = re.compile(r'[A-Za-z0-9+/]{43}=')
SHARED = ipaddress.ip_network('100.64.0.0/10')          # Tailscale's and NetBird's: never ours
# Tried in order. Ranges nobody's router hands out by default, sixteen /24s each: room for about four thousand hosts.
CANDIDATES = ('10.203.0.0/20', '10.87.64.0/20', '10.151.112.0/20', '172.29.160.0/20', '172.22.208.0/20', '192.168.203.0/24')
ULA_CANDIDATES = ('fd53:466e:7400::/64', 'fd53:466e:7401::/64', 'fd53:466e:7402::/64')


class NetworkError(ValueError):
    pass


def pick_range(in_use) -> str:
    """The first candidate that overlaps nothing in in_use (networks or addresses the site's hosts have, as scans saw them). What
    does not parse is skipped: a scan's odd line must not decide the network."""
    taken = [SHARED]
    for value in in_use:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen > 0:          # a default route is not a network in use
            taken.append(net)
    for candidate in CANDIDATES:
        net = ipaddress.ip_network(candidate)
        if not any(net.overlaps(t) for t in taken):
            return candidate
    raise NetworkError('every range the controller would pick is in use at this site: give it one')


def pick_v6_range(in_use=()) -> str:
    """Pick the first candidate IPv6 ULA /64 that does not overlap any IPv6 network in in_use."""
    taken = []
    for value in in_use:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            continue
        if net.version == 6 and net.prefixlen > 0:
            taken.append(net)
    for candidate in ULA_CANDIDATES:
        net = ipaddress.ip_network(candidate)
        if not any(net.overlaps(t) for t in taken):
            return candidate
    raise NetworkError('every IPv6 ULA range the controller would pick is in use at this site: give it one')


OPERATOR_PREFIX = 26                 # the operator slice: the top /26 of the range, for operator devices' /32s
# the administration ports an operator device reaches on a member (with the member's own SSH port): SSH, Proxmox VE and its SPICE
# proxy, Backup Server, the controller's own UI, Cockpit, Webmin, TrueNAS and other panels on 80 and 443, Portainer
OPERATOR_PORTS = (22, 80, 443, 3128, 8006, 8007, 8443, 9090, 9443, 10000)
MSS = 1300                           # what an access hub clamps operator TCP to: room for a second tunnel on the device's side


def operator_slice(network: dict) -> str | None:
    """The range operator devices' /32s come from: network['operators'] when set, else the top /26 of a range of /24 or larger.
    None for a smaller range, which has no room for one."""
    if network.get('operators'):
        return str(network['operators'])
    net = ipaddress.ip_network(network['range'])
    if net.prefixlen > 24:
        return None
    return str(list(net.subnets(new_prefix=OPERATOR_PREFIX))[-1])


def _in_slice(network: dict, address: str) -> bool:
    cut = operator_slice(network)
    return bool(cut) and ipaddress.ip_address(address) in ipaddress.ip_network(cut)


def device_name(device: dict) -> str:
    """An operator device as a peer and as one end of a pair: never a host's name, which has no colon."""
    return f'device:{int(device["id"])}'


def is_device(name: str) -> bool:
    return bool(re.fullmatch(r'device:\d+', str(name or '')))


def devices(network: dict) -> list[dict]:
    """The operator devices in use, as sfnetwork.load attached them: [{'id', 'name', 'public_key', 'address_a', 'address_b', 'hub_a',
    'hub_b', ...}]. A revoked device is not among them, nor one whose person may not have one now (`suspended`), so the next plan
    takes it off its hubs."""
    return [d for d in network.get('devices') or [] if not d.get('revoked') and not d.get('suspended') and d.get('public_key')]


def homed(network: dict, hub: str) -> list[str]:
    """The /32s of the operator devices homed to this access hub, path A or B."""
    out = []
    for d in devices(network):
        out += [f'{d[f"address_{side}"]}/32' for side in ('a', 'b') if d.get(f'hub_{side}') == hub]
    return out


def access_hubs(network: dict) -> list[str]:
    return sorted({d[f'hub_{side}'] for d in devices(network) for side in ('a', 'b') if d.get(f'hub_{side}')})


# Management gateways (mgmtgw.py): a member on a management LAN carries that subnet for the controller and the access hubs, and
# forwards to its administration ports only. The administration ports of what sits there: SSH, a web panel, RouterOS's winbox and API
# (8291, 8728, 8729), and a BMC's IPMI over LAN (623, UDP).
GATEWAY_TCP = (22, 80, 443, 8291, 8728, 8729)
GATEWAY_UDP = (623,)


def mgmt_subnets(network: dict) -> list[dict]:
    """The management subnets on record (network['mgmt']), each with the gateway that carries it now (`active`), when that gateway is an
    active member; one whose gateway is not is carried by nobody until it is, or until a failover names the other."""
    out = []
    for rec in network.get('mgmt') or []:
        if not isinstance(rec, dict) or not rec.get('subnet'):
            continue
        m = member(network, rec.get('active') or '')
        out.append({**rec, 'carried': bool(m and m.get('state') == 'active' and rec.get('active') in (rec.get('gateways') or []))})
    return out


def gateway_of(network: dict, host: str) -> list[dict]:
    """The management subnets this member carries now: it is their active gateway."""
    return [r for r in mgmt_subnets(network) if r['carried'] and r['active'] == host]


def gateway_records(network: dict, host: str) -> list[dict]:
    """Every management subnet this member is a gateway of, active or standby: a standby has the forward rules loaded too, so a
    failover moves only the subnet on the controller's and the hubs' peers."""
    return [r for r in mgmt_subnets(network) if host in (r.get('gateways') or [])]


def route_takers(network: dict) -> set:
    """Who routes the management subnets into the network: the member the controller is, and the access hubs, which forward the
    operator devices' traffic. No other member is given a subnet: its own LAN keeps its route, and it has no business there."""
    return {h for h in (network.get('controller'), *access_hubs(network)) if h}


def device_addresses(network: dict, taken=()) -> tuple[str, str]:
    """Two free /32s for a new device, the lowest of the operator slice: none a member holds or any device ever held (taken: every
    address on record, revoked ones too, so an address is never handed on while an old profile may still carry it)."""
    cut = operator_slice(network)
    if cut is None:
        raise NetworkError(f'{network["range"]} is smaller than a /24 and has no room for operator devices')
    used = {m['address'] for m in network['members']} | {str(a) for a in taken}
    free = [str(a) for a in ipaddress.ip_network(cut).hosts() if str(a) not in used]
    if len(free) < 2:
        raise NetworkError(f'the operator slice {cut} has no two addresses left')
    return free[0], free[1]


def new(in_use=(), range_: str | None = None, topology: str = 'mesh', range6: str | bool | None = None,
        iface: str | None = None, port: int | None = None) -> dict:
    if topology not in ('mesh', 'hub'):
        raise NetworkError('topology is mesh or hub')
    if iface is not None and not IFACE_RE.fullmatch(str(iface)):
        raise NetworkError(f'interface {iface!r} must match sf<digits> or sf-<hex>')
    if range_ is not None:
        try:
            net = ipaddress.ip_network(range_)
        except ValueError:
            raise NetworkError(f'{range_!r} is not a network') from None
        if net.version != 4 or not net.is_private or net.overlaps(SHARED) or not 16 <= net.prefixlen <= 28:
            raise NetworkError('the range is a private IPv4 network between /16 and /28, outside 100.64.0.0/10')
    out = {'range': range_ or pick_range(in_use), 'port': int(port or PORT), 'topology': topology, 'controller': None, 'members': []}
    if iface:
        out['iface'] = str(iface)
    if range6 is True:
        out['range6'] = pick_v6_range(in_use)
    elif isinstance(range6, str) and range6:
        try:
            net6 = ipaddress.ip_network(range6)
        except ValueError:
            raise NetworkError(f'{range6!r} is not an IPv6 network') from None
        if net6.version != 6 or not net6.is_private or not 48 <= net6.prefixlen <= 64:
            raise NetworkError('the IPv6 range is a private ULA network between /48 and /64')
        out['range6'] = str(net6)
    return out


def member(network: dict, host: str) -> dict | None:
    return next((m for m in network['members'] if m['host'] == host), None)


def join(network: dict, host: str, endpoint: str | None = None, hub: bool = False) -> dict:
    """The host as a member, pending until it has made its key. Joining again changes nothing but the endpoint and hub mark; a
    revoked host that joins again gets a new address, since its old one may still be written on a peer that was unreachable."""
    m = member(network, host)
    if m and m['state'] != 'revoked':
        m['endpoint'], m['hub'] = endpoint, bool(hub)
        return m
    given = {x['address'] for x in network['members']}          # revoked members' addresses stay taken
    # the operator slice is never a member's: its /32s are the devices' (operator_slice)
    address = next((str(a) for a in ipaddress.ip_network(network['range']).hosts() if str(a) not in given and not _in_slice(network, str(a))), None)
    if address is None:
        raise NetworkError(f'{network["range"]} has no address left')
    if m:
        network['members'].remove(m)
        network['members'].append({**m, 'host': f'{host} (revoked {m["address"]})', 'endpoint': None})          # kept, so its key and address stay refused
    m = {'host': host, 'address': address, 'public_key': None, 'next_public_key': None, 'endpoint': endpoint, 'hub': bool(hub), 'state': 'pending', 'rotation': None}
    if network.get('range6'):
        given6 = {x.get('address6') for x in network['members'] if x.get('address6')}
        net6 = ipaddress.ip_network(network['range6'])
        idx = int(ipaddress.ip_address(address)) - int(ipaddress.ip_network(network['range']).network_address)
        cand6 = str(net6.network_address + max(1, idx))
        if cand6 in given6:
            cand6 = next(str(net6.network_address + i) for i in range(1, 65536) if str(net6.network_address + i) not in given6)
        m['address6'] = cand6
    network['members'].append(m)
    return m


def _key(value: str) -> str:
    if not isinstance(value, str) or not WGKEY.fullmatch(value):
        raise NetworkError('not a WireGuard public key')
    return value


def set_key(network: dict, host: str, public_key: str) -> dict:
    """The key the host made, as a scan read it. A pending member becomes active. An active member's key does not change this way:
    a different key on its interface is a finding (confirm), and a wanted change is rotate()."""
    m = member(network, host)
    if m is None or m['state'] == 'revoked':
        raise NetworkError(f'{host} is not on the network')
    key = _key(public_key)
    if any(key in (x['public_key'], x['next_public_key']) for x in network['members'] if x is not m) \
            or any(key == d.get('public_key') for d in network.get('devices') or []):
        raise NetworkError('another member has that key: a key pair belongs to one host')
    if m['state'] == 'pending':
        m['public_key'], m['state'] = key, 'active'
    elif m['public_key'] != key:
        raise NetworkError(f'{host} already has a key: rotate it through a plan')
    return m


def ask_rotation(network: dict, host: str) -> dict:
    """A person wants this member's key changed. Nothing is trusted yet: the host is to make a second pair, and rotate() takes its
    public half from a reading. Without this mark a new key is a finding, never a rotation."""
    m = member(network, host)
    if m is None or m['state'] != 'active':
        raise NetworkError(f'{host} is not an active member')
    if m.get('rotation') or m.get('next_public_key'):
        raise NetworkError(f'{host} has a rotation under way')
    m['rotation'] = 'asked'
    return m


def cancel_rotation(network: dict, host: str) -> dict:
    """Before the host has switched: the next key is forgotten, and steps() takes it off every peer."""
    m = member(network, host)
    if m is None or not (m.get('rotation') or m.get('next_public_key')):
        raise NetworkError(f'{host} has no rotation under way')
    m['rotation'], m['next_public_key'] = None, None
    return m


def rotate(network: dict, host: str, new_public_key: str) -> dict:
    """First half of a rotation: the host has made a new pair, and every peer is to accept both keys until it switches."""
    m = member(network, host)
    if m is None or m['state'] != 'active':
        raise NetworkError(f'{host} is not an active member')
    if m.get('next_public_key'):
        raise NetworkError(f'{host} has a rotation under way')
    key = _key(new_public_key)
    if any(key in (x['public_key'], x['next_public_key']) for x in network['members']):
        raise NetworkError('that key is already known here')
    m['next_public_key'] = key
    return m


def rotated(network: dict, host: str) -> dict:
    """Second half: the host uses the new key now, and the old one is to be taken off every peer."""
    m = member(network, host)
    if m is None or not m.get('next_public_key'):
        raise NetworkError(f'{host} has no rotation under way')
    m['public_key'], m['next_public_key'], m['rotation'] = m['next_public_key'], None, None
    return m


def waiting_for(network: dict, host: str, seen: dict) -> list[str]:
    """The members that do not hold this host's next key yet, as the readings show. While there is one, the host must not switch:
    that member would lose it. seen is {host: that host's WireGuard interfaces}."""
    m = member(network, host)
    key = (m or {}).get('next_public_key')
    if not key:
        return []
    out = []
    for other in network['members']:
        if other is m or other['state'] != 'active' or not any(p['public_key'] == key for p in desired_peers(network, other['host'])):
            continue
        iface = _seen(seen.get(other['host']), iface_of(network))
        if iface is None or not any(isinstance(p, dict) and p.get('public_key') == key for p in iface.get('peers', [])):
            out.append(other['host'])
    return out


def after_switch(network: dict, seen: dict) -> tuple[dict, list[str]]:
    """The network as it will be once every member whose peers all hold its next key has switched, and who those members are.
    The peers of a plan are worked out against this, so the address moves to the new key in the same plan as the switch."""
    import copy
    then, ready = copy.deepcopy(network), []
    for m in network['members']:
        if m['state'] == 'active' and m.get('next_public_key') and not waiting_for(network, m['host'], seen):
            rotated(then, m['host'])
            ready.append(m['host'])
    return then, ready


def revoke(network: dict, host: str) -> dict:
    """The host is off the network: steps() takes its key off every other member. Its address is not given out again."""
    m = member(network, host)
    if m is None:
        raise NetworkError(f'{host} is not on the network')
    m['state'], m['next_public_key'], m['rotation'] = 'revoked', None, None
    return m


def format_endpoint(where: str | None, port: int) -> str | None:
    """Format host/IPv4/IPv6 endpoint as wg expects (`host:port` or `[ipv6]:port`)."""
    if not where:
        return None
    clean = where.strip()
    if clean.startswith('[') and clean.endswith(']'):
        clean = clean[1:-1]
    try:
        if ipaddress.ip_address(clean).version == 6:
            return f'[{clean}]:{int(port)}'
    except ValueError:
        pass
    return f'{clean}:{int(port)}'


def desired_peers(network: dict, host: str) -> list[dict]:
    """Who this host should have as peers: [{'host', 'public_key', 'allowed': [...], 'endpoint', 'keepalive'}]. One entry per key, so
    a member in the middle of a rotation appears twice, with its address on the key it uses now."""
    me = member(network, host)
    if me is None or me['state'] != 'active':
        return []
    out = []
    takers = route_takers(network)
    for m in network['members']:
        if m is me or m['state'] != 'active':
            continue
        if network['topology'] == 'hub' and not (m['hub'] or me['hub']):
            continue                                      # two spokes are not peers: they meet at a hub
        whole = network['topology'] == 'hub' and m['hub'] and not me['hub']
        allowed = [network['range']] if whole else [f'{m["address"]}/32']
        for extra in m.get('extra_allowed') or []:
            if extra not in allowed:
                allowed.append(extra)
        # an access hub carries the operator /32s homed to it, and only those: a hub never answers for the other path's. A spoke of the
        # hub topology gives both hubs the whole range, and WireGuard keeps a range on one peer only: the /32s say which hub each is
        for extra in homed(network, m['host']):
            if extra not in allowed:
                allowed.append(extra)
        # a management gateway carries its subnets for the controller and the access hubs only, and only the active one of a pair:
        # WireGuard keeps a range on one peer, so a failover moves it (mgmtgw.failover)
        if host in takers:
            for rec in gateway_of(network, m['host']):
                if rec['subnet'] not in allowed:
                    allowed.append(rec['subnet'])
        if network.get('range6') and m.get('address6'):
            allowed.append(network['range6'] if whole else f'{m["address6"]}/128')
        endpoint = format_endpoint(m['endpoint'], m.get('endpoint_port') or network['port'])
        # without an address to call, or when traversing NAT via STUN hole-punching, keep the pinhole open
        keepalive = KEEPALIVE if (endpoint and (not me['endpoint'] or me.get('nat') or m.get('nat'))) else None
        out.append({'host': m['host'], 'public_key': m['public_key'], 'allowed': allowed, 'endpoint': endpoint, 'keepalive': keepalive})
        if m.get('next_public_key'):
            # WireGuard gives an address to one key at a time: the new key is known but carries nothing until the host switches
            out.append({'host': m['host'], 'public_key': m['next_public_key'], 'allowed': [], 'endpoint': endpoint, 'keepalive': keepalive})
    for d in devices(network):
        for side in ('a', 'b'):
            if d.get(f'hub_{side}') == host:
                # the device roams and calls its hub, keeping the path open from its end: no endpoint and no keepalive here
                out.append({'host': device_name(d), 'public_key': d['public_key'], 'allowed': [f'{d[f"address_{side}"]}/32'], 'endpoint': None, 'keepalive': None})
    return out


def pair_key(a: str, b: str) -> str:
    """The name of the pair of two members, the same whichever end asks: their two names in order, a line break between (no
    member's name holds one)."""
    return '\n'.join(sorted((a, b)))


def pairs(network: dict) -> set[str]:
    """Every pair of active members that are peers (desired_peers): each shares one preshared key."""
    out = set()
    for m in network['members']:
        if m['state'] == 'active':
            out.update(pair_key(m['host'], p['host']) for p in desired_peers(network, m['host']))
    return out


def split_endpoint(text) -> tuple[str, int | None] | None:
    """(address, port) of 'a.b.c.d:port' or '[v6]:port', the address as ipaddress writes it; None when it is no IP endpoint."""
    t = str(text or '').strip()
    if not t or t == '(none)':
        return None
    host, port = t, None
    if t.startswith('['):
        host, _, rest = t[1:].partition(']')
        port = int(rest[1:]) if rest.startswith(':') and rest[1:].isdigit() else None
    elif t.count(':') == 1:
        host, _, p = t.partition(':')
        port = int(p) if p.isdigit() else None
    try:
        return str(ipaddress.ip_address(host)), port
    except ValueError:
        return None


def relay_endpoint(network: dict, relay: str, port: int) -> str | None:
    """Where a caller sends to reach this relay's port: the relay member's own endpoint address with the port."""
    m = member(network, relay)
    got = split_endpoint(format_endpoint((m or {}).get('endpoint'), port)) if m and m.get('endpoint') else None
    if not got:
        return None
    return f'[{got[0]}]:{port}' if ':' in got[0] else f'{got[0]}:{port}'


def relay_tolerated(network: dict, host: str, peer: str, seen_endpoint) -> bool:
    """Whether the endpoint this host shows for this peer is one a relay allocated to the pair (network['allocations']) puts there:
    on the caller, the relay's address and its port for the pair, which the path probe set; on the callee, the relay's address with
    any port, where WireGuard followed the caller's packets, or any address the internet does not route when the relay shares the callee's
    failure domain (near): it reaches the callee across their LAN, from its LAN address, which the network does not record. Such an
    endpoint is the network as it should be, not drift."""
    seen = split_endpoint(seen_endpoint)
    if seen is None:
        return False
    key = pair_key(host, peer)
    for x in network.get('allocations') or []:
        if not isinstance(x, dict) or x.get('pair') != key or type(x.get('port')) is not int:
            continue
        if x.get('callee') == host and relay_near(network, str(x.get('relay') or ''), host) and not ipaddress.ip_address(seen[0]).is_global:
            return True
        at = split_endpoint(relay_endpoint(network, str(x.get('relay') or ''), x['port']))
        if at is None or at[0] != seen[0]:
            continue
        if x.get('caller') == host and seen[1] == at[1]:
            return True
        if x.get('callee') == host:
            return True
    return False


def relay_near(network: dict, relay: str, callee: str) -> bool:
    """Whether the relay shares the callee's failure domain (both tagged, the same tag): the same site or LAN, so it may forward to
    the callee's LAN address, and the callee then sees the caller's packets come from the relay's LAN address."""
    r, c = member(network, relay) or {}, member(network, callee) or {}
    return bool(r.get('domain')) and r.get('domain') == c.get('domain')


# how recent a handshake shows a tunnel working where it is: WireGuard renews one every two minutes while packets flow
WORKING_HANDSHAKE = 180


def _drifted(network: dict, host: str, want: dict, seen: dict, taken_at=None) -> bool:
    """Whether a peer's endpoint as seen is not the one it should have: only for a peer called at a fixed IP address (none behind a
    NAT, which roams, nor one called by name, which a reading shows resolved), never for an endpoint a relay of the pair put there,
    and never for a peer the reading (taken at taken_at) shows a handshake with in the last WORKING_HANDSHAKE seconds: a peer with
    two uplinks, routed by policy or behind a port forward answers from another address than the one it is called at, and its
    tunnel works there; setting the endpoint back would only move it again."""
    m = member(network, want['host'])
    if not m or m.get('nat') or not want.get('endpoint') or not seen.get('endpoint'):
        return False
    wanted, have = split_endpoint(want['endpoint']), split_endpoint(seen['endpoint'])
    if wanted is None or have is None or wanted == have:
        return False
    shook = seen.get('handshake')
    if taken_at and type(shook) is int and shook and float(taken_at) - shook <= WORKING_HANDSHAKE:
        return False
    return not relay_tolerated(network, host, want['host'], seen['endpoint'])


def _seen(interfaces, iface: str = INTERFACE) -> dict | None:
    """The StorageForge WireGuard interface record of a scan's WireGuard read (inframeasure.parse_wireguard), or None."""
    return next((i for i in interfaces or [] if isinstance(i, dict) and i.get('name') == iface), None)


def steps(network: dict, host: str, interfaces, psk: dict | None = None, restage=(), taken_at=None) -> list[dict]:
    """Plan steps that take this host's sfnet interface from what the scan saw to what it should be: peers to add or change, then peers to
    revoke. Anything on it that is not wanted is revoked, whoever put it there: the interface is StorageForge's.

    psk: {peer host: the vault secret holding the pair's preshared key}. A peer with one is set again when the reading shows no
    preshared key on it (or a reading too old to say), and when it is in restage: a key this host has not been given yet, as
    after a new pair key is made. The reading cannot tell an old key from a new one, so restage is how a rotation reaches it.

    A peer called at a fixed address whose endpoint is seen somewhere else is set again, unless a relay allocated to the pair put it
    there, on either end (relay_tolerated): that is the path probe's or WireGuard's doing, and the network as it should be; nor one
    the reading, taken at taken_at, shows a recent handshake with (_drifted)."""
    ifname = iface_of(network)
    want = {p['public_key']: p for p in desired_peers(network, host)}
    iface = _seen(interfaces, ifname)
    have = {p['public_key']: p for p in (iface or {}).get('peers', []) if isinstance(p, dict) and p.get('public_key')}
    psk, out = psk or {}, []
    for key, p in want.items():
        seen, secret = have.get(key), psk.get(p['host']) or ''
        if seen is None or sorted(seen.get('allowed_ips') or []) != sorted(p['allowed']) or (secret and (seen.get('psk') is not True or p['host'] in restage)) \
                or _drifted(network, host, p, seen, taken_at):
            out.append({'kind': 'wg-peer', 'params': {'iface': ifname, 'pubkey': key, 'allowed': ','.join(p['allowed']), 'endpoint': p['endpoint'] or '',
                                                      'keepalive': str(p['keepalive'] or ''), 'state': 'present', 'psk': secret},
                        'why': f'{p["host"]} is on the storage network'})
    names = {k: m['host'] for m in network['members'] for k in (m['public_key'], m.get('next_public_key')) if k}
    names.update({d['public_key']: f'operator device {d.get("name") or device_name(d)}' for d in network.get('devices') or [] if d.get('public_key')})
    for key in have:
        if key not in want:
            out.append({'kind': 'wg-peer', 'params': {'iface': ifname, 'pubkey': key, 'allowed': '', 'endpoint': '', 'keepalive': '', 'state': 'absent'},
                        'why': f'{names[key]} is no longer on the network' if key in names else 'a peer nobody asked for'})
    return out


def confirm(network: dict, seen: dict) -> dict:
    """What the scans confirm, per active or pending member: seen is {host: that host's WireGuard interfaces}. A peer is confirmed
    when its key is on the interface with the address it should carry. A member's own key that differs from the one on record is
    `key_changed`: either a rotation nobody planned or a different machine. `psk` is, per peer that is on the interface, whether
    the reading shows a preshared key on it: True, False, or None for a reading made before scans said."""
    ifname = iface_of(network)
    out = {}
    for m in network['members']:
        if m['state'] == 'revoked':
            continue
        host = m['host']
        iface = _seen(seen.get(host), ifname)
        if iface is None:
            out[host] = {'state': 'no interface' if host in seen else 'not scanned', 'confirmed': [], 'missing': [p['host'] for p in desired_peers(network, host)], 'unknown': [], 'key_changed': False, 'psk': {}}
            continue
        have = {p['public_key']: p for p in iface.get('peers', []) if isinstance(p, dict) and p.get('public_key')}
        want = desired_peers(network, host)
        confirmed = [p['host'] for p in want if p['public_key'] in have and sorted(have[p['public_key']].get('allowed_ips') or []) == sorted(p['allowed'])]
        wanted_keys = {p['public_key'] for p in want}
        own = iface.get('public_key')
        psk = {}
        for p in want:                         # a member in the middle of a rotation is listed twice: its key in use first
            if p['public_key'] in have and p['host'] not in psk:
                psk[p['host']] = have[p['public_key']].get('psk')
        out[host] = {'state': 'pending' if m['state'] == 'pending' else 'ok', 'confirmed': confirmed, 'missing': sorted({p['host'] for p in want} - set(confirmed)),
                     'unknown': sorted(k for k in have if k not in wanted_keys),
                     'key_changed': m['state'] == 'active' and own not in (m['public_key'], m.get('next_public_key')), 'psk': psk}
        if out[host]['state'] == 'ok' and (out[host]['missing'] or out[host]['unknown'] or out[host]['key_changed']):
            out[host]['state'] = 'differs'
    return out


def directory_payload(network: dict, *, seq: int = 1, issued: int | None = None, ttl: int = 86400, paths: dict | None = None) -> dict:
    """Signed-head directory payload so roaming peers can verify current controller/hub/peer endpoints from any mirror. paths: the
    relay paths (sfnetwork.paths_section), signed with the rest; a directory that has them is taken only with both signatures."""
    import time
    now = int(issued if issued is not None else time.time())
    port = int(network['port'])
    peers = []
    for m in network.get('members') or []:
        if m.get('state') != 'active' or not m.get('public_key'):
            continue
        peers.append({
            'host': m['host'],
            'address': m['address'],
            'public_key': m['public_key'],
            'hub': bool(m.get('hub')),
            'endpoint': format_endpoint(m.get('endpoint'), m.get('endpoint_port') or port),
        })
    ctrl = network.get('controller')
    head = next((p for p in peers if p['host'] == ctrl and p.get('endpoint')), None)
    if head is None:
        head = next((p for p in peers if p['hub'] and p.get('endpoint')), None)
    if head is None:
        head = next((p for p in peers if p['host'] == ctrl or p['hub']), None)
    return {
        'format': 1,
        'network': iface_of(network),
        'range': network['range'],
        'port': port,
        'topology': network['topology'],
        'seq': int(seq),
        'issued': now,
        'expires': now + max(60, int(ttl)),
        'head': head,
        'peers': peers,
        **({'paths': check_paths(paths)} if paths is not None else {}),
    }


MAX_PATH_PAIRS = 2000
MAX_PATH_RELAYS = 5


def check_paths(paths) -> dict:
    """The paths section of a directory, checked: {'policy': {...}, 'pairs': [{'pair': [a, b], 'caller', 'callee', 'mode',
    'direct', 'underlay', 'relays': [{'relay', 'endpoint', 'port', 'gen', 'near'?}], 'learn'?, 'anchor'?}]}; near: the relay shares the callee's
    failure domain; learn: only a learning relay carries the pair (both ends behind NAT): both ends steer it, and its direct may be None;
    anchor: the end of a learning pair that stays longer on a relay that is down, and runs its path drill (an end of the pair). NetworkError
    when it is not one: names, endpoints and ports of the storage network's relay range only, at most five relays a pair, a relay never
    an end of its own pair."""
    from . import ringpath
    lo, hi = ringpath.RELAY_PORTS['sfnet']
    if not isinstance(paths, dict) or not isinstance(paths.get('pairs'), list) or len(paths['pairs']) > MAX_PATH_PAIRS \
            or not isinstance(paths.get('policy'), dict):
        raise NetworkError('the paths section is not one')
    for e in paths['pairs']:
        pair = e.get('pair') if isinstance(e, dict) else None
        if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) and 0 < len(x) <= 120 and '\n' not in x for x in pair)
                and pair[0] < pair[1] and e.get('caller') in pair and e.get('callee') in pair and e['caller'] != e['callee']
                and e.get('mode') in ('direct', 'relay') and e.get('underlay') in ('icmp', None) and type(e.get('learn', False)) is bool
                and (ringpath.endpoint_ok(e.get('direct')) or (e.get('learn') is True and e.get('direct') is None))
                and ('anchor' not in e or (e.get('learn') is True and e['anchor'] in pair))
                and isinstance(e.get('relays'), list) and 1 <= len(e['relays']) <= MAX_PATH_RELAYS):
            raise NetworkError('a pair of the paths section is not right')
        for r in e['relays']:
            if not (isinstance(r, dict) and isinstance(r.get('relay'), str) and ringpath.NAME.fullmatch(r['relay']) and r['relay'] not in pair
                    and type(r.get('port')) is int and lo <= r['port'] <= hi and ringpath.endpoint_ok(r.get('endpoint'))
                    and str(r['endpoint']).endswith(f':{r["port"]}') and type(r.get('gen', 1)) is int and type(r.get('near', False)) is bool):
                raise NetworkError('a relay of the paths section is not right: its endpoint is its address and a port of the relay range')
    return paths


def directory_signers(signers: list[str], mldsa_signers=()) -> str:
    """The signers text a directory is checked against: each pinned Ed25519 key, and each pinned ML-DSA-87 key (its 'mldsa87 ...'
    line), as the principal sfnet in the directory's namespace. With an ML-DSA key among them, the directory's ML-DSA block is required."""
    from . import pqsign
    return (''.join(f'sfnet namespaces="{DIRECTORY_NS}" {" ".join(str(k).split()[:2])}\n' for k in signers if str(k).strip())
            + ''.join(pqsign.signer_line('sfnet', DIRECTORY_NS, k) + '\n' for k in mldsa_signers if str(k).strip()))


def verify_directory(text: str, signature: str, signers: list[str], *, min_seq: int = 0, now: float | None = None, mldsa_signers=(),
                     require_pq: bool = False) -> dict:
    """Verify a signed management directory against pinned signer public keys, rejecting expired or stale seqs. mldsa_signers: the
    pinned ML-DSA-87 keys ('mldsa87 ...' lines); with one, the ML-DSA block of the signature is required as well (pqsign.py).
    require_pq: refuse it unless the ML-DSA-87 half is there and verifies. A directory with a paths section (relay paths, which
    steer endpoints) is held to that whether asked or not: signed with Ed25519 alone it is refused."""
    import json
    import time
    from . import pqsign
    if not signers:
        raise NetworkError('no trusted directory signer keys supplied')
    try:
        doc = json.loads(text)
    except ValueError:
        raise NetworkError('directory payload is not valid JSON') from None
    if not isinstance(doc, dict) or doc.get('format') != 1 or not IFACE_RE.fullmatch(str(doc.get('network') or '')):
        raise NetworkError('not a management directory of the storage network')
    if not isinstance(doc.get('seq'), int) or doc['seq'] < min_seq:
        raise NetworkError('stale directory sequence number')
    at = float(now if now is not None else time.time())
    if not isinstance(doc.get('expires'), (int, float)) or doc['expires'] <= at:
        raise NetworkError('directory signature has expired')
    for entry in ([doc['head']] if doc.get('head') else []) + list(doc.get('peers') or []):
        if not isinstance(entry, dict) or not WGKEY.fullmatch(str(entry.get('public_key') or '')):
            raise NetworkError('directory entry carries an invalid WireGuard public key')
    if 'paths' in doc:
        check_paths(doc['paths'])
        require_pq = True
    if require_pq and not [k for k in mldsa_signers if str(k).strip()]:
        raise NetworkError('the post-quantum (ML-DSA-87) signature is required here'
                           + (' for a directory with relay paths' if 'paths' in doc else '') + ', and no ML-DSA-87 key is pinned')
    # with an ML-DSA-87 key pinned, pqsign.verify requires its block: a signature without one is refused there
    try:
        pqsign.verify(text.encode(), signature or '', directory_signers(signers, mldsa_signers), DIRECTORY_NS, principal='sfnet')
    except pqsign.PQSignError as exc:
        raise NetworkError(f'directory signature verification failed: {exc}') from None
    return doc


# The ML-DSA half of a directory's signature, checked by a roaming peer's pull script (mirror_pull_script) with the Python and
# openssl it has: the block, as pqsign.sig_shape gave it, read apart with the standard library, the namespace and the key compared with
# the pinned ones, and the signature over M' verified by openssl pkeyutl (OpenSSL 3.5 or later). Where this openssl cannot (or there is
# none) it is left unchecked, said so; unless the peer requires it, which it does from its first ML-DSA check on (the pq_required
# marker in its state folder) or from the start when the script was downloaded so: then a directory it cannot check is refused.
_PULL_MLDSA = r'''
def mldsa_ok(pq, payload, pinned, ns, tmp, state=None, required=False):
    # True when the ML-DSA-87 half was checked and verifies, False when it was left unchecked (and that is allowed here)
    import base64, hashlib, struct
    marker = state / "pq_required" if state is not None else None
    required = required or (marker is not None and marker.exists())
    if not pinned:
        if required:
            sys.exit("this peer requires the post-quantum (ML-DSA-87) signature, and this script pins no ML-DSA-87 key: download it again")
        return False
    try:
        have = subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, text=True)
        why = None if have.returncode == 0 and "ML-DSA-87" in have.stdout else "openssl here cannot verify ML-DSA-87 (OpenSSL 3.5 or later can)"
    except OSError:
        why = "openssl is not installed here (OpenSSL 3.5 or later verifies ML-DSA-87)"
    if why:
        if required:
            sys.exit(why + ", and this peer requires the post-quantum signature (it checked one before, or its script was made so)")
        print(why + ": the post-quantum signature is not checked", file=sys.stderr)
        return False
    if pq is None:
        sys.exit("the directory has no post-quantum (ML-DSA-87) signature, and one is required")
    raw = base64.b64decode(pq)
    nsb = ns.encode()
    head = b"SFSIG1" + struct.pack(">I", len(nsb)) + nsb + struct.pack(">I", 2592)
    key = raw[len(head):len(head) + 2592]
    if len(raw) != len(head) + 2592 + 4 + 4627 or not raw.startswith(head) or raw[len(head) + 2592:len(head) + 2596] != struct.pack(">I", 4627) or base64.b64encode(key).decode() not in pinned:
        sys.exit("the post-quantum signature is not for this directory, or not by a pinned key")
    (tmp / "pq.sig").write_bytes(raw[-4627:])
    (tmp / "pq.der").write_bytes(bytes.fromhex("30820a32300b060960864801650304031303820a2100") + key)
    (tmp / "pq.msg").write_bytes(b"STORAGEFORGE-MLDSA87-V1\x00" + nsb + b"\x00" + hashlib.sha512(payload.encode()).digest())
    try:
        ok = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(tmp / "pq.der"), "-rawin",
                             "-in", str(tmp / "pq.msg"), "-sigfile", str(tmp / "pq.sig")], capture_output=True)
    except OSError:
        sys.exit("openssl could not be run to verify the post-quantum (ML-DSA-87) signature")
    if ok.returncode != 0:
        sys.exit("the post-quantum (ML-DSA-87) signature does not verify")
    if marker is not None and not marker.exists():
        marker.write_text("this peer checked an ML-DSA-87 signature: from now on it takes no directory it cannot check\n")
    return True
'''


# The relay paths of a directory, on the peer that pulled it (mirror_pull_script). The peer finds itself by the public key of its own
# interface. For a pair it is an end of, the endpoint of the other end is left as it is while the paths say the pair is relayed, or
# while it is at one of the pair's relays (the caller's probe put it there, or on the callee WireGuard followed the caller to it):
# the callee's pull then never sends the pair back to the direct address that is down. For the pairs it is the caller of, it writes
# the path and via lines its path probe steers by (ringpath.steer_text, which this matches line for line) to the steer file, in
# place whole, and for a pair only a learning relay can carry, on either end, its learn lines and its learnhow line (this end's role,
# and the other end's own endpoint from the directory to try the direct path at, when both ends have one): only from paths whose
# ML-DSA-87 half it checked, so a host that cannot check it keeps the last file it could.
_PULL_PATHS = r'''
import ipaddress, re
STEER = pathlib.Path(os.environ.get("SFNET_STEER") or "@STEER@")
def split_ep(t):
    t = str(t or "").strip()
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif t.count(":") == 1:
        host, _, port = t.partition(":")
    else:
        return None
    try:
        return str(ipaddress.ip_address(host)), int(port) if port.isdigit() else None
    except ValueError:
        return None
def wg_lines(*what):
    try:
        return subprocess.run(["wg", "show", iface, *what], capture_output=True, text=True).stdout
    except OSError:
        return ""
# only paths whose ML-DSA-87 half was checked are read at all: without them the interface is not asked anything
taken = pq_checked and isinstance(doc.get("paths"), dict)
own = wg_lines("public-key").strip() if taken else ""
keys = {p.get("host"): p.get("public_key") for p in doc.get("peers") or [] if isinstance(p, dict)}
eps = {p.get("host"): p.get("endpoint") for p in doc.get("peers") or [] if isinstance(p, dict) and p.get("endpoint")}
me = next((h for h, k in keys.items() if k and k == own), None)
now_at = {}
for line in (wg_lines("endpoints") if taken else "").splitlines():
    k, _, v = line.partition("\t")
    now_at[k.strip()] = v.strip()
mine = {}
for e in (doc.get("paths") or {}).get("pairs") or []:
    if isinstance(e, dict) and me is not None and me in (e.get("pair") or []):
        mine[e["callee"] if e.get("caller") == me else e.get("caller")] = e
def relayed(p):
    e = mine.get(p.get("host"))
    if e is None or not pq_checked:
        return False
    if e.get("mode") == "relay":
        return True
    at = split_ep(now_at.get(p.get("public_key")))
    if at is None:
        return False
    for r in e.get("relays") or []:
        if r.get("near") is True and e.get("caller") != me and not ipaddress.ip_address(at[0]).is_global:
            return True
        ep = split_ep(r.get("endpoint"))
        if ep and ep[0] == at[0] and (e.get("caller") != me or ep[1] == at[1]):
            return True
    return False
KEY = re.compile(r"[A-Za-z0-9+/]{43}=")
EP = re.compile(r"(?:\[[0-9a-fA-F:.]{2,45}\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}")
def write_steer():
    if "paths" not in doc:
        return
    if not pq_checked:
        print("the relay paths are not taken: their post-quantum (ML-DSA-87) signature cannot be checked here", file=sys.stderr)
        return
    if me is None:
        return
    lines = []
    for other in sorted(o for o, e in mine.items() if e.get("caller") == me or e.get("learn") is True):
        e, key = mine[other], keys.get(other) or ""
        if KEY.fullmatch(key) and e.get("learn") is True:
            got = [f"learn {key} {r['endpoint']} {r['relay']}" for r in e.get("relays") or [] if isinstance(r, dict) and r.get("relay") not in (other, me)
                   and NAME.fullmatch(str(r.get("relay"))) and EP.fullmatch(str(r.get("endpoint") or ""))]
            if got and "anchor" in e:
                d = eps.get(other) if eps.get(me) else None
                ok = bool(d) and EP.fullmatch(str(d)) and not any(lo <= int(str(d).rsplit(":", 1)[1]) <= hi for lo, hi in ((41000, 41999), (44000, 44999)))
                got.append(f"learnhow {key} {'anchor' if e['anchor'] == me else 'roam'} {d if ok else '-'}")
            lines += got
            continue
        if not (KEY.fullmatch(key) and EP.fullmatch(str(e.get("direct") or ""))):
            continue
        vias = [(r["relay"], r["endpoint"]) for r in e.get("relays") or [] if isinstance(r, dict) and r.get("relay") != other
                and NAME.fullmatch(str(r.get("relay"))) and EP.fullmatch(str(r.get("endpoint") or ""))]
        if vias:
            lines.append(f"path {key} {e['direct']} {'icmp' if e.get('underlay') == 'icmp' else 'none'}")
            lines += [f"via {key} {ep} {r}" for r, ep in vias]
    text = ("# storageforge-path steer file, written by storageforge-sfnet-pull from signed paths it verified. Read by the path probe each round\n"
            f"seq {int(doc['seq'])}\nexpires {int(doc['expires'])}\n" + "".join(f"{x}\n" for x in lines))
    STEER.parent.mkdir(parents=True, exist_ok=True)
    part = STEER.with_name("." + STEER.name + ".part")
    part.write_text(text)
    os.chmod(part, 0o644)
    os.replace(part, STEER)
    print("the path probe steers", len([x for x in lines if x.startswith("path ")]) + len({x.split()[1] for x in lines if x.startswith("learn ")}),
          "pair(s) by the signed paths, seq", doc["seq"])
'''


def _steer_file() -> str:
    from . import ringpath
    return ringpath.STEER_FILE


def mirror_pull_script(mirrors: list[str], signers: list[str], iface: str = INTERFACE, mldsa_signers=(), require_pq: bool = False) -> str:
    """A shell script for a roaming peer, run by hand or from a timer: it fetches the signed directory from the first mirror that
    answers (the controller's public /sfnet/directory.json, a member that serves its copy, then the copy this peer holds), checks the
    sshsig signature against the signer keys pinned in it, and the ML-DSA-87 signature against the ML-DSA keys pinned in it where
    there are any (mldsa_signers, and an openssl that can), refuses an expired directory or one older than the last it took, sets the
    WireGuard endpoint of each peer it lists, and keeps the directory as the copy a later run, or a mirror, reads. Once it has checked
    an ML-DSA-87 signature it requires one (a marker in its state folder); require_pq makes it require one from its first run.
    With relay paths in the directory, it leaves the endpoint of a relayed pair as it is on both ends, and writes the path probe's
    steer file for the pairs it is the caller of (_PULL_PATHS), from paths whose ML-DSA-87 half it checked."""
    import shlex
    from . import pqsign
    clean_mirrors = [str(m).strip() for m in mirrors if str(m).strip()]
    clean_signers = [str(k).strip() for k in signers if str(k).strip()]
    if not clean_mirrors or not clean_signers:
        raise NetworkError('at least one mirror URL and one directory signer key are required')
    signer_lines = ''.join(f'sfnet {k}\n' for k in clean_signers)
    pinned_pq = [pqsign.public_b64(k) for k in mldsa_signers if str(k).strip()]
    if require_pq and not pinned_pq:
        raise NetworkError('a script that requires the post-quantum signature needs the ML-DSA-87 key pinned: sign the directory again')
    mirror_args = ' '.join(shlex.quote(u) for u in clean_mirrors)
    return (
        '#!/usr/bin/env bash\n'
        '# Written by StorageForge: pulls the signed SFNet directory and sets the WireGuard endpoints it lists. Run as root.\n'
        'set -euo pipefail\n'
        f'IFACE={shlex.quote(iface)}\n'
        'STATE=${SFNET_STATE:-/var/lib/storageforge-sfnet}\n'
        'mkdir -p "$STATE"\n'
        'TMP=$(mktemp -d)\n'
        'trap \'rm -rf "$TMP"\' EXIT\n'
        'cat > "$TMP/allowed" <<\\ALLOWED\n'
        f'{signer_lines}'
        'ALLOWED\n'
        f'for url in {mirror_args} "file://$STATE/directory.json"; do\n'
        '  if curl -fsSL --max-time 10 "$url" > "$TMP/resp.json" 2>/dev/null; then\n'
        '    if python3 - "$TMP" "$STATE" "$IFACE" <<\\PY\n'
        'import json, os, pathlib, subprocess, sys, time\n'
        'tmp, state, iface = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]\n'
        'resp = json.loads((tmp / "resp.json").read_text())\n'
        '# the exact text that was signed: re-serialising the parsed directory would give other bytes\n'
        'payload = resp.get("directory_json") or ""\n'
        'sig = resp.get("signature") or ""\n'
        '(tmp / "dir.sig").write_text(sig)\n'
        'doc = json.loads(payload)\n'
        'seq_file = state / "seq"\n'
        'min_seq = int(seq_file.read_text().strip() or 0) if seq_file.exists() else 0\n'
        'if doc.get("format") != 1 or doc.get("network") != iface or not isinstance(doc.get("seq"), int):\n'
        '    sys.exit("not a StorageForge network directory")\n'
        'if doc["seq"] < min_seq or doc.get("expires", 0) <= time.time():\n'
        '    sys.exit("an expired directory, or one older than the last one taken")\n'
        '# the shape of the signature text first, by the grammar every verifier keeps (pqsign.SHAPE_PY, carried here word for word);\n'
        '# then ssh-keygen is given the SSH signature alone, armored again\n'
        + pqsign.SHAPE_PY.lstrip('\n')
        + 'try:\n'
        '    ssh_b64, pq_b64 = sig_shape(sig)\n'
        'except ValueError as exc:\n'
        '    sys.exit(f"the directory signature is refused: {exc}")\n'
        '(tmp / "dir.ssh.sig").write_text("-----BEGIN SSH SIGNATURE-----\\n" + ssh_b64 + "\\n-----END SSH SIGNATURE-----\\n")\n'
        f'subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(tmp / "allowed"), "-I", "sfnet", "-n", {DIRECTORY_NS!r}, "-s", str(tmp / "dir.ssh.sig")], input=payload.encode(), check=True, stdout=subprocess.DEVNULL)\n'
        + _PULL_MLDSA.lstrip('\n')
        + f'pq_checked = mldsa_ok(pq_b64, payload, {pinned_pq!r}, {DIRECTORY_NS!r}, tmp, state, {bool(require_pq)!r})\n'
        + _PULL_PATHS.lstrip('\n').replace('@STEER@', _steer_file()) +
        'for p in doc.get("peers") or []:\n'
        '    if p.get("public_key") and p.get("endpoint"):\n'
        '        if relayed(p):\n'
        '            print("left the endpoint of", p.get("host"), "as it is: the signed paths relay the pair, and it is at one of its relays or is to be")\n'
        '            continue\n'
        '        subprocess.run(["wg", "set", iface, "peer", p["public_key"], "endpoint", p["endpoint"]], check=False)\n'
        'write_steer()\n'
        'part = state / ".directory.json.part"\n'
        'part.write_text(json.dumps({"directory_json": payload, "signature": sig, "namespace": resp.get("namespace")}))\n'
        'os.replace(part, state / "directory.json")\n'
        'seq_file.write_text(str(doc["seq"]))\n'
        'print("took the signed directory, seq", doc["seq"])\n'
        'PY\n'
        '    then exit 0; fi\n'
        '  fi\n'
        'done\n'
        'echo "no mirror gave a signed directory newer than the last one taken" >&2\n'
        'exit 1\n'
    )


MIRROR_URL = re.compile(r'https?://[^\s\'"`$\\]{1,500}')


def directory_pull_script(cached: dict | None, *, url: str | None = None, mirrors: list[str] | None = None,
                          base_url: str | None = None, require_pq: bool = False) -> str:
    """Shared mirror URL check and dual-pinned pull script builder used by routes_infra, cli, and steps_infra."""
    if not cached or not cached.get('signer_public'):
        raise NetworkError('sign the directory first before downloading a roaming-peer pull script')
    raw = [url or ''] + list(mirrors or [])
    cleaned = [str(u).strip() for u in raw if str(u).strip()]
    if any(not MIRROR_URL.fullmatch(u) for u in cleaned):
        raise ValueError('a mirror is an http:// or https:// URL')
    if url and str(url).strip():
        chosen = cleaned
    else:
        if not base_url or not str(base_url).strip():
            if not cleaned:
                raise ValueError('give --url or set report_url in Settings')
            chosen = cleaned
        else:
            base = str(base_url).strip().rstrip('/') + '/sfnet/directory.json'
            if not MIRROR_URL.fullmatch(base):
                raise ValueError('a mirror is an http:// or https:// URL')
            chosen = [base] + cleaned
    return mirror_pull_script(chosen, [cached['signer_public']], iface=INTERFACE,
                              mldsa_signers=[cached['signer_mldsa87']] if cached.get('signer_mldsa87') else [],
                              require_pq=bool(require_pq))
