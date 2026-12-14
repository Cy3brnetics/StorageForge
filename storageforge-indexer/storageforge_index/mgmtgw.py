"""Management gateways: what is not a member of the storage network (a BMC, a switch, a RouterOS router) is administered over it
through a member on its management LAN (the ring, relay and lockdown design, docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md,
section 2 "Later phase: non-members", Phase 8).

A management subnet is a record of the network (network['mgmt']): the subnet, one or two gateways (members with an address on that
LAN), the one that carries it now (`active`), the administration ports it is reached on, and the BMCs on it with their checklist.

    the subnet as a route      the active gateway's peer, on the member the controller is and on every access hub, carries the subnet
                               beside its own /32 (sfnet.desired_peers): the one exception to the /32 rule beside the access hubs',
                               recorded in the crypto inventory. No other member is given it, so a member's own LAN keeps its route.
                               WireGuard gives a range to one peer at a time, so of two gateways only the active one carries it;
                               failover() moves it to the other, and the next plan's wg-peer steps say so to the controller and hubs.
                               Where the controller runs on its link, the link routes it on sf0 itself (link version 5), so the
                               controller reaches what is behind the gateway (controller_route); the wg-peer step routes it on a
                               member. A route no peer carries any longer goes, on both: a subnet taken away leaves none behind.
    what a gateway forwards    the sfnet table's forward chain on each gateway, active or standby (accessrules._gateway_forward): from
                               the controller's own addresses and the operator devices' /32s, arriving on the interface, to the
                               subnet's administration ports, and the replies; everything else between the interface and the subnet
                               is dropped, both ways. A NAT chain masquerades it, so what is there sees the gateways' LAN addresses
                               alone, which is what ros-service-from lets in. An access hub forwards its operator devices to the same
                               ports of the subnet (accessrules._operator_forward), and their profiles route it.
    the way back               the plan's sfnet-rules steps run under sf-fw-rollback like every storage network rule change; a table that
                               goes back to one from before the gateway leaves its subnets shut off from the interface
                               (storageforge-fwrules gwguard-set), never forwarded with nothing to stop it.

Two gateways per subnet are recommended: with one, the plan and the page warn of a single point of failure. A subnet is one record:
a second gateway joins the record of the same subnet, and a subnet that overlaps another record's, the storage network's range, a
default route, or a LAN the controller's member or an access hub is on (whose route it would take into the tunnel), is refused.

    add(conn, actor, subnet, gateway, ...)   a subnet with its first gateway, or a second gateway for it
    remove(conn, actor, subnet, gateway)     a gateway off a subnet (the other carries it), or the whole subnet; refused by the lockdown's
                                             dependency guard when a locked host's BMC console is reached only through it
    failover(conn, actor, subnet, to)        the other gateway carries the subnet from the next plan
    set_bmc / remove_bmc / tick              the BMCs of a subnet and the checklist items a person vouches for
    probe_bmc(conn, actor, subnet, address)  ask the BMC from the controller, through the gateway, what it answers (bmcprobe.py): plain
                                             HTTP, its TLS, Redfish's service root, IPMI over LAN before a session; kept on its record
    listing(conn)                            each subnet, its gateways (with their LAN address and whether their rules are on), warnings,
                                             and each BMC's checklist, the forward path verified by exposure from the gateway's reading
    plan(conn, actor, rollback, open_vault)  sfnet-rules on every gateway and access hub, then the network's own steps
    service_addresses(conn, address)         what ros-service-from lets in on a RouterOS device at that address: the LAN /32s of its
                                             subnet's gateways (netdevice.service_from)
    inventory_rows(conn)                     the crypto inventory's rows: each subnet's trust, and each device's sessions behind it
    problems(conn)                           the findings, as alerts

BMCs have no access list StorageForge writes. Each gets a checklist: what the readings can show is verified from them (the subnet is
carried; exposure walks the active gateway's forward chain from the controller, from another member and to a port that is not an
administration port), and what only a person can see at the BMC is ticked by a person, who and when recorded. A BMC that answers plain
HTTP is a finding: an access hub and the gateway's LAN leg see what an operator sends it.

A probe from the controller (bmcprobe.py) is evidence too: what it saw against an item (plain HTTP or TLS below 1.2 under https;
cipher suite 0, an anonymous login, a null user name or IPMI 1.5 without authentication under ipmi) counts against the BMC whatever a
person ticked, and the page says why. A probe that saw nothing wrong never ticks an item for a person: a BMC answers what it is asked,
not what its own access list or its accounts are. Tested against DMTF's Redfish mockup server and OpenIPMI's ipmi_sim, not a real BMC.
"""
from __future__ import annotations

import copy
import ipaddress
import re
import time

from . import sfcontroller, sfnet, sfnetwork
from .db import Conn
from .when import now_text

NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}')
MAX_GATEWAYS = 2                 # a primary and a standby: WireGuard carries a range on one peer at a time
PREFIX_MIN, PREFIX_MAX = 16, 30  # a management LAN: not wider than a /16, and with room for a gateway and something to manage
MAX_PORTS = 16
MAX_BMCS = 256
MAX_BREAKGLASS = 8
SHARED = ipaddress.ip_network('100.64.0.0/10')
BMC_PORTS = (443, 623)           # a BMC's web panel (Redfish too) and IPMI over LAN
NOT_ADMIN = 3306                 # a port no subnet forwards to: what exposure checks is dropped
# what only a person at the BMC can see, each ticked by a person, who and when recorded
CHECKS = (('acl', 'Its own access list, where it has one, lets in the gateways\' LAN addresses only'),
          ('accounts', 'Its default account is renamed or off, and each person has an account of their own with a strong password'),
          ('ipmi', 'IPMI over LAN is off, or on with cipher suite 0 and anonymous login refused'),
          ('dedicated', 'It is on its own management port, not shared with the host\'s data network'),
          ('firmware', 'Its firmware is current'))
AUTO = ('carried', 'forward', 'https', 'probe')
# ros-service-from: the services of a RouterOS device it limits, and the ports they answer on
SERVICES = ('winbox', 'api', 'api-ssl', 'www', 'www-ssl', 'ssh')
SERVICE_PORTS = {'winbox': 8291, 'api': 8728, 'api-ssl': 8729, 'www': 80, 'www-ssl': 443, 'ssh': 22}


def _now() -> int:
    return int(time.time())


# ── the subnet ──────────────────────────────────────────────────────
def check_subnet(network: dict, text, same_ok: bool = False) -> ipaddress.IPv4Network:
    """The subnet, refused unless it is a private IPv4 network of /16 to /30 with no host bits set, no default route, outside the
    storage network's range (its operator slice too) and the shared range, and overlapping no other management subnet on record
    (the same subnet is a second gateway for it when same_ok)."""
    raw = str(text or '').strip()
    if not re.fullmatch(r'[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}', raw):
        raise sfnet.NetworkError(f'{raw[:60]!r} is not an IPv4 network: give it as 192.168.88.0/24')
    try:
        net = ipaddress.ip_network(raw, strict=True)
    except ValueError:
        raise sfnet.NetworkError(f'{raw} has host bits set: give the network itself, as {ipaddress.ip_network(raw, strict=False)}') from None
    if net.prefixlen == 0:
        raise sfnet.NetworkError('a default route is never a management subnet')
    if not PREFIX_MIN <= net.prefixlen <= PREFIX_MAX:
        raise sfnet.NetworkError(f'a management subnet is a /{PREFIX_MIN} to a /{PREFIX_MAX}: {net} is not')
    if not net.is_private or net.overlaps(SHARED) or net.is_loopback or net.is_link_local or net.is_multicast or net.is_reserved:
        raise sfnet.NetworkError(f'{net} is not a private network: a management subnet is a LAN of yours (10/8, 172.16/12, 192.168/16)')
    if net.overlaps(ipaddress.ip_network(network['range'])):
        raise sfnet.NetworkError(f'{net} overlaps the storage network\'s range {network["range"]}')
    for rec in network.get('mgmt') or []:
        other = ipaddress.ip_network(rec['subnet'])
        if other == net and same_ok:
            continue
        if other.overlaps(net):
            raise sfnet.NetworkError(f'{net} overlaps the management subnet {other}' + (f' ({rec["name"]})' if rec.get('name') else '')
                                     + (': add the gateway to that one instead' if other == net else ''))
    return net


def _ports(v, what: str, default) -> list[int] | None:
    """A list of ports, or None for the default."""
    if v is None or v == '':
        return None
    items = v if isinstance(v, list) else str(v).replace(' ', '').split(',')
    out = []
    for p in items:
        s = str(p).strip()
        if not re.fullmatch(r'[0-9]{1,5}', s) or not 0 < int(s) < 65536:
            raise sfnet.NetworkError(f'{what}: {s[:12]!r} is not a port')
        out.append(int(s))
    if len(out) > MAX_PORTS:
        raise sfnet.NetworkError(f'{what}: at most {MAX_PORTS} ports')
    out = sorted(set(out))
    return None if out == sorted(default) else out


def _record(network: dict, subnet) -> dict:
    s = str(subnet or '').strip()
    rec = next((r for r in network.get('mgmt') or [] if r['subnet'] == s), None)
    if rec is None:
        raise LookupError(f'no management subnet {s[:60]}')
    return rec


def _iface_names(network: dict) -> set:
    return {sfnet.iface_of(network), sfnet.INTERFACE}


def lan_address(conn: Conn, network: dict, host: str, subnet: str) -> tuple[str, str] | None:
    """(the host's address on the subnet, its interface), from its last network reading; None when it has none there."""
    from . import netfacts
    net = ipaddress.ip_network(subnet)
    for i in (netfacts.reading(conn, host) or {}).get('interfaces') or []:
        if not isinstance(i, dict) or i.get('name') in _iface_names(network) or i.get('kind') == 'wireguard':
            continue
        for a in i.get('addresses') or []:
            try:
                ip = ipaddress.ip_address(str(a.get('ip')))
            except ValueError:
                continue
            if ip.version == 4 and ip in net and ip not in (net.network_address, net.broadcast_address):
                return str(ip), str(i.get('name'))
    return None


def _clashes(conn: Conn, network: dict, net: ipaddress.IPv4Network, takers) -> list[str]:
    """The route takers (the controller's member, the access hubs) whose own LAN the subnet overlaps, by their last network reading:
    the subnet's route into the tunnel would take theirs."""
    from . import netfacts
    out = []
    for h in sorted(takers):
        if h == sfcontroller.NAME:
            continue
        facts = netfacts.reading(conn, h) or {}
        nets = []
        for i in facts.get('interfaces') or []:
            if not isinstance(i, dict) or i.get('name') in _iface_names(network):
                continue
            nets += [f'{a.get("ip")}/{a.get("prefix")}' for a in i.get('addresses') or [] if a.get('ip') and a.get('prefix') is not None]
        nets += [str(r.get('dst')) for r in facts.get('routes') or [] if isinstance(r, dict) and r.get('dst') and r.get('dst') != 'default'
                 and r.get('dev') not in _iface_names(network)]
        for n in nets:
            try:
                other = ipaddress.ip_network(n, strict=False)
            except ValueError:
                continue
            if other.version == 4 and other.prefixlen > 0 and other.overlaps(net):
                out.append(f'{h} is on {other} itself')
                break
    return out


def _gateway_member(conn: Conn, network: dict, name) -> dict:
    m = next((x for x in network['members'] if x['host'].lower() == str(name or '').strip().lower() and x['state'] == 'active'), None)
    if m is None:
        raise sfnet.NetworkError(f'{name or "(none)"} is not an active member of the storage network')
    if m['host'] == sfcontroller.NAME:
        raise sfnet.NetworkError('the controller\'s link does not forward, so it cannot be a gateway: pick a member that is a scanned host')
    if not conn.scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': m['host']}):
        raise sfnet.NetworkError(f'{m["host"]} is not a scanned host')
    return m


def add(conn: Conn, actor: str, subnet, gateway, name: str | None = None, tcp=None, udp=None) -> dict:
    """A management subnet with its first gateway, or a second gateway for one on record. The gateway must have an address on the
    subnet in its last network reading. Nothing reaches a host until the gateway plan."""
    with conn.tx():
        network = sfnetwork._network(conn)
        net = check_subnet(network, subnet, same_ok=True)
        m = _gateway_member(conn, network, gateway)
        lan = lan_address(conn, network, m['host'], str(net))
        if lan is None:
            raise sfnet.NetworkError(f'{m["host"]} has no address on {net} in its last network reading: a gateway is on the management LAN itself. '
                                     'Scan it again once it is')
        recs = network.setdefault('mgmt', [])
        rec = next((r for r in recs if r['subnet'] == str(net)), None)
        if rec is None:
            label = str(name or '').strip()
            if label and not NAME.fullmatch(label):
                raise sfnet.NetworkError('a subnet\'s name is letters, digits, space, dot, dash and underscore, up to 60')
            rec = {'subnet': str(net), 'name': label, 'gateways': [], 'active': None, 'lan': {},
                   'tcp': _ports(tcp, 'TCP ports', sfnet.GATEWAY_TCP), 'udp': _ports(udp, 'UDP ports', sfnet.GATEWAY_UDP),
                   'bmcs': [], 'created': _now(), 'created_by': actor[:60]}
            recs.append(rec)
        if m['host'] in rec['gateways']:
            raise sfnet.NetworkError(f'{m["host"]} is already a gateway of {net}')
        if len(rec['gateways']) >= MAX_GATEWAYS:
            raise sfnet.NetworkError(f'{net} has its {MAX_GATEWAYS} gateways: a primary and a standby. Take one off first')
        takers = sfnet.route_takers(network)
        bad = _clashes(conn, network, net, takers)
        if bad:
            raise sfnet.NetworkError(f'{net} cannot be routed into the storage network: ' + '; '.join(bad)
                                     + '. A member on that LAN reaches it directly, and the route into the tunnel would take its own')
        rec['gateways'].append(m['host'])
        rec['lan'][m['host']] = lan[0]
        rec['active'] = rec['active'] or m['host']
        sfnetwork._save(conn, network, actor)
    return describe(conn, rec['subnet'])


def _guard(conn: Conn, before: dict, after: dict, what: str) -> None:
    """The lockdown's dependency guard (sfnetwork._guard), and one of its own: a locked host whose recorded BMC console (break-glass,
    not reachable without the private network) is on a subnet that is carried now keeps that subnet carried."""
    sfnetwork._guard(conn, before, after, what)
    from . import lockdown
    locked = lockdown.locked_hosts(conn)
    if not locked:
        return
    carried = lambda n: [ipaddress.ip_network(r['subnet']) for r in sfnet.mgmt_subnets(n) if r['carried']]      # noqa: E731
    was, now, bad = carried(before), carried(after), []
    for h in locked:
        for b in (lockdown.get(conn, h) or {}).get('breakglass') or []:
            if b.get('kind') != 'bmc' or b.get('reachable') or not b.get('address'):
                continue
            try:
                ip = ipaddress.ip_address(str(b['address']))
            except ValueError:
                continue
            if any(ip in n for n in was) and not any(ip in n for n in now):
                bad.append(f'the BMC console of {h} ({ip}), its break-glass, is reached through that subnet\'s gateway')
    if bad:
        raise sfnet.NetworkError(f'{what} is refused while hosts are under lockdown: ' + '; '.join(dict.fromkeys(bad))
                                 + '. Add another gateway for it first, or record another break-glass')


def remove(conn: Conn, actor: str, subnet, gateway=None) -> dict:
    """A gateway off a subnet (the other one carries it from the next plan), or with no gateway the whole subnet. {'subnet',
    'removed'}."""
    with conn.tx():
        network = sfnetwork._network(conn)
        before = copy.deepcopy(network)
        rec = _record(network, subnet)
        if gateway:
            name = next((g for g in rec['gateways'] if g.lower() == str(gateway).strip().lower()), None)
            if name is None:
                raise LookupError(f'{gateway} is no gateway of {rec["subnet"]}')
            rec['gateways'].remove(name)
            rec['lan'].pop(name, None)
            if rec['active'] == name:
                rec['active'] = rec['gateways'][0] if rec['gateways'] else None
            if not rec['gateways']:
                network['mgmt'].remove(rec)
            what = f'taking {name} off as the gateway of {rec["subnet"]}'
        else:
            network['mgmt'].remove(rec)
            what = f'taking the management subnet {rec["subnet"]} away'
        _guard(conn, before, network, what)
        sfnetwork._save(conn, network, actor)
    return {'subnet': rec['subnet'], 'removed': gateway or 'subnet'}


def failover(conn: Conn, actor: str, subnet, to=None) -> dict:
    """The other gateway (or the one named) carries the subnet: the next plan moves the subnet on the controller's and the hubs'
    peers to it. Its forward rules are there already, as a standby's are."""
    with conn.tx():
        network = sfnetwork._network(conn)
        before = copy.deepcopy(network)
        rec = _record(network, subnet)
        others = [g for g in rec['gateways'] if g != rec['active']]
        name = next((g for g in rec['gateways'] if g.lower() == str(to).strip().lower()), None) if to else (others[0] if others else None)
        if name is None:
            raise sfnet.NetworkError(f'{rec["subnet"]} has no other gateway to carry it: add a second one')
        m = sfnet.member(network, name)
        if not m or m['state'] != 'active':
            raise sfnet.NetworkError(f'{name} is not an active member: it cannot carry {rec["subnet"]}')
        rec['active'] = name
        _guard(conn, before, network, f'moving {rec["subnet"]} to {name}')
        sfnetwork._save(conn, network, actor)
    return describe(conn, rec['subnet'])


# ── BMCs ────────────────────────────────────────────────────────────
def _bmc_address(rec: dict, address) -> str:
    try:
        ip = ipaddress.ip_address(str(address or '').strip())
    except ValueError:
        raise sfnet.NetworkError(f'{str(address)[:60]!r} is not an IPv4 address') from None
    net = ipaddress.ip_network(rec['subnet'])
    if ip.version != 4 or ip not in net or ip in (net.network_address, net.broadcast_address):
        raise sfnet.NetworkError(f'{ip} is not an address on {net}')
    if str(ip) in (rec.get('lan') or {}).values():
        raise sfnet.NetworkError(f'{ip} is a gateway\'s own address')
    return str(ip)


def set_bmc(conn: Conn, actor: str, subnet, address, name: str = '', ports=None) -> dict:
    """A BMC on the subnet (or a new name or ports for one on record): its checklist starts with nothing ticked."""
    with conn.tx():
        network = sfnetwork._network(conn)
        rec = _record(network, subnet)
        ip = _bmc_address(rec, address)
        label = str(name or '').strip()
        if label and not NAME.fullmatch(label):
            raise sfnet.NetworkError('a BMC\'s name is letters, digits, space, dot, dash and underscore, up to 60')
        bmcs = rec.setdefault('bmcs', [])
        got = next((b for b in bmcs if b['address'] == ip), None)
        if got is None:
            if len(bmcs) >= MAX_BMCS:
                raise sfnet.NetworkError(f'at most {MAX_BMCS} BMCs on one subnet')
            got = {'address': ip, 'name': label, 'ports': list(BMC_PORTS), 'checks': {}, 'added': _now(), 'added_by': actor[:60]}
            bmcs.append(got)
        got['name'] = label or got.get('name') or ''
        if ports is not None:
            got['ports'] = _ports(ports, 'ports', ()) or []
            if not got['ports']:
                raise sfnet.NetworkError('a BMC answers on at least one port')
        sfnetwork._save(conn, network, actor)
    return got


def remove_bmc(conn: Conn, actor: str, subnet, address) -> dict:
    with conn.tx():
        network = sfnetwork._network(conn)
        rec = _record(network, subnet)
        ip = str(address or '').strip()
        got = next((b for b in rec.get('bmcs') or [] if b['address'] == ip), None)
        if got is None:
            raise LookupError(f'no BMC {ip[:60]} on {rec["subnet"]}')
        rec['bmcs'].remove(got)
        sfnetwork._save(conn, network, actor)
    return {'subnet': rec['subnet'], 'address': ip, 'removed': True}


def probe_bmc(conn: Conn, actor: str, subnet, address, probe=None) -> dict:
    """Ask the BMC what it answers, from the controller through the subnet's active gateway (bmcprobe.probe, on the ports the subnet
    forwards), and keep that on its record with who asked and when. Refused while no gateway carries the subnet."""
    from . import accessrules, bmcprobe
    network = sfnetwork._network(conn)
    rec = _record(network, subnet)
    got = next((b for b in rec.get('bmcs') or [] if b['address'] == str(address or '').strip()), None)
    if got is None:
        raise LookupError(f'no BMC {str(address)[:60]} on {rec["subnet"]}')
    if not next((r['carried'] for r in sfnet.mgmt_subnets(network) if r['subnet'] == rec['subnet']), False):
        raise sfnet.NetworkError(f'no gateway carries {rec["subnet"]}: there is no way to the BMC to ask it')
    tcp, udp = accessrules.gateway_ports(rec)
    result = (probe or bmcprobe.probe)(got['address'], tcp=tcp, udp=udp)       # no transaction is held while the BMC answers
    with conn.tx():
        network = sfnetwork._network(conn)
        rec = _record(network, subnet)
        got = next((b for b in rec.get('bmcs') or [] if b['address'] == str(address or '').strip()), None)
        if got is None:
            raise LookupError(f'no BMC {str(address)[:60]} on {rec["subnet"]}')
        got['probe'] = {**result, 'by': actor[:60], 'via': rec.get('active')}
        sfnetwork._save(conn, network, actor)
    return got


def tick(conn: Conn, actor: str, subnet, address, item: str, done: bool) -> dict:
    """A person vouches for (or takes back) one item of a BMC's checklist that only they can see: who and when are kept with it."""
    if item not in dict(CHECKS):
        raise sfnet.NetworkError(f'{str(item)[:30]!r} is not an item a person ticks: one of {", ".join(k for k, _ in CHECKS)}')
    with conn.tx():
        network = sfnetwork._network(conn)
        rec = _record(network, subnet)
        got = next((b for b in rec.get('bmcs') or [] if b['address'] == str(address or '').strip()), None)
        if got is None:
            raise LookupError(f'no BMC {str(address)[:60]} on {rec["subnet"]}')
        checks = got.setdefault('checks', {})
        if done:
            checks[item] = {'by': actor[:60], 'at': _now()}
        else:
            checks.pop(item, None)
        sfnetwork._save(conn, network, actor)
    return got


def _outsider(network: dict, sources: list[str]) -> str:
    """An address in the storage network's range that is neither the controller's nor an operator device's: the member exposure asks
    about, to see the gateway drop it."""
    taken = {s.split('/')[0] for s in sources}
    for m in network['members']:
        if m.get('state') == 'active' and m.get('address') and m['address'] not in taken:
            return m['address']
    net = ipaddress.ip_network(network['range'])
    return next(str(a) for a in net.hosts() if str(a) not in taken)


def forward_check(network: dict, rec: dict, bmc: dict, fw: dict | None, lan_if: str | None, controller_addresses=()) -> dict:
    """What exposure says of the active gateway's forward chain for this BMC, from the gateway's last reading: {'ok', 'text', 'bad'}.
    It walks the tables StorageForge writes (exposure.kernel_path, own only): from the controller to each of the BMC's ports the subnet
    forwards (accepted), from another member to the same (dropped), and from the controller to a port that is no administration port
    (dropped). ok None: there is no readable reading."""
    from . import accessrules, exposure
    if not fw or not fw.get('readable'):
        return {'ok': None, 'text': 'the gateway\'s firewall has not been read', 'bad': []}
    iface = sfnet.iface_of(network)
    srcs = accessrules.gateway_sources(network, controller_addresses)
    ops = set(accessrules.operator_sources(network))
    ctl = next((s.split('/')[0] for s in srcs if s not in ops), None)
    if ctl is None:
        return {'ok': None, 'text': 'the controller has no address on the storage network to check from', 'bad': []}
    tcp, udp = accessrules.gateway_ports(rec)
    bad = []

    def verdict(saddr, port, proto='tcp'):
        flow = {'proto': proto, 'port': port, 'iif': iface, 'oif': lan_if, 'daddr': bmc['address'], 'saddr': saddr, 'family': 'ip'}
        return exposure.kernel_path(fw, 'forward', flow, own_only=True)['verdict']
    other = _outsider(network, srcs)
    for p in bmc.get('ports') or []:
        proto = 'udp' if p in udp and p not in tcp else 'tcp'
        if p not in (tcp if proto == 'tcp' else udp):
            bad.append(f'port {p} is not one the subnet forwards to')
            continue
        if verdict(ctl, p, proto) != 'accept':
            bad.append(f'the controller is not let through to {p}')
        if verdict(other, p, proto) != 'drop':
            bad.append(f'another member ({other}) is let through to {p}')
    if verdict(ctl, NOT_ADMIN) != 'drop':
        bad.append(f'port {NOT_ADMIN}, no administration port, is let through')
    if bad:
        return {'ok': False, 'text': '; '.join(bad), 'bad': bad}
    return {'ok': True, 'text': f'only the controller and the operator devices reach {", ".join(map(str, bmc.get("ports") or []))} through the gateway, '
                                f'and nothing else is forwarded', 'bad': []}


def _controller_addresses(conn: Conn, network: dict, host: str) -> list[str]:
    """The controller's addresses in the network's range as this member sees them, when the controller is no member (as
    accessrules.member_ruleset works them out for the same table)."""
    from . import security
    net = ipaddress.ip_network(network['range'])
    out = []
    for a in security.controller_ips(conn, host):
        try:
            if ipaddress.ip_address(a) in net:
                out.append(a)
        except ValueError:
            continue
    return out


def checklist(conn: Conn, network: dict, rec: dict, bmc: dict, readings: dict | None = None) -> list[dict]:
    """The BMC's checklist: [{'item', 'auto', 'ok' (True, False, None: not known), 'text', 'by', 'at'}]."""
    from . import security
    out = []
    carried = next((r['carried'] for r in sfnet.mgmt_subnets(network) if r['subnet'] == rec['subnet']), False)
    out.append({'item': 'carried', 'auto': True, 'ok': bool(carried),
                'text': f'the subnet is carried by {rec.get("active")}' if carried else 'no active gateway carries the subnet'})
    fw = lan_if = None
    if carried:
        readings = readings if readings is not None else {}
        if rec['active'] not in readings:
            readings[rec['active']] = security.measurement(conn, rec['active'], 'infra')
        fw = (readings[rec['active']] or {}).get('firewall')
        lan = lan_address(conn, network, rec['active'], rec['subnet'])
        lan_if = lan[1] if lan else None
    ctl = () if network.get('controller') else _controller_addresses(conn, network, rec['active'])
    got = forward_check(network, rec, bmc, fw, lan_if, ctl) if carried else {'ok': None, 'text': 'nothing to check until a gateway carries it'}
    out.append({'item': 'forward', 'auto': True, 'ok': got['ok'], 'text': got['text']})
    from . import bmcprobe
    pr = bmc.get('probe') if isinstance(bmc.get('probe'), dict) else None
    found = bmcprobe.findings(pr)
    against = [f['text'] for f in found if f['item'] == 'https']
    plain = 80 in (bmc.get('ports') or [])
    if against:
        out.append({'item': 'https', 'auto': True, 'ok': False, 'text': '; '.join(against)})
    elif pr and pr.get('reached'):
        tls = pr.get('tls') or {}
        out.append({'item': 'https', 'auto': True, 'ok': True, 'text': 'the probe saw no plain HTTP' + (f', and {tls["version"]} on 443' if tls.get('version') else '')})
    else:
        out.append({'item': 'https', 'auto': True, 'ok': not plain,
                    'text': 'it answers plain HTTP on 80: an access hub and the gateway\'s LAN leg see what an operator sends it, its password too. '
                            'Turn HTTP off on the BMC and use 443' if plain else 'its panel is reached over TLS only, by the ports recorded for it'})
    if pr is None:
        out.append({'item': 'probe', 'auto': True, 'ok': None, 'text': 'not asked from the controller yet'})
    else:
        out.append({'item': 'probe', 'auto': True, 'ok': bool(pr.get('reached')), 'text': bmcprobe.summary(pr), 'by': pr.get('by'), 'at': pr.get('at')})
    for item, text in CHECKS:
        c = (bmc.get('checks') or {}).get(item)
        c = c if isinstance(c, dict) else None
        seen = [f['text'] for f in found if f['item'] == item]
        row = {'item': item, 'auto': False, 'ok': bool(c) and not seen, 'text': text, 'by': (c or {}).get('by'), 'at': (c or {}).get('at'), 'seen': '; '.join(seen) or None,
               'contradicted': bool(c) and bool(seen)}
        if item == 'ipmi' and not seen and pr and 'ipmi' in (pr.get('asked') or ()) and pr.get('reached') and not pr.get('ipmi'):
            row['seen'] = 'IPMI over LAN did not answer the controller on 623'
        out.append(row)
    return out


# ── what the page shows ─────────────────────────────────────────────
def warnings(network: dict, rec: dict) -> list[dict]:
    """[{'level', 'text'}] for one subnet: a single gateway, a gateway that is not an active member, no gateway carrying it."""
    out = []
    if len(rec.get('gateways') or []) < 2:
        out.append({'level': 'warn', 'code': 'single', 'text': f'{rec["subnet"]} has one gateway: a single point of failure. Add a second member on that LAN'})
    for g in rec.get('gateways') or []:
        m = sfnet.member(network, g)
        if not m or m.get('state') != 'active':
            out.append({'level': 'warn', 'code': 'inactive', 'text': f'{g} is not an active member of the storage network'})
    if not next((r['carried'] for r in sfnet.mgmt_subnets(network) if r['subnet'] == rec['subnet']), False):
        out.append({'level': 'crit', 'code': 'uncarried', 'text': f'no active gateway carries {rec["subnet"]}: fail over to the other, or add one'})
    return out


def controller_route(network: dict, rec: dict, link: dict | None) -> dict | None:
    """Whether the controller itself reaches the subnet, where it runs on its link (sfcontroller.report(): link version 5 routes each
    range a peer carries on sf0): {'ok' (True, False, None: not known yet), 'text'}. None where the controller is a member host, whose
    wg-peer step routes it, or the subnet is carried by nobody."""
    if network.get('controller') != sfcontroller.NAME or not next((r['carried'] for r in sfnet.mgmt_subnets(network) if r['subnet'] == rec['subnet']), False):
        return None
    if not link or not link.get('running'):
        return {'ok': None, 'text': 'the controller\'s link is not running: it routes the subnet once it is'}
    if (link.get('version') or 1) < sfcontroller.LINK_ROUTES:
        return {'ok': False, 'text': f'the controller\'s link is from an earlier release and routes no management subnet, so the controller itself does not reach '
                                     f'{rec["subnet"]}: {sfcontroller.OLD_LINK}'}
    if rec['subnet'] in (link.get('route_clash') or ()):
        return {'ok': False, 'text': f'where the controller runs, {rec["subnet"]} is a LAN or a route of its own already, so the link leaves it there and does '
                                     'not route it into the network: the controller reaches that LAN directly, not through the gateway'}
    if rec['subnet'] in (link.get('routes') or ()):
        return {'ok': True, 'text': f'the controller routes {rec["subnet"]} through the network to {rec.get("active")}'}
    return {'ok': None, 'text': 'the controller\'s link has not routed the subnet yet: it does once the subnet is on the gateway\'s peer there, a few seconds '
                                'after the network\'s next change is applied'}


def _link(readings: dict) -> dict | None:
    """What the controller's link last reported, read once per listing."""
    if ' link' not in readings:
        readings[' link'] = sfcontroller.report() if sfcontroller.configured() else None
    return readings[' link']


def _rules_on(reading: dict | None) -> bool | None:
    """Whether the gateway's last reading shows its forward rules in the storage network table (None: no readable reading)."""
    from . import accessrules
    fw = (reading or {}).get('firewall')
    if not fw or not fw.get('readable'):
        return None
    return 'sfnet-fwd-gw' in accessrules.counters_of(reading)


def describe(conn: Conn, subnet: str, network: dict | None = None, readings: dict | None = None) -> dict:
    from . import security
    network = network or sfnetwork._network(conn)
    rec = _record(network, subnet)
    carried = next(r['carried'] for r in sfnet.mgmt_subnets(network) if r['subnet'] == rec['subnet'])
    readings = readings if readings is not None else {}
    gws = []
    for g in rec['gateways']:
        if g not in readings:
            readings[g] = security.measurement(conn, g, 'infra')
        lan = lan_address(conn, network, g, rec['subnet'])
        m = sfnet.member(network, g) or {}
        gws.append({'host': g, 'active': g == rec['active'], 'lan': lan[0] if lan else (rec.get('lan') or {}).get(g), 'lan_iface': lan[1] if lan else None,
                    'lan_seen': bool(lan), 'member': m.get('state'), 'rules': _rules_on(readings[g])})
    tcp, udp = _ports_of(rec)
    route = controller_route(network, rec, _link(readings))
    said = warnings(network, rec) + ([{'level': 'warn', 'code': 'ctlroute', 'text': route['text']}] if route and route['ok'] is False else [])
    return {'subnet': rec['subnet'], 'name': rec.get('name') or '', 'active': rec['active'], 'carried': carried, 'gateways': gws, 'tcp': tcp, 'udp': udp,
            'controller_route': route, 'warnings': said, 'created': rec.get('created'), 'created_by': rec.get('created_by'),
            'bmcs': [{**{k: b.get(k) for k in ('address', 'name', 'ports', 'added', 'added_by')}, 'probed': (b.get('probe') or {}).get('at') if isinstance(b.get('probe'), dict) else None,
                      'checklist': checklist(conn, network, rec, b, readings)}
                     for b in rec.get('bmcs') or []]}


def _ports_of(rec: dict) -> tuple[list[int], list[int]]:
    from . import accessrules
    return accessrules.gateway_ports(rec)


def listing(conn: Conn) -> dict:
    """{'subnets': [describe()...], 'members': [{host, lan}], 'services', 'checks', 'default_tcp', 'default_udp'}."""
    from . import netfacts
    network = sfnetwork.load(conn)
    if network is None:
        return {'subnets': [], 'members': [], 'services': list(SERVICES), 'checks': [{'item': k, 'text': t} for k, t in CHECKS],
                'default_tcp': list(sfnet.GATEWAY_TCP), 'default_udp': list(sfnet.GATEWAY_UDP)}
    readings: dict = {}
    members = []
    for m in network['members']:
        if m['state'] != 'active' or m['host'] == sfcontroller.NAME or '(revoked' in m['host']:
            continue
        lans = []
        for i in (netfacts.reading(conn, m['host']) or {}).get('interfaces') or []:
            if isinstance(i, dict) and i.get('name') not in _iface_names(network) and i.get('kind') not in ('loopback', 'wireguard'):
                lans += [f'{a["ip"]}/{a["prefix"]}' for a in i.get('addresses') or [] if a.get('ip') and a.get('prefix') is not None and ':' not in str(a['ip'])]
        members.append({'host': m['host'], 'lan': lans})
    return {'subnets': [describe(conn, r['subnet'], network, readings) for r in network.get('mgmt') or []], 'members': members,
            'services': list(SERVICES), 'checks': [{'item': k, 'text': t} for k, t in CHECKS],
            'default_tcp': list(sfnet.GATEWAY_TCP), 'default_udp': list(sfnet.GATEWAY_UDP), 'controller_link': network.get('controller') == sfcontroller.NAME}


# ── the plan ────────────────────────────────────────────────────────
def rule_hosts(conn: Conn, network: dict) -> list[tuple[str, str]]:
    """(member, scope) for each member the gateway plan loads the rules on: every gateway, active or standby, every access hub, and
    every member whose loaded table still forwards for a subnet (one that was a gateway). A member whose table is loaded gets it whole
    (scope ''); one with none gets the forwarding rules alone (scope 'operators': no default deny)."""
    from . import accessrules, security
    gateways = {g for r in network.get('mgmt') or [] for g in r.get('gateways') or []}
    hubs = set(sfnet.access_hubs(network)) | {d[f'hub_{s}'] for d in network.get('devices') or [] for s in ('a', 'b') if d.get(f'hub_{s}')}
    out = []
    for h in accessrules.plan_hosts(conn):
        reading = security.measurement(conn, h, 'infra')
        was = 'sfnet-fwd-gw' in accessrules.counters_of(reading)
        if h not in gateways and h not in hubs and not was:
            continue
        on = accessrules.loaded(reading)
        out.append((h, '' if on else 'operators'))
    return out


def plan(conn: Conn, actor: str, rollback, open_vault=None) -> dict:
    """Save a change plan: first an sfnet-rules step with this rollback timer on each member rule_hosts names (a gateway's turns
    forwarding on, and its way back shuts its subnets off), then the network's steps, which put each subnet on the controller's and
    the hubs' peer of its active gateway. {'plan_id', 'tasks', 'name', 'warnings'}; refused while a subnet's active gateway has no
    address on it in its last reading."""
    from . import accessrules, changes
    try:
        minutes = int(str(rollback or '').strip())
    except ValueError:
        minutes = 0
    if not 0 < minutes <= accessrules.ROLLBACK_MAX:
        raise sfnet.NetworkError(f'a change to a gateway\'s forward rules needs a rollback timer: 1 to {accessrules.ROLLBACK_MAX} minutes')
    sfnetwork.observe(conn)
    sfnetwork._ensure_psk(conn, sfnetwork._network(conn), actor, open_vault)
    network = sfnetwork.load(conn)
    said = []
    for rec in network.get('mgmt') or []:
        for g in rec.get('gateways') or []:
            if lan_address(conn, network, g, rec['subnet']) is None:
                raise sfnet.NetworkError(f'{g} has no address on {rec["subnet"]} in its last network reading: take it off as a gateway, or scan it again')
        said += [w for w in warnings(network, rec)]
    hosts = rule_hosts(conn, network)
    for h, scope in hosts:
        accessrules.member_ruleset(conn, h, scope)           # every table builds before the plan names one
    todo = [{'type': 'sfnet-rules', 'host': h, 'params': {'state': 'present', 'rollback': str(minutes), **({'scope': scope} if scope else {})}}
            for h, scope in hosts] + sfnetwork.tasks(conn)
    if not todo:
        return {'plan_id': None, 'tasks': 0, 'warnings': said}
    name = f'Management gateways {now_text(seconds=True)}'
    return {'plan_id': changes.save_plan(conn, {'name': name, 'tasks': todo}, actor), 'tasks': len(todo), 'name': name, 'warnings': said}


# ── ros-service-from ────────────────────────────────────────────────
def service_addresses(conn: Conn, address: str, breakglass=()) -> dict:
    """What ros-service-from lets in on a device at this address: the LAN /32 of each gateway of the subnet it is on (both of a pair,
    so a failover keeps working), then the break-glass /32s given. {'subnet', 'gateways', 'addresses'}. Refused when the address is on
    no management subnet, or a gateway's LAN address is not known."""
    network = sfnetwork._network(conn)
    try:
        ip = ipaddress.ip_address(str(address or '').strip())
    except ValueError:
        raise sfnet.NetworkError(f'the device is recorded at {str(address)[:60]!r}: ros-service-from needs its IP address, on a management subnet') from None
    rec = next((r for r in network.get('mgmt') or [] if ip in ipaddress.ip_network(r['subnet'])), None)
    if rec is None:
        raise sfnet.NetworkError(f'{ip} is on no management subnet: add the subnet and its gateways on the storage network page first')
    lans = []
    for g in rec['gateways']:
        lan = lan_address(conn, network, g, rec['subnet'])
        got = lan[0] if lan else (rec.get('lan') or {}).get(g)
        if not got:
            raise sfnet.NetworkError(f'the gateway {g} has no address on {rec["subnet"]} in its last reading')
        lans.append(f'{got}/32')
    extra = []
    for b in breakglass or ():
        text = str(b or '').strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text if '/' in text else f'{text}/{32 if ":" not in text else 128}', strict=True)
        except ValueError:
            raise sfnet.NetworkError(f'break-glass {text[:60]!r} is not one address') from None
        if net.num_addresses != 1 or net.is_unspecified:
            raise sfnet.NetworkError(f'break-glass {text}: one address (a /32 or /128), not a range')
        if str(net) not in lans + extra:
            extra.append(str(net))
    if len(extra) > MAX_BREAKGLASS:
        raise sfnet.NetworkError(f'at most {MAX_BREAKGLASS} break-glass addresses')
    return {'subnet': rec['subnet'], 'gateways': list(rec['gateways']), 'addresses': lans + extra}


def service_text(addresses: list[str], services=SERVICES) -> str:
    """The change in the one network language: each service let in from these addresses only."""
    if not addresses:
        raise sfnet.NetworkError('a service limited to no address is a service nobody reaches')
    for s in services:
        if s not in SERVICES:
            raise sfnet.NetworkError(f'{str(s)[:20]!r} is not one of {", ".join(SERVICES)}')
    return ''.join(f'/ip service set numbers={s} address={",".join(addresses)}\n' for s in services)


# ── findings and the crypto inventory ───────────────────────────────
def problems(conn: Conn) -> dict:
    """The gateways' findings, as alerts (alerts._sources): {key: (kind, ref, title, message, level)}."""
    network = sfnetwork.load(conn)
    out: dict = {}
    if not network or not network.get('mgmt'):
        return out
    readings: dict = {}
    for rec in network['mgmt']:
        d = describe(conn, rec['subnet'], network, readings)
        for w in d['warnings']:
            out[f'mgmtgw-{w["code"]}:{rec["subnet"]}'] = ('mgmtgw', rec['subnet'], w['text'], w['text'], w['level'])
        for g in d['gateways']:
            if g['rules'] is False:
                out[f'mgmtgw-rules:{rec["subnet"]}:{g["host"]}'] = ('mgmtgw', g['host'], f'{g["host"]} does not forward for {rec["subnet"]} yet',
                                                                    'Its last reading has no gateway rules in the storage network table: save the gateway '
                                                                    'plan and run it from Changes', 'warn')
        for b in d['bmcs']:
            for c in b['checklist']:
                if c['item'] == 'https' and c['ok'] is False:
                    out[f'mgmtgw-http:{b["address"]}'] = ('mgmtgw', b['address'], f'The BMC {b["name"] or b["address"]} answers plain HTTP', c['text'], 'warn')
                if c['item'] == 'ipmi' and c.get('seen') and c['ok'] is False and not c['seen'].startswith('IPMI over LAN did not answer'):
                    out[f'mgmtgw-ipmi:{b["address"]}'] = ('mgmtgw', b['address'], f'The BMC {b["name"] or b["address"]} takes a login it should not', c['seen'],
                                                         'crit' if 'cipher suite 0' in c['seen'] or 'anonymous' in c['seen'] else 'warn')
                if c['item'] == 'forward' and c['ok'] is False:
                    out[f'mgmtgw-forward:{b["address"]}'] = ('mgmtgw', b['address'], f'The BMC {b["name"] or b["address"]} is reached by more than it should',
                                                            c['text'], 'crit')
    return out


GATEWAY_TRUST_EXCEPTION = ('Exception recorded on 2026-12-13 with management gateways (the ring design, Phase 8): the member the controller is and '
                           'every access hub trust this gateway\'s peer for a whole management subnet beside its own address, so a gateway that is '
                           'taken over can answer as anything on that LAN, to them. The tunnel to it keeps its preshared key, and what it forwards '
                           'is limited to the controller and the operator devices, on the administration ports.')
SESSIONS_EXCEPTION = ('Exception recorded on 2026-12-13 with management gateways (Phase 8): a device behind a gateway is not a member, so its '
                      'administration sessions use whatever it offers, end to end from the controller or the operator device: the tunnel '
                      'to the gateway is post-quantum by its preshared key, the hop from the gateway to the device is the device\'s own.')


def inventory_rows(conn: Conn) -> list[dict]:
    """Rows for cryptoinventory._wireguard: the gateways (always, so the guard can point at it), each subnet's trust, and each device
    behind one: the RouterOS devices on a subnet (netdevice) and its BMCs."""
    from . import netdevice
    from .cryptoinventory import row
    network = sfnetwork.load(conn)
    recs = (network or {}).get('mgmt') or []
    out = [row('sfnet-mgmt-gateways', 'WireGuard', 'Management gateways of the storage network', 'the WireGuard handshake and a preshared key (256 bits)',
               'classical-exception' if recs else 'hybrid',
               (f'{len(recs)} management subnet(s), each carried through its gateway\'s pair with its own preshared key; each a recorded exception below.' if recs
                else 'No management subnet.'))]
    if not recs:
        return out
    devices = netdevice.list_devices(conn)
    for rec in recs:
        net = ipaddress.ip_network(rec['subnet'])
        out.append(row(f'sfnet-gateway:{rec["subnet"]}', 'WireGuard', f'Management subnet {rec["subnet"]}: trusted to {rec.get("active") or "no gateway"}',
                       'WireGuard AllowedIPs (a trust, not a cipher)', 'classical-exception',
                       GATEWAY_TRUST_EXCEPTION + f' Gateways: {", ".join(rec.get("gateways") or [])}.', hosts=list(rec.get('gateways') or [])))
        for d in devices:
            try:
                inside = ipaddress.ip_address(d['address']) in net
            except ValueError:
                inside = False
            if inside:
                out.append(row(f'mgmt-device:{rec["subnet"]}:{d["name"]}', 'SSH', f'{d["label"]} {d["name"]} behind {rec["subnet"]}: its administration sessions',
                               'whatever the device offers', 'classical-exception', SESSIONS_EXCEPTION + ' Its SSH key exchange is probed and listed under SSH.',
                               device=d['name']))
        for b in rec.get('bmcs') or []:
            out.append(row(f'mgmt-bmc:{b["address"]}', 'TLS', f'BMC {b.get("name") or b["address"]} behind {rec["subnet"]}', 'whatever the BMC offers (its TLS, IPMI over LAN)',
                           'classical-exception', SESSIONS_EXCEPTION + (' It answers plain HTTP too, which is a finding.' if 80 in (b.get('ports') or []) else ''),
                           address=b['address']))
    return out
