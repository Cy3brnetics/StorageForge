"""Sites (the SF Edge design, "Sites" and "The site connector"): the places on local networks that published services live, each
with a site connector (storageforge-edge-site, a container) that dials out to its exits over the edge network and forwards to the
targets of the resources it serves, and to nothing else.

On the controller, a site is a thing of its own (owner's answer 6), kept in edge_sites:

    add      the site, pending until its connector enrols with the one-time token the plan shows once (a node of kind site, of the
             same name)
    allow    its target allow list: the address:port/protocol pairs on its network that resources may name. A resource cannot be
             given a target its site does not allow, so whoever manages resources cannot point an exit at anything else there
    retire   takes the connector off its exits and the controller; refused while a resource has its only targets there
    targets  each resource's targets on it, and the port the connector listens on for each, on its edge network address only

**targets.conf** is what the connector is told, in its bundle (publish.py): the site, its interface and address, its exits (their
edge network addresses and the endpoints it calls them at), and one line per target:

    forward <resource> <tcp|udp> <port it listens on> <exit>[,<exit>] <target address>:<port>

The connector makes its firewall from that file and nothing else (nft_ruleset), so whatever its nginx is told, the boundary holds:

    input    WireGuard from the exits' endpoints; from each exit's /32, on the edge interface, to the ports of the targets it may
             reach; replies to what the connector itself opened; the rest is counted, logged (rate-limited) and dropped
    output   WireGuard to the exits' endpoints; to each declared target address:port; to the controller's API, for bundles; DNS
             to the resolvers it was given; the rest is counted, logged (rate-limited) and dropped
    forward  nothing: the connector proxies, it never routes

nginx (stream, nginx_conf) listens on the edge network address only, per target, lets in only that target's exits, and forwards to
the one address:port. Deny by default at both layers.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time

from storageforge_index import accessrules

from . import drops, edgenet, edgepath, edgepolicy, tokens

TARGETS_FILE = 'targets.conf'
CHECK = ('storageforge-edge-site', 'check', '{staging}')
RELOAD = ('storageforge-edge-site', 'reload')
TABLE = 'storageforge_edge_site'
LISTEN_PORTS = (20000, 29999)
ONLINE = 180                    # seconds since the last pull for a connector to count as online
LOG_RATE = '10/minute burst 20 packets'
RATE_DNS = '50/second burst 100 packets'           # a site's DNS (sitedns.py), per source
PROTOCOLS = ('tcp', 'udp')
MAX_ALLOWED = 200
NAME = tokens.NAME


class SiteError(ValueError):
    """A site change that is refused, or a targets.conf the connector will not take."""


# ── address:port/protocol ───────────────────────────────────────────
def parse_target(text) -> tuple[str, int, str]:
    """'192.168.1.10:443', '192.168.1.10:53/udp' or '[fd00::5]:443/tcp' as (address, port, protocol). An address, never a
    name: the connector's firewall is written for it, and a name could be made to point elsewhere."""
    s = str(text or '').strip()
    proto = 'tcp'
    if '/' in s:
        s, _, proto = s.rpartition('/')
        if proto not in PROTOCOLS:
            raise SiteError(f'{text!r}: the protocol is tcp or udp')
    m = re.fullmatch(r'\[([^\]\s]+)\]:([0-9]{1,5})|([^:\[\]\s]+):([0-9]{1,5})', s)
    if not m:
        raise SiteError(f'{str(text)[:80]!r} is not address:port (an IPv6 address in [ ])')
    host, port = (m[1], m[2]) if m[1] else (m[3], m[4])
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise SiteError(f'{host!r} is not an IP address: a target is an address on the site\'s network, never a name') from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise SiteError(f'{ip} cannot be a target')
    if not 1 <= int(port) <= 65535:
        raise SiteError('the port is 1 to 65535')
    return str(ip), int(port), proto


def target_text(address: str, port: int, proto: str = 'tcp') -> str:
    host = f'[{address}]' if ':' in address else address
    return f'{host}:{int(port)}/{proto}'


def parse_allowed(value) -> list[str]:
    """A list of targets, or one text of them split by commas, spaces or lines, normalised and without repeats."""
    items = value if isinstance(value, list) else re.split(r'[\s,]+', str(value or ''))
    out = []
    for item in items:
        if str(item).strip():
            t = target_text(*parse_target(item))
            if t not in out:
                out.append(t)
    if len(out) > MAX_ALLOWED:
        raise SiteError(f'a site allows at most {MAX_ALLOWED} targets')
    return out


# ── the controller's side ───────────────────────────────────────────
def get(conn, name: str) -> dict | None:
    row = conn.execute('SELECT name, host, state, image, allowed_targets_json, created_at, created_by, retired_at FROM edge_sites WHERE name = ?',
                       (name,)).fetchone()
    if not row:
        return None
    return {'name': row[0], 'host': row[1], 'state': row[2], 'image': row[3], 'allowed': json.loads(row[4] or '[]'), 'created_at': row[5],
            'created_by': row[6], 'retired_at': row[7]}


def proto_of(resource_protocol: str) -> str:
    return 'udp' if resource_protocol == 'udp' else 'tcp'


def targets(conn, site: str | None = None, resource: str | None = None) -> list[dict]:
    q = ('SELECT t.resource, t.site, t.address, t.port, t.listen_port, t.weight, t.backup, r.protocol, '
         "(SELECT group_concat(x.exit, ' ') FROM (SELECT exit FROM edge_resource_exits WHERE resource = t.resource ORDER BY position) x) "
         'FROM edge_targets t JOIN edge_resources r ON r.name = t.resource WHERE 1 = 1')
    args: list = []
    if site:
        q += ' AND t.site = ?'
        args.append(site)
    if resource:
        q += ' AND t.resource = ?'
        args.append(resource)
    rows = conn.execute(q + ' ORDER BY t.resource, t.site, t.address, t.port', args).fetchall()
    return [{'resource': r[0], 'site': r[1], 'address': r[2], 'port': r[3], 'listen_port': r[4], 'weight': r[5], 'backup': bool(r[6]),
             'proto': proto_of(r[7]), 'exits': (r[8] or '').split()} for r in rows]


def only_here(conn, site: str) -> list[str]:
    """The resources whose every target is on this site: retiring it would leave them with none."""
    rows = conn.execute('SELECT resource, sum(site = ?), count(*) FROM edge_targets GROUP BY resource', (site,)).fetchall()
    return sorted(r[0] for r in rows if r[1] and r[1] == r[2])


def free_listen_port(conn, site: str) -> int:
    used = {r[0] for r in conn.execute('SELECT listen_port FROM edge_targets WHERE site = ? AND listen_port IS NOT NULL', (site,)).fetchall()}
    port = next((p for p in range(LISTEN_PORTS[0], LISTEN_PORTS[1] + 1) if p not in used), None)
    if port is None:
        raise SiteError(f'{site} has no port left to listen on')
    return port


def listing(conn, now: int | None = None) -> list[dict]:
    """Every site as the Sites page lists it: its state, its connector's node, its exits, its targets and its allow list."""
    now = int(now if now is not None else time.time())
    network = edgenet.load(conn)
    lk = edgenet.links(conn)
    nodes = {r[0]: {'kind': r[1], 'last_pull': r[2], 'applied': r[3], 'made': r[4], 'last_report': json.loads(r[5]) if r[5] else None}
             for r in conn.execute('SELECT name, kind, last_pull, applied_serial, bundle_serial, last_report FROM edge_nodes').fetchall()}
    out = []
    for (name,) in conn.execute('SELECT name FROM edge_sites ORDER BY name').fetchall():
        s = get(conn, name)
        node = nodes.get(name) if (nodes.get(name) or {}).get('kind') == 'site' else None
        if s['state'] == 'retired':
            state = 'retired'
        elif node is None:
            state = 'pending'
        elif node['last_pull'] and now - node['last_pull'] <= ONLINE:
            state = 'online'
        else:
            state = 'offline'
        m = edgenet.member(network, name) if network else None
        out.append({**s, 'state': state, 'node': node, 'address': m['address'] if m and m['state'] == 'active' else None,
                    'exits': sorted(e for e, site in lk if site == name), 'targets': targets(conn, name),
                    'only_here': only_here(conn, name)})
    return out


def check_add(conn, name, host, allowed) -> tuple[str, str | None, list[str]]:
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise SiteError('a site name is lower-case letters, digits and -, starting with a letter or digit, at most 63')
    s = get(conn, name)
    if s and s['state'] != 'retired':
        raise SiteError(f'there is a site {name} already')
    node = conn.execute('SELECT kind FROM edge_nodes WHERE name = ?', (name,)).fetchone()
    if node and node[0] != 'site':
        raise SiteError(f'{name} is enrolled as an {node[0]}: a site needs a name of its own')
    host = (str(host).strip() or None) if host else None
    if host and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host):
        raise SiteError('the host is a host name')
    if host and conn.execute("SELECT name FROM edge_sites WHERE host = ? AND name != ? AND state != 'retired'", (host, name)).fetchone():
        raise SiteError(f'another site runs on {host}')
    return name, host, parse_allowed(allowed)


def add(conn, name: str, host: str | None, allowed: list[str], actor: str, now: int) -> bool:
    """The site, pending; inside the caller's transaction. True when its connector is enrolled already (a node of kind site with
    its name), so no token is needed."""
    conn.execute('DELETE FROM edge_sites WHERE name = ?', (name,))
    conn.execute("INSERT INTO edge_sites (name, host, state, allowed_targets_json, created_at, created_by) VALUES (?, ?, 'pending', ?, ?, ?)",
                 (name, host, json.dumps(allowed), now, actor))
    return bool(conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'site'", (name,)).fetchone())


def check_allow(conn, name, allowed) -> list[str]:
    s = get(conn, name)
    if not s or s['state'] == 'retired':
        raise SiteError(f'no site {name}')
    new = parse_allowed(allowed)
    used = [target_text(t['address'], t['port'], t['proto']) for t in targets(conn, name)]
    dropped = sorted(set(used) - set(new))
    if dropped:
        raise SiteError(f'{", ".join(dropped)} {"is" if len(dropped) == 1 else "are"} a target of a resource: remove the target first')
    return new


def check_retire(conn, name) -> dict:
    s = get(conn, name)
    if not s or s['state'] == 'retired':
        raise SiteError(f'no site {name}')
    alone = only_here(conn, name)
    if alone:
        raise SiteError(f'{", ".join(alone)} {"has" if len(alone) == 1 else "have"} its only targets on {name}: give '
                        f'{"it" if len(alone) == 1 else "them"} a target on another site, or remove {"it" if len(alone) == 1 else "them"}, first')
    return s


def retire(conn, name: str, now: int) -> int:
    """Inside the caller's transaction: its targets go, and it is kept as retired (its host freed for another site). The node is
    the caller's to remove."""
    n = conn.execute('DELETE FROM edge_targets WHERE site = ?', (name,)).rowcount
    conn.execute("UPDATE edge_sites SET state = 'retired', retired_at = ?, host = NULL WHERE name = ?", (now, name))
    return n


def check_target(conn, resource, site, address, port) -> dict:
    row = conn.execute('SELECT protocol FROM edge_resources WHERE name = ?', (resource,)).fetchone() if isinstance(resource, str) else None
    if not row:
        raise SiteError(f'no resource {resource}')
    s = get(conn, site) if isinstance(site, str) else None
    if not s or s['state'] == 'retired':
        raise SiteError(f'no site {site}')
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise SiteError('the port is a number') from None
    host = f'[{address}]' if ':' in str(address) else str(address)
    addr, port, _ = parse_target(f'{host}:{port}')
    proto = proto_of(row[0])
    want = target_text(addr, port, proto)
    if want not in s['allowed']:
        raise SiteError(f'{want} is not on {site}\'s allow list: only what the site allows can be a target')
    return {'resource': resource, 'site': site, 'address': addr, 'port': port, 'proto': proto}


# ── targets.conf ─────────────────────────────────────────────────────
HEADER = ('# What this site forwards, and the only exits that may reach it. Written by the edge controller: the connector makes its\n'
          '# firewall from this file and nothing else, so anything not named here is dropped and logged.\n')


def site_files(conn, network: dict | None, links_: set, name: str) -> str | None:
    """targets.conf for this site, or None when it is not an active member of the network or is retired."""
    s = get(conn, name)
    if network is None or (s and s['state'] == 'retired'):
        return None
    me = edgenet.member(network, name)
    if me is None or me['state'] != 'active' or me.get('kind') != 'site':
        return None
    lines = [HEADER.rstrip('\n'), f'site {name}', f'iface {edgenet.iface_of(network)}', f'address {me["address"]}/{edgenet.prefix_of(network)}',
             f'listen {network["port"]}']
    exits = {}
    for p in edgenet.desired_peers(network, links_, name):
        m = edgenet.member(network, p['name'])
        exits[p['name']] = m
        lines.append(f'exit {p["name"]} {m["address"]} {p["endpoint"] or "-"}')
    pol = edgepolicy.site_firewall_policy(conn, name)
    if pol['block_all']:
        lines.append('policy block_all')
    else:
        for w in pol['windows']:
            d = ','.join(w['days']) if w['days'] else '-'
            h = w['hours'] or '-'
            lines.append(f'window {d} {h}')
    for t in targets(conn, name):
        if pol['block_all']:
            continue
        reach = [e for e in t['exits'] if e in exits and edgepolicy.exit_may_route_site(conn, e, name, t['resource'])[0]]
        if not reach or t['listen_port'] is None:
            continue                      # its exit is not a peer yet or lacks permission: nothing may reach it
        host = f'[{t["address"]}]' if ':' in t['address'] else t['address']
        lines.append(f'forward {t["resource"]} {t["proto"]} {t["listen_port"]} {",".join(reach)} {host}:{t["port"]}')
    return '\n'.join(lines) + '\n'


def off_text(name: str) -> str:
    """targets.conf for a site the network has no place for now: the connector forwards nothing and lets nothing in."""
    return HEADER + f'site {name}\noff\n'


def parse_targets(text: str) -> dict:
    """targets.conf as the connector reads it, or SiteError. Strict: every word is checked, since each reaches nft and nginx."""
    out = {'site': None, 'off': False, 'iface': None, 'address': None, 'prefix': None, 'listen': None, 'exits': {}, 'forwards': [],
           'block_all': False, 'windows': []}
    seen_ports = set()
    for n, raw in enumerate(str(text).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        w = line.split()
        where = f'targets.conf line {n}'
        if w[0] == 'site' and len(w) == 2 and NAME.fullmatch(w[1]) and out['site'] is None:
            out['site'] = w[1]
        elif w == ['off']:
            out['off'] = True
        elif w[0] == 'iface' and len(w) == 2 and edgenet.IFACE.fullmatch(w[1]) and out['iface'] is None:
            out['iface'] = w[1]
        elif w[0] == 'address' and len(w) == 2 and out['address'] is None:
            try:
                iface = ipaddress.ip_interface(w[1])
            except ValueError:
                raise SiteError(f'{where}: not an address/prefix') from None
            out['address'], out['prefix'] = str(iface.ip), iface.network.prefixlen
        elif w[0] == 'listen' and len(w) == 2 and w[1].isdigit() and 1 <= int(w[1]) <= 65535 and out['listen'] is None:
            out['listen'] = int(w[1])
        elif w[0] == 'exit' and len(w) == 4 and NAME.fullmatch(w[1]) and w[1] not in out['exits']:
            try:
                address = str(ipaddress.ip_address(w[2]))
            except ValueError:
                raise SiteError(f'{where}: the exit\'s address is not an IP address') from None
            endpoint = None
            if w[3] != '-':
                try:
                    endpoint = edgenet.parse_endpoint(w[3])
                except edgenet.NetError as exc:
                    raise SiteError(f'{where}: {exc}') from None
                if endpoint[1] is None:
                    raise SiteError(f'{where}: the endpoint has a port')
            out['exits'][w[1]] = {'address': address, 'endpoint': endpoint}
        elif w[0] == 'forward' and len(w) == 6:
            resource, proto, port, exits, target = w[1:]
            if not NAME.fullmatch(resource) or proto not in PROTOCOLS or not port.isdigit() or not 1 <= int(port) <= 65535:
                raise SiteError(f'{where}: forward <resource> <tcp|udp> <port> <exits> <address:port>')
            names = exits.split(',')
            if not all(e in out['exits'] for e in names):
                raise SiteError(f'{where}: an exit that is not declared above')
            if (proto, int(port)) in seen_ports:
                raise SiteError(f'{where}: {proto} port {port} twice')
            seen_ports.add((proto, int(port)))
            address, tport, _ = parse_target(f'{target}/{proto}')
            out['forwards'].append({'resource': resource, 'proto': proto, 'port': int(port), 'exits': names, 'address': address, 'target_port': tport})
        elif w == ['policy', 'block_all']:
            out['block_all'] = True
        elif w[0] == 'window' and len(w) == 3:
            days = [] if w[1] == '-' else [d for d in w[1].split(',') if d]
            hours = '' if w[2] == '-' else w[2]
            if any(d not in accessrules.DAYS for d in days):
                raise SiteError(f'{where}: invalid days in window')
            if hours and (not accessrules.HOURS.fullmatch(hours) or hours[:5] == hours[6:]):
                raise SiteError(f'{where}: invalid hours in window')
            if not days and not hours:
                raise SiteError(f'{where}: window requires days or hours')
            out['windows'].append({'days': days, 'hours': hours})
        else:
            raise SiteError(f'{where}: not a line this connector reads ({w[0][:20]!r})')
    if out['off']:
        if out['site'] is None or out['iface'] or out['exits'] or out['forwards']:
            raise SiteError('targets.conf: off goes with a site line and nothing else')
        return out
    for k in ('site', 'iface', 'address', 'listen'):
        if out[k] is None:
            raise SiteError(f'targets.conf has no {k} line')
    return out


def _fam(address: str) -> str:
    return 'ip6' if ':' in address else 'ip'


def _q(text: str) -> str:
    return '"' + re.sub(r'[^A-Za-z0-9 ._:,/-]', '_', text)[:120] + '"'


def dns_part(cfg: dict | None, ports: dict) -> dict | None:
    """What the firewall needs of a site's DNS (sitedns.parse's site/dns.json): the LAN ranges, the outside sources a token is
    taken from, the ports inside the container, and the DoT upstreams."""
    if not cfg:
        return None
    return {'ranges': list(cfg['ranges']), 'sources': list(cfg['token_sources']) if cfg['any_with_token'] else [],
            'udp': [ports['dns']], 'tcp': [ports['dns']] + [ports[k] for k in ('dot', 'doh') if cfg[k]],
            'token_tcp': [ports[k] for k in ('dot', 'doh') if cfg[k]], 'upstream': [(u['address'], u['port']) for u in cfg['upstream']]}


def _dns_lines(iface: str, dns: dict, udp_meter: bool = False) -> list[str]:
    """The input rules of a site's DNS: on the LAN side only (never the edge interface), from the LAN ranges, and from the listed
    outside sources to DoT and DoH only (their token is checked by the listener); RATE_DNS a second per source, the rest dropped.

    udp_meter: only the UDP meter, which goes before the established accept. Conntrack calls a UDP flow established once it was
    answered, so a client asking from one port would pass that accept on every later question and never be metered. TCP is metered
    on new connections, after it: a connection's questions are bounded by the listener (clientdns, exitdoh)."""
    out = []
    for fam, bits in (('ip', 4), ('ip6', 6)):
        ranges = [r for r in dns['ranges'] if (':' in r) == (bits == 6)]
        sources = [r for r in dns['sources'] if (':' in r) == (bits == 6)]
        for who, nets, udp, tcp in (('the LAN', ranges, dns['udp'], dns['tcp']), ('a listed source, with a token', sources, [], dns['token_tcp'])):
            if not nets:
                continue
            for proto, ports in (('udp', udp), ('tcp', tcp)):
                if not ports:
                    continue
                m = f'iifname != "{iface}" {fam} saddr {{ {", ".join(nets)} }} {proto} dport {{ {", ".join(str(x) for x in ports)} }}'
                meter = f'\t\t{m} update @dns_rate_v{bits} {{ {fam} saddr limit rate over {RATE_DNS} }} counter name "dns_limited" drop'
                if udp_meter:
                    out += [meter] if proto == 'udp' else []
                    continue
                out += ([] if proto == 'udp' else [meter]) + [f'\t\t{m} counter accept comment {_q("DNS from " + who)}']
    return out


def nft_ruleset(t: dict, controller=(), resolvers=(), tunnel=None, peers=(), dns: dict | None = None, paths: dict | None = None,
                relay: list | None = None) -> str:
    """The connector's nftables table from a parsed targets.conf: deny by default in, out and through, every rule counted, every
    drop logged at a rate limit and counted. tunnel: (address, port) of the edge controller's API on the edge network, let out on
    the edge interface only (where bundles come from once the controller is on the network); controller: [(address, port)] of its
    API at its URL, only while the connector still calls it there (enrolled at the URL, and until a call over the edge network went
    through); resolvers: DNS servers outside the container (Docker's own, on loopback, needs nothing); peers: [(name, address,
    port)] of the exits the set's net.json dials besides those of targets.conf (the exit it reaches the controller through, which may
    serve none of its resources); dns: the site's DNS for its LAN (dns_part), when it is on: in from the LAN side only, out to its
    DoT upstreams; paths: the site's verified signed paths (edgepath.py): out to its relays' 41000-41999 from its WireGuard port,
    and echo requests to the direct addresses of the exits it steers for (edgepath.egress_lines); relay: a verified
    site/relay-udp.json's allocations, for a site the operator made a relay (edgepath.relay_nft: DNAT, masquerade and the one flow
    each in forward; the connector's container needs ip_forward for it). Loaded as one transaction that replaces the table whole."""
    iface, me, wg = t['iface'], t['address'], t['listen']
    dial = {name: e['endpoint'] for name, e in t['exits'].items() if e['endpoint']}
    for name, addr, port in peers:
        dial.setdefault(name, (addr, port))
    ring = edgepath.relay_nft(relay, iface)
    L = [f'# written by the site connector from targets.conf (site {t["site"]}): deny by default, both ways',
         f'table inet {TABLE}', f'delete table inet {TABLE}', f'table inet {TABLE} {{',
         '\tcounter dropped_in { comment "in: nothing allowed it" }',
         '\tcounter dropped_out { comment "out: nothing allowed it" }',
         '\tcounter dropped_forward { comment "through: the connector never routes" }', *drops.set_lines(), *ring['decl'],
         *(['\tcounter dns_limited { comment "DNS: over the rate from one source" }',
            *[f'\tset dns_rate_v{b} {{ type ipv{b}_addr; size 65535; flags dynamic,timeout; timeout 1m; }}' for b in (4, 6)]] if dns else []),
         '\tchain input {', '\t\ttype filter hook input priority filter; policy drop;',
         '\t\tiif "lo" accept', '\t\tct state invalid counter name "dropped_in" drop',
         *(_dns_lines(iface, dns, udp_meter=True) if dns else []), '\t\tct state established,related accept',
         '\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept']
    for name, (addr, port) in sorted(dial.items()):
        L.append(f'\t\t{_fam(addr)} saddr {addr} udp sport {port} udp dport {wg} counter accept comment {_q("WireGuard from exit " + name)}')
    if not t.get('block_all'):
        win_clauses = [c for w in (t.get('windows') or []) for c in accessrules._when(w)] or ['']
        for f in t['forwards']:
            for name in f['exits']:
                ex = t['exits'][name]['address']
                why = _q(f'{f["resource"]} from exit {name}')
                for clause in win_clauses:
                    L.append(f'\t\tiifname "{iface}" {_fam(ex)} saddr {ex} {_fam(me)} daddr {me} {f["proto"]} dport {f["port"]} {clause}counter accept '
                             f'comment {why}')
    if dns:
        L += _dns_lines(iface, dns)
    L += [f'\t\tlimit rate {LOG_RATE} log prefix "edge-site drop in: " level warn', *drops.update_lines('in'), '\t\tcounter name "dropped_in" drop', '\t}',
          '\tchain output {', '\t\ttype filter hook output priority filter; policy drop;',
          '\t\toif "lo" accept', '\t\tct state invalid counter name "dropped_out" drop', '\t\tct state established,related accept',
          '\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept']
    for name, (addr, port) in sorted(dial.items()):
        L.append(f'\t\t{_fam(addr)} daddr {addr} udp dport {port} udp sport {wg} counter accept comment {_q("WireGuard to exit " + name)}')
    L.append(edgepath.echo_out_line(iface))
    L += edgepath.egress_lines(paths, wg, t['site'], {name: addr for name, addr, _ in peers})
    for f in t['forwards']:
        L.append(f'\t\t{_fam(f["address"])} daddr {f["address"]} {f["proto"]} dport {f["target_port"]} counter accept '
                 f'comment {_q(f["resource"] + ": its target")}')
    if tunnel:
        addr = str(ipaddress.ip_address(tunnel[0]))
        L.append(f'\t\toifname "{iface}" {_fam(addr)} daddr {addr} tcp dport {int(tunnel[1])} counter accept '
                 'comment "the edge controller, over the edge network: bundles and reports"')
    for addr, port in sorted(set(controller) - ({tuple(tunnel)} if tunnel else set())):
        L.append(f'\t\t{_fam(addr)} daddr {addr} tcp dport {int(port)} counter accept comment "the edge controller at its URL, until the edge network works"')
    for addr in sorted(set(resolvers)):
        for proto in ('udp', 'tcp'):
            L.append(f'\t\t{_fam(addr)} daddr {addr} {proto} dport 53 counter accept comment "DNS"')
    for addr, port in sorted(set(map(tuple, (dns or {}).get('upstream') or ()))):
        addr = str(ipaddress.ip_address(addr))
        L.append(f'\t\t{_fam(addr)} daddr {addr} tcp dport {int(port)} counter accept comment "the LAN\'s DNS: its upstream, over TLS"')
    L += [f'\t\tlimit rate {LOG_RATE} log prefix "edge-site drop out: " level warn', *drops.update_lines('out'), '\t\tcounter name "dropped_out" drop', '\t}',
          *ring['chains'],
          '\tchain forward {', '\t\ttype filter hook forward priority filter; policy drop;', *ring['forward'],
          f'\t\tlimit rate {LOG_RATE} log prefix "edge-site drop through: " level warn', '\t\tcounter name "dropped_forward" drop', '\t}',
          '}']
    return '\n'.join(L) + '\n'


def lockdown_ruleset(controller=(), resolvers=(), boot: dict | None = None, tunnel=None, net: dict | None = None) -> str:
    """What the connector loads before it has any targets.conf: only the controller and DNS out, nothing in. boot: a token's join
    information (tokens.py, sfe2), when it enrols over the edge network: WireGuard to the exit it joins through, and the controller's
    API through it on the edge interface only. tunnel: the controller on the edge network, once enrolled (sfedge/controller.json);
    net: the set's net.json as net_of reads it (its interface, listen port and the exits it dials), which the tunnel is through."""
    if boot:
        x = boot['x']
        addr, port = edgenet.parse_endpoint(x['e'])
        t = {'site': boot['n'], 'iface': boot['i'], 'address': boot['a'].split('/')[0], 'listen': int(boot['l']),
             'exits': {x['n']: {'address': x['a'], 'endpoint': (addr, port)}}, 'forwards': []}
        return nft_ruleset(t, (), resolvers, (boot['c']['a'], int(boot['c']['p'])))
    net = net or {}
    t = {'site': '-', 'iface': net.get('iface') or 'sfe-00000000', 'address': '127.0.0.1', 'listen': net.get('port') or 1, 'exits': {},
         'forwards': []}
    return nft_ruleset(t, controller, resolvers, tunnel if net.get('iface') else None, net.get('peers', ()))


def net_of(text: str | None) -> dict | None:
    """{iface, port, peers: [(name, address, port)]} of a set's sfedge/net.json, for the firewall: the exits it dials. None when there
    is none, or it is not one (the node's own check refuses it)."""
    try:
        cfg = json.loads(text or '')
        peers = []
        for p in cfg['peers']:
            if p.get('endpoint'):
                addr, port = edgenet.parse_endpoint(p['endpoint'])
                peers.append((str(p['name']), addr, int(port)))
        if not edgenet.IFACE.fullmatch(cfg['iface']) or type(cfg['port']) is not int:
            return None
        return {'iface': cfg['iface'], 'port': cfg['port'], 'peers': peers}
    except (ValueError, TypeError, KeyError, AttributeError, edgenet.NetError):
        return None


def nginx_conf(t: dict, run_dir: str, module: str | None = None, user: str | None = None) -> str:
    """nginx (stream only) from a parsed targets.conf: per target a server on the edge network address only, that lets in only
    its exits and forwards to the one address:port."""
    L = ['# written by the site connector from targets.conf']
    if module:
        L.append(f'load_module {module};')
    if user:
        L.append(f'user {user};')
    L += ['worker_processes 1;', f'pid {run_dir}/nginx.pid;', 'error_log stderr warn;', 'events { worker_connections 1024; }', 'stream {',
          '    log_format edge \'$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time "$upstream_addr"\';',
          '    access_log /dev/stdout edge;']
    me = f'[{t["address"]}]' if ':' in t['address'] else t['address']
    for f in t['forwards']:
        target = f'[{f["address"]}]' if ':' in f['address'] else f['address']
        L += ['    server {', f'        listen {me}:{f["port"]}{" udp" if f["proto"] == "udp" else ""};']
        L += [f'        allow {t["exits"][e]["address"]};' for e in f['exits']]
        L += ['        deny all;', f'        proxy_pass {target}:{f["target_port"]};', '        proxy_connect_timeout 5s;', '    }']
    L.append('}')
    return '\n'.join(L) + '\n'


def wg_pair(conn, site: str) -> list[str]:
    """The pairs of this site on the edge network (for the page): '<exit> and <site>'."""
    network = edgenet.load(conn)
    if not network:
        return []
    return sorted(' and '.join(p.split('\n')) for p in edgenet.pairs(network, edgenet.links(conn)) if site in p.split('\n'))

