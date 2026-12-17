"""Exits on the controller (the SF Edge design, "The exit", "Access rules" and "Load balancing and redundancy"): each resource's
access rules and the shared rule lists, kept in the edge controller's own database, and what an exit's bundle holds, compiled from
them (compile_nginx.py).

    edge_rules   a resource's rules, in order, each as accessrules.validate makes it. No rule matching is deny
    edge_lists   named rule lists (addresses, networks, ranges, country:XX, asn:N) that rules name as @name

An exit serves every resource that lists it, in any role (resource-exit, resourceexits.py): the same route, rules, WAF and
certificate request on each, so any of them can serve the moment DNS points at it. An exit with remote devices also serves, on its
client address only, every private resource it does not serve itself, passed on over the edge network to an exit that does
(relayed_on, relay_conf): the device's own exit applies the rules and the WAF. Each exit probes the others' public resources for the
controller (probes.json, exithealth.py). Each resource's targets are the site connectors'
ports on the edge network (the connector forwards each to its one target on its own network), balanced by nginx with passive
health checks (max_fails, fail_timeout), and a target marked backup only when the others are down.

exit_files() is the exit's part of its bundle, under exit/; publish.py puts it in the bundle with the edge network's file, and the
exit checks it (CHECK: nft -c and nginx -t on the set rendered for that exit) before it is swapped in, and reloads after (RELOAD).
An exit with remote devices (edgedevices.py) also gets clients.json (its client interface, its devices and the names its DNS
answers, 0600), the private resources' servers on its client address, and the client network's part of its firewall; with its
encrypted DNS on (devicedns.py), doh.json (0600) and the DNS over HTTPS and over TLS servers.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time

from storageforge_index import accessrules

from . import brand, compile_nginx as cn, compile_workers as cw, devicedns, edgedevices, edgelogin, edgenet, edgepolicy, edgesites, exitpin, resourceexits, store

CHECK = ('storageforge-edge-exit', 'check', '{staging}')
RELOAD = ('storageforge-edge-exit', 'reload')
ACME_KEY = 'acme'
BANS_KEY = 'bans'
NEVER_KEY = 'never_ban'
MAX_BANS = 2000
MAX_PROBES = 200
EMAIL = re.compile(r'[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}')
DIRECTORY = re.compile(r'https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?')


class ExitConfError(ValueError):
    """A rule, a list or a setting that cannot be taken."""


# ── rules and lists ─────────────────────────────────────────────────
def lists_full(conn) -> dict:
    out = {}
    for name, entries, comment, at, by in conn.execute('SELECT name, entries_json, comment, updated_at, updated_by FROM edge_lists ORDER BY name').fetchall():
        out[name] = {'name': name, 'entries': json.loads(entries or '[]'), 'comment': comment or '', 'updated_at': at, 'updated_by': by}
    return out


def lists_of(conn) -> dict:
    return {k: v['entries'] for k, v in lists_full(conn).items()}


def rules_of(conn, resource: str) -> list[dict]:
    return [json.loads(r[0]) for r in conn.execute('SELECT rule_json FROM edge_rules WHERE resource = ? ORDER BY position', (resource,)).fetchall()]


def kind_of(conn, resource: str) -> str:
    row = conn.execute('SELECT protocol FROM edge_resources WHERE name = ?', (resource,)).fetchone()
    if not row:
        raise ExitConfError(f'no resource {resource}')
    return accessrules.kind_of(f'edge:{resource}', row[0])


def check_rules(conn, resource: str, rules, lists: dict | None = None) -> list[dict]:
    try:
        return accessrules.validate_rules(rules, kind_of(conn, resource), lists if lists is not None else lists_of(conn))
    except accessrules.AccessError as exc:
        raise ExitConfError(str(exc)) from None


def set_rules(conn, resource: str, rules: list[dict]) -> None:
    """Inside the caller's transaction: the resource's rules replaced whole, in the order given (already checked)."""
    conn.execute('DELETE FROM edge_rules WHERE resource = ?', (resource,))
    for i, r in enumerate(rules, 1):
        conn.execute('INSERT INTO edge_rules (resource, position, rule_json) VALUES (?, ?, ?)', (resource, i, json.dumps(r, sort_keys=True)))


def used_by(conn, name: str) -> list[str]:
    """The resources and policy layers with a rule that names this list."""
    out = set(edgepolicy.list_used_by_policies(conn, name))
    for resource, rule in conn.execute('SELECT resource, rule_json FROM edge_rules').fetchall():
        if f'@{name}' in ((json.loads(rule).get('match') or {}).get('source') or []):
            out.add(resource)
    return sorted(out)


def check_list(conn, name, entries, comment='') -> dict:
    try:
        rec = accessrules.validate_list(name, entries, comment)
    except accessrules.AccessError as exc:
        raise ExitConfError(str(exc)) from None
    lists = {**lists_of(conn), rec['name']: rec['entries']}
    for resource in used_by(conn, rec['name']):        # every resource that names it must still compile with what it now holds
        if resource.startswith('policy:'):
            continue
        check_rules(conn, resource, rules_of(conn, resource), lists)
    try:
        edgepolicy.check_lists_against_policies(conn, lists)
    except edgepolicy.PolicyError as exc:
        raise ExitConfError(str(exc)) from None
    return rec


def set_list(conn, rec: dict, actor: str, now: int) -> None:
    conn.execute('DELETE FROM edge_lists WHERE name = ?', (rec['name'],))
    conn.execute('INSERT INTO edge_lists (name, entries_json, comment, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)',
                 (rec['name'], json.dumps(rec['entries']), rec['comment'], now, actor))


def rule_text(rule: dict) -> str:
    """One line a person reads in a plan's diff."""
    m = rule.get('match') or {}
    parts = [rule['action'] + (' (close)' if rule.get('close') else '')]
    for k in accessrules.FIELDS:
        v = m.get(k)
        if v not in (None, '', []):
            parts.append(f'{k}={",".join(map(str, v)) if isinstance(v, list) else v}')
    if rule.get('groups'):
        parts.append(f'groups={",".join(rule["groups"])}')
    if rule.get('comment'):
        parts.append(f'# {rule["comment"]}')
    return ' '.join(parts)


# ── the ACME settings ───────────────────────────────────────────────
def acme(conn) -> dict:
    try:
        return json.loads(store.get_setting(conn, ACME_KEY) or '{}')
    except ValueError:
        return {}


def check_acme(email, directory) -> dict:
    out = {}
    if email:
        if not EMAIL.fullmatch(str(email)):
            raise ExitConfError('the ACME account email is an address, as you@example.net')
        out['email'] = str(email)
    if directory:
        if not DIRECTORY.fullmatch(str(directory)):
            raise ExitConfError('the ACME directory is an https:// address')
        out['directory'] = str(directory)
    return out


# ── a resource as the compiler takes it ─────────────────────────────
# ── bans: the operator's (ban-set) and the addresses CrowdSec never bans (never-ban-set) ──
def bans(conn, key: str = BANS_KEY) -> list[dict]:
    """[{address, comment}]: an address or network each, as the plan kept it."""
    try:
        v = json.loads(store.get_setting(conn, key) or '[]')
        return v if isinstance(v, list) else []
    except ValueError:
        return []


def check_bans(entries, what: str = 'ban', against: list[dict] | None = None) -> list[dict]:
    """[{address, comment}] from [{address, comment}] or [address]: each an address or network (a /0 or a host's whole IPv6 /0 is
    refused), sorted, no two the same. against: networks none of these may touch (the never-ban list, for bans)."""
    if not isinstance(entries, list) or len(entries) > MAX_BANS:
        raise ExitConfError(f'a {what} list has at most {MAX_BANS} entries')
    out = {}
    for e in entries:
        rec = e if isinstance(e, dict) else {'address': e}
        try:
            net = ipaddress.ip_network(str(rec.get('address') or '').strip(), strict=False)
        except ValueError:
            raise ExitConfError(f'{str(rec.get("address"))[:60]!r} is not an address or a network') from None
        if net.prefixlen < (8 if net.version == 4 else 16):
            raise ExitConfError(f'{net} is too wide to {what}: at most a /8 (IPv4) or a /16 (IPv6)')
        comment = ''.join(c for c in str(rec.get('comment') or '') if c.isprintable())[:200]
        out[str(net)] = {'address': str(net), 'comment': comment}
    for guard in against or []:
        g = ipaddress.ip_network(guard['address'], strict=False)
        for a in out:
            n = ipaddress.ip_network(a)
            if n.version == g.version and n.overlaps(g):
                raise ExitConfError(f'{a} overlaps {g}, which is on the never-ban list')
    return [out[k] for k in sorted(out, key=lambda a: (ipaddress.ip_network(a).version, ipaddress.ip_network(a)))]


def resource_row(conn, name: str) -> dict | None:
    row = conn.execute('SELECT name, domain, protocol, balance, waf_mode, detect_until, paranoia, login, rate_limit, '
                       'exclusions_json, public_port, forward_identity, audience, relay_port, dns_pinned, '
                       'pin_hash, pin_version, pin_ttl, pin_label FROM edge_resources WHERE name = ?',
                       (name,)).fetchone()
    if not row:
        return None
    exits = resourceexits.exits_of(conn, name)
    return {'name': row[0], 'domain': row[1], 'protocol': row[2], 'exits': exits, 'exit': resourceexits.primary(conn, name),
            'standby': next((e['exit'] for e in exits if e['role'] == 'standby'), None), 'balance': row[3] or 'round_robin',
            'waf_mode': row[4], 'detect_until': row[5], 'paranoia': row[6], 'login': row[7], 'rate_limit': row[8] or cn.DEFAULT_RATE,
            'exclusions': json.loads(row[9] or '[]'), 'port': row[10], 'forward_identity': bool(row[11]), 'audience': row[12] or 'public',
            'relay_port': row[13], 'dns_pinned': bool(row[14]),
            'pin_configured': bool(row[15]), 'pin_hash': row[15], 'pin_version': row[16],
            'pin_ttl': int(row[17] or exitpin.DEFAULT_TTL), 'pin_label': row[18] or ''}


def _site_targets(conn, network, links_: set, name: str, exit_: str) -> list[dict]:
    """A resource's targets as this exit reaches them: each site connector's edge network address and the port it listens on for
    the target. A target whose site is not a peer of this exit yet, or whose routing permission refuses this exit, is left out."""
    out = []
    for t in edgesites.targets(conn, resource=name):
        if not edgepolicy.exit_may_route_site(conn, exit_, t['site'], name)[0]:
            continue
        m = edgenet.member(network, t['site']) if network else None
        if not m or m['state'] != 'active' or (exit_, t['site']) not in links_ or t['listen_port'] is None:
            continue
        out.append({'address': m['address'], 'port': t['listen_port'], 'weight': t['weight'] or 1, 'backup': t['backup'],
                    'site': t['site'], 'target': edgesites.target_text(t['address'], t['port'], t['proto'])})
    return out


def model(conn, network: dict | None, links_: set, name: str, exit_: str, relay: list[dict] | None = None) -> dict:
    """The resource on one exit: its rules, active policy layers and its targets as that exit reaches them. relay: [{'exit', 'address'}], the exits
    that serve it, when this exit does not and passes it on to them for its remote devices: then it is private here, whatever its
    audience, and its targets are those exits' relay ports on the edge network."""
    res = resource_row(conn, name)
    ok_res, why_res = edgepolicy.exit_may_route_resource(conn, exit_, name)
    res['rules'] = rules_of(conn, name) if ok_res else []
    res['clients'] = edgedevices.client_map(conn, exit_)
    portal = edgelogin.portal_of(conn, exit_)
    res['signin'] = portal if portal and res['protocol'] in cn.HTTP_PROTOCOLS and not edgelogin.outside(portal, res['domain']) else None
    from . import edgedns
    target_sites = sorted({t['site'] for t in edgesites.targets(conn, resource=name)})
    if not ok_res:
        res['targets'] = []
        res['policy_blocked'] = why_res
        res['policy_layers'] = []
    elif relay is not None:
        res['audience'], res['signin'], res['relayed'] = 'private', None, [r['exit'] for r in relay]
        res['targets'] = [{'address': r['address'], 'port': res['relay_port'], 'weight': 1, 'backup': False, 'site': f'exit {r["exit"]}',
                           'target': 'passed on by exit ' + r['exit']} for r in relay] if res['relay_port'] else []
        # passing on through another exit is no way around this exit's own permissions: every site behind it must be one it may reach
        no = next((why for s in target_sites for ok, why in [edgepolicy.exit_may_route_site(conn, exit_, s, name)] if not ok), None)
        if no:
            res['targets'], res['policy_blocked'] = [], no
        res['policy_layers'] = edgepolicy.policy_layers_for(conn, exit_, target_sites, via=[r['exit'] for r in relay])
    else:
        res['targets'] = _site_targets(conn, network, links_, name, exit_)
        res['policy_layers'] = edgepolicy.policy_layers_for(conn, exit_, target_sites)
    if res['protocol'] in cn.HTTP_PROTOCOLS and res['audience'] != 'private':
        res['cert'] = edgedns.cert_folder(conn, res['domain']) or res['domain']
    res['private_names'] = edgedns.private_certs(conn, name) if res['audience'] != 'public' else []
    return res


def resources_on(conn, exit_: str) -> list[str]:
    """The resources an exit serves: every one that lists it, in any role (resourceexits.py)."""
    return resourceexits.resources_on(conn, exit_)


def _members(network) -> dict:
    return {m['host']: m for m in (network or {}).get('members') or []
            if m.get('kind') == 'exit' and m['state'] == 'active' and m.get('public_key') and not m.get('boot')}


def relay_exits(conn, network, resource: str) -> list[dict]:
    """The exits a resource is passed on through, for remote devices on an exit that does not serve it: its active and standby
    exits that are on the edge network, in its order (its drained ones only when it has no other). [{'exit', 'address'}]"""
    mem = _members(network)
    ex = [e for e in resourceexits.exits_of(conn, resource) if e['exit'] in mem]
    use = [e for e in ex if e['role'] != 'drain'] or ex
    return [{'exit': e['exit'], 'address': mem[e['exit']]['address']} for e in use]


def device_exits(conn, network) -> list[str]:
    """The exits on the edge network with remote devices."""
    return [x for x in sorted(_members(network)) if edgedevices.on_exit(conn, x)]


def relayed_on(conn, network, exit_: str) -> dict[str, list[dict]]:
    """{resource: [{'exit', 'address'}]}: the private resources (private or both) this exit passes on to the exits that serve them,
    because it has remote devices and does not serve them itself. A device on any exit reaches every private resource its rules
    allow, whichever exit serves it, through its own exit's proxy (its rules and WAF), never routed."""
    if exit_ not in device_exits(conn, network):
        return {}
    mine = set(resources_on(conn, exit_))
    out = {}
    for (name,) in conn.execute("SELECT name FROM edge_resources WHERE audience IN ('private', 'both') AND relay_port IS NOT NULL "
                                'ORDER BY name').fetchall():
        if name in mine:
            continue
        via = [r for r in relay_exits(conn, network, name) if r['exit'] != exit_]
        if via:
            out[name] = via
    return out


def relays_from(conn, network, exit_: str) -> dict[str, list[str]]:
    """{resource: [edge network addresses]}: the resources this exit serves that other exits pass on through it, and from which."""
    mem = _members(network)
    out: dict[str, list[str]] = {}
    for other in device_exits(conn, network):
        if other == exit_:
            continue
        for name, via in relayed_on(conn, network, other).items():
            if any(v['exit'] == exit_ for v in via):
                out.setdefault(name, []).append(mem[other]['address'])
    return out


def probes_for(conn, network, exit_: str) -> list[dict]:
    """What this exit probes for the controller (exithealth.py): each public HTTP or TCP resource on each other exit that lists it,
    at the other exit's public address (the path a visitor takes) and at its edge network address (the mesh)."""
    mem = _members(network)
    if exit_ not in mem:
        return []
    out = []
    for name, other, _role in resourceexits.all_pairs(conn):
        if other == exit_ or other not in mem:
            continue
        r = conn.execute('SELECT domain, protocol, public_port, audience FROM edge_resources WHERE name = ?', (name,)).fetchone()
        if not r or (r[3] or 'public') == 'private' or r[1] == 'udp':
            continue
        port = 443 if r[1] in cn.HTTP_PROTOCOLS else r[2]
        if not port:
            continue
        out.append({'exit': other, 'resource': name, 'protocol': r[1], 'port': int(port), 'domain': r[0],
                    'public': mem[other].get('endpoint'), 'mesh': mem[other]['address']})
    return out[:MAX_PROBES]


def exit_files(conn, network: dict | None, links_: set, name: str, now: int | None = None, users: bytes | None = None,
               staff=None) -> dict[str, str] | None:
    """{path under exit/: content} for one exit, or None when it is not an active exit of the edge network. A resource that does not
    compile (a list taken away under it, say) is left out and named in exit.json; the others are served. users: the resource
    users file (edgelogin), sealed to the exit when it has a sign-in portal."""
    from . import exithealth
    now = int(now if now is not None else time.time())
    me = edgenet.member(network, name) if network else None
    if me is None or me['state'] != 'active' or me.get('kind') != 'exit':
        return None
    lists = lists_of(conn)
    mem = _members(network)
    peers = {x: m for x, m in mem.items() if x != name}
    files = {'nginx.conf': cn.main_conf(), **cn.common_files(bool(peers)), **cn.error_pages(brand.get(conn)['display_name'] or '')}
    served, skipped, models = [], [], []
    stream_ports, target_ports, domains = [], set(), []
    on = resources_on(conn, name)
    relayed = relayed_on(conn, network, name)
    admin = edgedevices.admin_served(conn, name)
    rows = [resource_row(conn, r) for r in on] + [{**resource_row(conn, r), 'audience': 'private'} for r in relayed]
    clients = edgedevices.exit_clients(conn, network, name, rows, admin=admin)
    client = {'address': clients['cfg']['address'], 'range': clients['cfg']['range']} if clients else None
    from . import edgeworkers
    atts = edgeworkers.on_exit(conn, network, name, [*on, *relayed])
    for rname in [*on, *relayed]:
        via = relayed.get(rname)
        res = model(conn, network, links_, rname, name, relay=via)
        if rname in atts and res['protocol'] in cn.HTTP_PROTOCOLS:
            res['worker'] = atts[rname]
        role = 'relay' if via is not None else (resourceexits.role_on(conn, rname, name) or 'active')
        public = res['audience'] in ('public', 'both')
        try:
            if res['protocol'] in cn.HTTP_PROTOCOLS:
                if res['signin'] and public:
                    cn.authelia_access_control([res], lists)       # a sign-in rule Authelia could not tell apart: refused here
                files[f'http/{rname}.conf'] = cn.http_conf(res, lists, now, client)
                files[f'modsec/{rname}.conf'] = cn.modsec_conf(res, now)
                if public and res.get('cert', res['domain']) == res['domain']:      # a wildcard's is in dns_certs below
                    domains.append({'domain': res['domain'], 'role': 'exit' if role == 'active' else role})
                if res['audience'] != 'public' and client:
                    domains.append({'domain': cn.private_name(rname), 'role': 'private', 'private': True})
            else:
                files[f'stream/{rname}.conf'] = cn.stream_conf(res, lists, client)
                if public:
                    stream_ports.append([res['protocol'], res['port']])
        except (cn.CompileError, accessrules.AccessError, ValueError) as exc:
            files.pop(f'http/{rname}.conf', None)
            files.pop(f'stream/{rname}.conf', None)
            atts.pop(rname, None)
            skipped.append({'name': rname, 'why': str(exc)[:300]})
            continue
        models.append(res)
        target_ports |= {(t['address'], t['port']) for t in res['targets']}
        served.append({'name': rname, 'domain': res.get('domain'), 'protocol': res['protocol'], 'role': 'exit' if role == 'active' else role,
                       'audience': res['audience'], **({'private_name': cn.private_name(rname)} if res['audience'] != 'public' else {}),
                       **({'passed_on_to': res['relayed']} if via is not None else {}),
                       'waf': cn.waf_mode(res, now) if res['protocol'] in cn.HTTP_PROTOCOLS else 'none (not HTTP)', 'targets': len(res['targets']),
                       'access': cn.access_summary(res['rules'], res['login']),
                       **({'worker': {'name': res['worker']['worker'], 'version': res['worker']['version'], 'fail': res['worker']['fail']}}
                          if res.get('worker') else {})})
    # what other exits pass on through this one, for their remote devices
    relays, relay_tcp, relay_udp = [], set(), set()
    for rname, froms in sorted(relays_from(conn, network, name).items()):
        r = resource_row(conn, rname)
        if not r['relay_port']:
            continue
        relays.append({'name': rname, 'protocol': r['protocol'], 'port': r['relay_port'], 'balance': r['balance'],
                       'targets': _site_targets(conn, network, links_, rname, name), 'from': froms})
        (relay_udp if r['protocol'] == 'udp' else relay_tcp).add(r['relay_port'])
    if relays:
        try:
            files['stream/_relay.conf'] = cn.relay_conf(relays)
            target_ports |= {(t['address'], t['port']) for x in relays for t in x['targets']}
        except (cn.CompileError, ValueError) as exc:
            skipped.append({'name': '(passed on to other exits)', 'why': str(exc)[:300]})
            relay_tcp, relay_udp = set(), set()
    if peers:
        files['http/_peers.conf'] = cn.peers_conf([m['address'] for m in peers.values()])
    probes = probes_for(conn, network, name)
    # out on the edge network to the other exits: their probed ports, their certificate tokens, the relay ports used here
    for x, m in peers.items():
        target_ports.add((m['address'], cn.PEER_ACME_PORT))
    for pr in probes:
        target_ports.add((pr['mesh'], pr['port']))
    for res in models:
        if res.get('relayed'):
            target_ports |= {(t['address'], t['port']) for t in res['targets']}
    portal = edgelogin.portal_of(conn, name)
    signed = [m for m in models if m.get('signin')]
    if portal:
        files['http/_signin.conf'] = cn.portal_conf(portal, signed, lists)
        files['modsec/_signin.conf'] = cn.portal_modsec_conf(portal, now)
        files[edgelogin.FILE] = edgelogin.login_json(conn, name, portal, users)
        domains.append({'domain': portal['portal'], 'role': 'exit'})
    g = cn.gate(models, lists)
    if g is not None and peers:
        # the other exits probe the public path: their public addresses reach these ports (and only the rules decide there)
        eps = [m.get('endpoint') for m in peers.values() if m.get('endpoint')]
        v4 = [str(x) for x in ipaddress.collapse_addresses([ipaddress.ip_network(a) for a in g[0]] + [ipaddress.ip_network(e) for e in eps if ':' not in e])]
        v6 = [str(x) for x in ipaddress.collapse_addresses([ipaddress.ip_network(a) for a in g[1]] + [ipaddress.ip_network(e) for e in eps if ':' in e])]
        g = (v4, v6)
    ctl = edgenet.controller_of(network)
    # encrypted DNS for the remote devices (devicedns.py): 853 on the client interface; published, 853 and 443 from anyone
    # (nft_ruleset opens those two by dns_public: the gate stays on the stream ports, and nginx's rules on 443)
    ddns = devicedns.exit_part(conn, name, clients)
    if ddns:
        files[devicedns.FILE] = devicedns.config_text(ddns['cfg'])
        files['http/_dns.conf'] = ddns['http']
        files['stream/_dns.conf'] = ddns['stream']
        clients['firewall']['tcp'] = sorted(set(clients['firewall']['tcp']) | {cn.DNS_DOT_PORT})
        if ddns['domain']:
            domains.append(ddns['domain'])
    if clients:
        files[edgedevices.FILE] = edgedevices.config_text(clients['cfg'])
        files['http/_clients.conf'] = cn.clients_conf(client)
        if admin:
            files['stream/_admin.conf'] = cn.admin_conf(client, edgedevices.admin_addresses(conn, name, staff),
                                                        (ctl['address'], edgedevices.ADMIN_PORT) if ctl else None)
    # workers: their files, the workers network let in (its addresses are the exit's own settings), the Durable Object calls
    # between the exits of a resource: in to its home from the other exits, out from them to it
    atts = {r: a for r, a in atts.items() if f'http/{r}.conf' in files}
    files.update(edgeworkers.exit_files(conn, atts, models, network, name))
    do_home = any(a['durable_objects'] and a['do'].get('home') for a in atts.values())
    for a in atts.values():
        if a['durable_objects'] and not a['do'].get('home') and a['do'].get('home_address'):
            target_ports.add((a['do']['home_address'], cw.DO_PORT))
    mine_tcp = {443} | {int(p) for proto, p in stream_ports if proto == 'tcp'} | ({cw.DO_PORT} if do_home else set())
    files['firewall.json'] = json.dumps({'iface': edgenet.iface_of(network), 'wg_port': int(network['port']),
                                         'gate': [g[0], g[1]] if g is not None else None, 'stream': stream_ports,
                                         'targets': sorted([a, p] for a, p in target_ports),
                                         'banned': [b['address'] for b in bans(conn)],
                                         'never_ban': [b['address'] for b in bans(conn, NEVER_KEY)],
                                         'clients': clients['firewall'] if clients else None,
                                         'dns_public': bool(ddns and ddns['public']),
                                         # the other exits, on the edge network: what they probe, ask and pass on here
                                         'peers': {'addresses': sorted(m['address'] for m in peers.values()),
                                                   'tcp': sorted(mine_tcp | {cn.PEER_ACME_PORT} | relay_tcp), 'udp': sorted(relay_udp)}
                                         if peers else None,
                                         # the controller on the edge network: the exit reaches its API there only, and forwards
                                         # to it from the sites it relays (and nothing else)
                                         'controller_net': [ctl['address'], edgenet.api_port(network)] if ctl else None,
                                         # and its page, passed on from the remote devices of its staff (stream/_admin.conf)
                                         'controller_page': [ctl['address'], edgedevices.ADMIN_PORT] if ctl and clients and admin else None,
                                         'relay': edgenet.relayed(network, links_, name),
                                         # the worker container on the workers network: its addresses are this exit's own
                                         'workers': bool(atts)}, sort_keys=True)
    if probes:
        files['probes.json'] = json.dumps({'version': 1, 'every': exithealth.settings(conn)['probe_every'], 'probes': probes}, sort_keys=True)
    from . import edgedns
    # certificates proved over DNS-01: a domain's wildcard, and names in internal domains (the controller writes the TXT). A site's
    # request (sitedns.acme_certs) goes in site_csrs, never domains: an exit from before it would take it for a name of its own
    proved = edgedns.dns_certs(conn, name, network)
    domains += [{'domain': c['domain'], 'names': c['names'], 'dns': True, 'role': 'exit'} for c in proved if 'csr' not in c]
    site_csrs = [{'domain': c['domain'], 'names': c['names'], 'dns': True, 'role': 'exit', **{k: c[k] for k in ('csr', 'site', 'held')}}
                 for c in proved if 'csr' in c]
    have = {d['domain'] for d in domains}
    for m in models:                     # a name in an internal domain with no external one above: self-signed, as edge.internal's
        for _n, cert in m.get('private_names') or []:
            if cert not in have:
                domains.append({'domain': cert, 'role': 'private', 'private': True})
                have.add(cert)
    files.update(edgedns.exit_files(conn, network, name))
    files['certs.json'] = json.dumps({**acme(conn), 'domains': domains, **({'site_csrs': site_csrs} if site_csrs else {})}, sort_keys=True)
    pin_resources = {
        m['name']: {'hash': m['pin_hash'], 'ver': m['pin_version'], 'ttl': m['pin_ttl'], 'label': m['pin_label']}
        for m in models
        if m['protocol'] in cn.HTTP_PROTOCOLS and m.get('pin_configured') and m.get('pin_hash') and m.get('pin_version')
        and any(cn.verdict_of(r, m.get('login') or 'none') == 'pin' for r in m.get('rules') or [])
    }
    if pin_resources:
        files[exitpin.FILE] = exitpin.config_text(pin_resources, brand.get(conn)['display_name'] or '')
    files['authelia/access_control.yml'] = cn.authelia_yaml(cn.authelia_access_control(signed, lists))
    files['exit.json'] = json.dumps({'exit': name, 'endpoint': me.get('endpoint'), 'resources': served, 'skipped': skipped,
                                     'devices': len(clients['cfg']['peers']) if clients else 0,
                                     'admin_page': bool(clients and admin),
                                     'peers': [{'name': x, 'address': m['address'], 'endpoint': m.get('endpoint')} for x, m in sorted(peers.items())],
                                     'devices_skipped': clients['skipped'] if clients else []}, sort_keys=True)
    return files


def empty_files() -> dict[str, str]:
    """What an exit with no place on the network is given: nothing served, nothing let in but replies."""
    return {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages(''),
            'firewall.json': json.dumps({'iface': 'sfe-00000000', 'gate': [[], []], 'stream': [], 'targets': []}, sort_keys=True),
            'certs.json': json.dumps({'domains': []})}


def bundle_files(conn, network, links_, name: str, now: int | None = None, users: bytes | None = None,
                 staff=None) -> list[tuple[str, int, str]] | None:
    files = exit_files(conn, network, links_, name, now, users, staff)
    if files is None:
        return None
    return [(f'exit/{k}', 0o600 if k in (edgedevices.FILE, devicedns.FILE, exitpin.FILE) else 0o644, v) for k, v in sorted(files.items())]


def findings(conn, name: str) -> list[dict]:
    res = resource_row(conn, name)
    if not res:
        return []
    res['rules'] = rules_of(conn, name)
    portal = edgelogin.portal_of(conn, res['exit']) if res['exit'] else None
    res['signin'] = portal if portal and not edgelogin.outside(portal, res['domain'] or '') else None
    out = cn.findings(res, lists_of(conn))
    if res['audience'] == 'private':
        for f in out:
            if f['code'] == 'public':
                f['text'] = f'rule {f["rule"]} allows every remote device of its exit (a private resource is never on the internet)'
        if not res['exit']:
            out.append({'level': 'note', 'rule': None, 'code': 'no-exit',
                        'text': 'a private resource is served by its exits, and passed on to remote devices on every other exit: give it one'})
    if portal and res['signin'] is None and any(cn.verdict_of(r, res['login']) == 'login' for r in res['rules']):
        out.append({'level': 'warn', 'rule': None, 'code': 'outside-portal',
                    'text': f'{res["domain"]} is not under {portal["cookie_domain"]}, the domain of exit {res["exit"]}\'s sign-in portal: '
                            'its sign-in rules refuse (403)'})
    if any(cn.verdict_of(r, res['login']) == 'pin' for r in res['rules']):
        sites = sorted({t['site'] for t in edgesites.targets(conn, resource=name)})
        asks = sorted({x['name'] for e in resourceexits.names_of(conn, name) or [None] for x in edgepolicy.policy_layers_for(conn, e, sites)
                       if any(cn._policy_verdict_of(r) == 'login' for r in x['rules'])})
        if asks:
            out.append({'level': 'warn', 'rule': None, 'code': 'pin-and-sign-in',
                        'text': f'the {", ".join(asks)} rules ask for a sign-in and this service for a PIN: a request cannot be asked both, '
                                'so what those rules send to the sign-in is refused (403). Use the sign-in here instead of the PIN'})
    for block in edgepolicy.routing_blocks_for_resource(conn, name):
        out.append({'level': 'warn', 'rule': None, 'code': 'routing-permission', 'text': block})
    return out
