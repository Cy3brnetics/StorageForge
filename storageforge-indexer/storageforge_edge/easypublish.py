"""Publishing in one plan: a subdomain and where its service runs, and the rest worked out from what is set up already.

    service-publish   a new resource with all it needs to answer: its exits, its target (put on the site's allow list when it is not
                      there), who gets in, and the exits' sign-in portal when it needs one. Its DNS records and certificate follow
                      from the resource, as they always did
    service-target    a resource's one target moved to another address, protocol or site

Each is a list of the plans a person would otherwise make one after another (STEPS), and nothing else: every step goes through
plans._plan, so each is checked as if it were asked for alone. To make the plan the steps are done for real inside a savepoint that is
rolled back (dry_run), so each is checked against what the ones before it leave, and the diff is what the database then said. Applying
does them in one transaction: all of them, or none. A step that needs a permission of its own (the portal: settings) needs it here too,
when the plan is made and again when it is applied.

What is not given is worked out, and always said in the plan (says, and warn for what a person still has to do):

    exits      those of the newest resource on the same domain, else every exit; never a drained one, one that may not reach the site,
               or, for a sign-in, one whose portal is for another domain
    site       the one that allows or serves that address already, else the one with something in the same network, else the only one;
               when that leaves more than one, it is asked for
    protocol   https on the ports that usually speak it, else http
    name       the subdomain
    access     never assumed to be open: with nothing given the resource gets the policy's defaults, which deny unless changed there
"""
from __future__ import annotations

import ipaddress
import re

from storageforge_index import accessrules

from . import authelia, compile_nginx, edgedevices, edgedns, edgeexits, edgelogin, edgenet, edgepolicy, edgesites, resourceexits

KINDS = ('service-publish', 'service-target')
PERMISSION = {k: 'change' for k in KINDS}
ACCESS_PUBLIC = ('authenticated', 'groups', 'pin', 'public', 'networks', 'default')
ACCESS_PRIVATE = ('devices', 'people', 'default')
HTTPS_PORTS = (443, 4443, 5001, 8006, 8007, 8443, 9443, 10443)      # what usually serves TLS itself: Proxmox, Portainer, Synology...
WHERE = re.compile(r'(?:(https?|tcp|udp)://)?(\[[0-9A-Fa-f:.]+\]|[^\s:/\[\]]+)(?::(\d{1,5}))?/?', re.I)
LABELS = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*')
FAMILIES = {4: 24, 6: 64}                                            # "the same network" when a site has to be guessed


# ── what was asked ──────────────────────────────────────────────────
def parse_where(text, protocol=None) -> tuple[str, int, str]:
    """(address, port, protocol) of 'http://192.168.1.10:8096', '192.168.1.10:8096' or '[fd00::5]:443'. The protocol given wins."""
    from . import plans
    m = WHERE.fullmatch(str(text or '').strip())
    if not m:
        raise plans.PlanError('where it runs is an address and a port, as 192.168.1.10:8096 or https://192.168.1.10:8443 (no path)')
    scheme, host, port = (m[1] or '').lower(), m[2].strip('[]'), m[3]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise plans.PlanError(f'{host[:80]} is not an IP address: sites forward to addresses only, so give the service\'s address on its '
                              'network') from None
    proto = str(protocol or scheme or '').lower()
    if proto and proto not in plans.PROTOCOLS:
        raise plans.PlanError(f'the protocol is one of {", ".join(plans.PROTOCOLS)}')
    if port is None:
        port = {'http': 80, 'https': 443}.get(scheme)
        if port is None:
            raise plans.PlanError(f'which port does it listen on? Write it after the address, as {m[2]}:8096')
    return host, int(port), proto or ('https' if int(port) in HTTPS_PORTS else 'http')


def _zone(conn, p: dict) -> tuple[str, bool]:
    """(the domain, whether it is for remote devices only)."""
    from . import plans
    zone = str(p.get('domain') or '').strip().lower().rstrip('.')
    if zone == edgedevices.SUFFIX:
        return zone, True
    if not plans.DOMAIN.fullmatch(zone):
        raise plans.PlanError('choose the domain it goes on')
    d = edgedns.domain(conn, zone)
    return zone, bool(d and d['kind'] == 'internal')


def _name(conn, sub: str, zone: str, given, private: bool) -> str:
    from . import plans
    if given:
        return plans._need(given, 'the resource name (lower-case letters, digits and -)', plans.RESOURCE_NAME)
    if private:                       # remote devices find it as <resource>.<zone>, so there the name is the subdomain
        return plans._need(sub, 'the subdomain (one label: lower-case letters, digits and -)', plans.RESOURCE_NAME)
    first = zone.split('.')[0]
    base = (sub or first).replace('.', '-')[:55].strip('-')
    taken = {r[0] for r in conn.execute('SELECT name FROM edge_resources').fetchall()} | {edgedevices.ADMIN}
    tries = [base, f'{base}-{first}'[:63].strip('-'), *(f'{base}-{i}' for i in range(2, 100))]
    return next((t for t in tries if t not in taken), base)


# ── what is worked out ──────────────────────────────────────────────
def _exit_names(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT name FROM edge_nodes WHERE kind = 'exit' ORDER BY name").fetchall()]


def _signs_in(conn, exit_: str, fqdn: str, settings: bool) -> bool:
    """Whether a sign-in for fqdn works on this exit, or can be set up by whoever asks."""
    portal = edgelogin.portal_of(conn, exit_)
    return not edgelogin.outside(portal, fqdn) if portal else settings


def _newest_on(conn, zone: str) -> list[str]:
    """The resources on a domain, newest first."""
    rows = conn.execute('SELECT name, domain, audience, zone FROM edge_resources ORDER BY created_at DESC, rowid DESC').fetchall()
    if zone == edgedevices.SUFFIX:
        return [r[0] for r in rows if (r[2] or 'public') == 'private' and not r[3]]
    return [r[0] for r in rows if r[3] == zone or ((r[2] or 'public') != 'private' and r[1] and (r[1] == zone or r[1].endswith('.' + zone)))]


def pick_exits(conn, zone: str) -> list[dict]:
    """[{exit, role}] for a new resource on a domain: as its newest resource has them, else every exit."""
    for name in _newest_on(conn, zone):
        found = [{'exit': e['exit'], 'role': e['role']} for e in resourceexits.exits_of(conn, name) if e['role'] != 'drain']
        if any(e['role'] == 'active' for e in found):
            return found
    return [{'exit': x, 'role': 'active'} for x in _exit_names(conn) if not resourceexits.drained(conn, x)]


def _allowed_exits(conn, zone: str, name: str, site: str) -> list[dict]:
    """pick_exits, less those whose permissions keep them from the resource or the site."""
    from . import plans
    if not _exit_names(conn):
        raise plans.PlanError('no exit is connected yet: add one first (Add a host)')
    out = [e for e in pick_exits(conn, zone) if edgepolicy.exit_may_route_resource(conn, e['exit'], name)[0]
           and edgepolicy.exit_may_route_site(conn, e['exit'], site, name)[0]]
    if not out:
        raise plans.PlanError(f'no exit may serve {name} from site {site}: see the exits\' permissions (Policy & defaults)', 403)
    return out


def pick_site(conn, address: str, port: int, proto: str) -> str:
    from . import plans
    sites = [r[0] for r in conn.execute("SELECT name FROM edge_sites WHERE state != 'retired' ORDER BY name").fetchall()]
    if not sites:
        raise plans.PlanError('no site is connected yet: add the network this service runs on first (Add a host)')
    if len(sites) == 1:
        return sites[0]
    want, ip = edgesites.target_text(str(ipaddress.ip_address(address)), port, proto), ipaddress.ip_address(address)
    net = ipaddress.ip_network(f'{ip}/{FAMILIES[ip.version]}', strict=False)
    known = {s: [ipaddress.ip_address(edgesites.parse_target(t)[0]) for t in edgesites.get(conn, s)['allowed']] for s in sites}
    for fits in (lambda s: want in edgesites.get(conn, s)['allowed'], lambda s: ip in known[s],
                 lambda s: any(a.version == ip.version and a in net for a in known[s])):
        found = [s for s in sites if fits(s)]
        if len(found) == 1:
            return found[0]
        if found:
            break
    raise plans.PlanError(f'which site is {address} on? It could be any of {", ".join(found or sites)}: choose the site')


def _portal_name(conn, zone: str, exit_: str) -> str:
    """The sign-in portal's domain for an exit that has none: auth.<zone>, or with the exit's name when that is taken."""
    from . import plans
    held = {r['name'].rstrip('.') for r in edgedns.records(conn, zone) if not r['managed']} if edgedns.domain(conn, zone) else set()
    for label in ('auth', f'auth-{exit_}'):
        name = f'{label}.{zone}'
        if name in held or label in held:
            continue
        try:
            return edgelogin.check_portal(conn, exit_, name)
        except edgelogin.LoginError:
            continue
    raise plans.PlanError(f'exit {exit_} has no sign-in portal, and auth.{zone} is taken: set one under Resources, Rules')


# ── the steps, tried and undone ─────────────────────────────────────
class _DryRun:
    """Does plans in a savepoint, each against what the last left, and remembers them; undo() takes them back."""

    def __init__(self, ctl, conn, actor: str, permissions, now: int):
        self.ctl, self.conn, self.actor, self.permissions, self.now = ctl, conn, actor, permissions, now
        self.steps, self.asked = [], {}

    def run(self, kind: str, **params) -> None:
        from . import plans
        if plans.PERMISSION[kind] not in self.permissions:
            raise plans.PlanError(f'your account may not plan {kind}, which this needs: ask an admin', 403)
        kept, changes, _summary = plans._plan(self.conn, kind, params, self.now)
        try:
            plans._do(self.ctl, self.conn, {'id': 0, 'kind': kind, 'params': kept}, self.actor, self.now, {})
        except plans.APPLY_ERRORS as exc:
            raise plans.PlanError(str(exc)) from None
        self.steps.append({'kind': kind, 'params': kept})
        for c in changes:
            self.asked[c['object']] = {**(self.asked.get(c['object']) or {}), **c['after']} if c['after'] is not None else None

    def result(self) -> dict:
        """{object: after}: what the database says now, with what only the step's own diff said (never a value it overrode)."""
        from . import plans
        out = {}
        for obj, asked in self.asked.items():
            now = plans.current(self.conn, obj)
            out[obj] = None if now is None else {**(asked or {}), **now} if not obj.startswith('target:') else asked
        return out


def _dry_run(ctl, conn, actor, permissions, now, build) -> tuple[list[dict], list[dict], dict]:
    """(steps, changes, what build returned): build(run) asks for the steps."""
    from . import plans
    run = _DryRun(ctl, conn, actor, permissions, now)
    conn.execute('SAVEPOINT service_plan')
    try:
        said = build(run)
        after = run.result()
    finally:
        conn.execute('ROLLBACK TO service_plan')
        conn.execute('RELEASE service_plan')
    return run.steps, [{'object': o, 'before': plans.current(conn, o), 'after': a} for o, a in after.items()], said


def _forward(run, resource: str, site: str, address: str, port: int, proto: str) -> bool:
    """The target, and before it its place on the site's allow list when it has none. Returns whether the list grew."""
    from . import plans
    s = edgesites.get(run.conn, site)
    if not s or s['state'] == 'retired':
        raise plans.PlanError(f'no site {site}', 404)
    try:
        want = edgesites.target_text(*edgesites.parse_target(edgesites.target_text(address, port, proto)))
    except edgesites.SiteError as exc:
        raise plans.PlanError(str(exc)) from None
    grew = want not in s['allowed']
    if grew:
        run.run('site-allow', name=site, allowed=[*s['allowed'], want])
    run.run('target-add', resource=resource, site=site, address=address, port=port)
    return grew


def _site_warning(conn, site: str) -> list[str]:
    state = next((s['state'] for s in edgesites.listing(conn) if s['name'] == site), 'pending')
    return [] if state == 'online' else [f'Site {site} is {"not connected yet" if state == "pending" else "offline"}: the service answers once its '
                                         'connector is back']


# ── service-publish ─────────────────────────────────────────────────
def _access(run, p: dict, name: str, protocol: str, private: bool) -> dict:
    """What resource-add is given for who gets in, and the rules that follow it: {'add': {...}, 'rules': [...] or None}."""
    from . import plans
    access = p.get('access') or 'default'
    http = protocol in compile_nginx.HTTP_PROTOCOLS
    if access not in (ACCESS_PRIVATE if private else ACCESS_PUBLIC):
        raise plans.PlanError(f'who gets in is one of {", ".join(ACCESS_PRIVATE if private else ACCESS_PUBLIC)}')
    if access in ('authenticated', 'groups', 'pin') and not http:
        raise plans.PlanError('a TCP or UDP service has no sign-in or PIN: choose which addresses reach it')
    if access == 'default':
        return {'add': {}, 'rules': None}
    if access == 'networks':
        src = p.get('networks')
        src = [x for x in re.split(r'[\s,]+', src) if x] if isinstance(src, str) else src
        if not isinstance(src, list) or not src or 'any' in src:
            raise plans.PlanError('which addresses or networks get in? As 203.0.113.0/24, or @office for a list')
        return {'add': {}, 'rules': [{'action': 'allow', 'match': {'source': src}}]}
    if access == 'people':
        who = p.get('people')
        who = [x for x in re.split(r'[\s,]+', who) if x] if isinstance(who, str) else who
        if not isinstance(who, list) or not who:
            raise plans.PlanError('whose devices reach it?')
        return {'add': {}, 'rules': [{'action': 'allow', 'match': {'user': who}}]}
    if access == 'devices' or not http:
        return {'add': {}, 'rules': [{'action': 'allow', 'match': {'source': ['any']}}]}
    return {'add': {'profile': access, **{k: p[k] for k in ('groups', 'pin', 'pin_label', 'pin_ttl') if p.get(k) is not None}}, 'rules': None}


def _publish(run, p: dict) -> dict:
    from . import plans
    conn = run.conn
    zone, private = _zone(conn, p)
    sub = str(p.get('subdomain') or '').strip().lower().strip('.')
    sub = '' if sub == '@' else sub
    if sub and not LABELS.fullmatch(sub):
        raise plans.PlanError('a subdomain is lower-case letters, digits and -, as photos')
    if private and not sub:
        raise plans.PlanError('give it a name on the VPN, as photos')
    address, port, protocol = parse_where(p.get('target'), p.get('protocol'))
    http = protocol in compile_nginx.HTTP_PROTOCOLS
    name = _name(conn, sub, zone, p.get('name'), private)
    fqdn = f'{sub}.{zone}' if sub else zone
    who = _access(run, p, name, protocol, private)

    add = {'name': name, 'protocol': protocol, **who['add']}
    if private:
        add['audience'] = 'private'
        if zone != edgedevices.SUFFIX:
            add['zone'] = zone
    else:
        add['domain'] = fqdn
    if not http:
        add['port'] = p['port'] if p.get('port') is not None else port
    run.run('resource-add', **add)
    if who['rules'] is not None:
        if edgeexits.resource_row(conn, name)['login'] != 'none':      # the defaults' sign-in, which this choice replaces
            run.run('resource-change', name=name, login='none')
        if accessrules.validate_rules(who['rules'], edgeexits.kind_of(conn, name), edgeexits.lists_of(conn)) != edgeexits.rules_of(conn, name):
            run.run('rules-set', resource=name, rules=who['rules'])
    res = edgeexits.resource_row(conn, name)
    signin = http and not private and res['login'] == 'authelia'

    site = p.get('site') or pick_site(conn, address, port, edgesites.proto_of(protocol))
    settings = 'settings' in run.permissions
    if p.get('exits'):
        exits = p['exits']
    else:
        exits = _allowed_exits(conn, zone, name, site)
        if signin:
            exits = [e for e in exits if _signs_in(conn, e['exit'], fqdn, settings)]
            if not exits:
                raise plans.PlanError(f'no exit has a sign-in for {zone}: ' + (
                    'their portals are for another domain, and each exit has one. Choose another way in' if settings
                    else 'an admin sets it up once, or choose another way in'))
    run.run('resource-exit', name=name, exits=exits)
    names = resourceexits.names_of(conn, name)
    portals, warn = [], []
    if signin:
        for x in names:
            portal = edgelogin.portal_of(conn, x)
            if portal is None:
                run.run('login-set', exit=x, portal=_portal_name(conn, zone, x))
                portals.append(x)
            elif edgelogin.outside(portal, fqdn):
                warn.append(f'Exit {x}\'s sign-in is for {portal["cookie_domain"]}: it will refuse {fqdn}')
        if not _users(run.ctl):
            warn.append('Nobody can sign in yet: add people on the controller\'s host with "login user add"')
    grew = _forward(run, name, site, address, port, edgesites.proto_of(protocol))
    dns = [] if private else _dns_warnings(conn, zone, fqdn, names, portals)
    warn += dns
    if private and not conn.execute('SELECT 1 FROM edge_devices LIMIT 1').fetchone():
        warn.append('No VPN device is set up yet: add one under Devices to reach it')
    warn += _site_warning(conn, site)

    seen = f'{name}.{zone}' if private else fqdn
    url = f'https://{seen}' if http else f'{seen}:{res["port"]} ({protocol})'
    inner = edgesites.target_text(address, port, protocol).split('/')[0]
    says = [f'{url} opens {protocol}://{inner} on site {site}', f'Served from {", ".join(names)}',
            f'Who gets in: {_who_text(conn, p, name, res)}']
    if private:
        says.append('Name: answered by the VPN\'s own DNS')
    elif not dns:
        says.append(f'DNS: {fqdn} is written in {edgedns.zone_of(conn, fqdn)} for you')
    if http:
        says.append('Certificate: made and renewed by itself')
    says += [f'Sign-in page: {edgelogin.portal_of(conn, x)["portal"]} is set up on {x}' for x in portals]
    if grew:
        says.append(f'Site {site} may now forward to {inner}')
    return {'name': name, 'url': url, 'says': says, 'warn': warn,
            'summary': f'publish {url} from {inner} on site {site}'}


def _who_text(conn, p: dict, name: str, res: dict) -> str:
    access, rules = p.get('access') or 'default', edgeexits.rules_of(conn, name)
    if access == 'default':
        return compile_nginx.access_summary(rules, res['login']) if rules else 'nobody yet: open Rules on it to let people in'
    match = rules[0]['match']
    return {'authenticated': 'anyone who signs in', 'pin': 'anyone with the PIN or password', 'public': 'everyone, with no sign-in',
            'devices': 'every VPN device', 'groups': f'people in {", ".join(rules[0].get("groups") or [])}, after signing in',
            'networks': ', '.join(match.get('source') or []), 'people': f'the VPN devices of {", ".join(match.get("user") or [])}'}[access]


def _users(ctl) -> int:
    where = edgelogin.users_dir(ctl)
    try:
        return len(authelia.list_users(where)) if (where / 'users_database.yml').exists() else 0
    except (authelia.AutheliaError, OSError, ValueError):
        return 0


def _dns_warnings(conn, zone: str, fqdn: str, names: list[str], portals: list[str]) -> list[str]:
    """What stands between the name and its exits: records a person has to add, or one of theirs that is in the way."""
    network, out = edgenet.load(conn), []
    held = edgedns.zone_of(conn, fqdn)
    d = edgedns.domain(conn, held) if held else None
    points = [(x, edgedns._endpoint(network, x)) for x in names]
    out += [f'Exit {x} has no public address yet: set it before this name can point there' for x, a in points if not a]
    if d is None or d['hosting'] == 'manual':
        want = [(fqdn, a) for _x, a in points if a] + [(edgelogin.portal_of(conn, x)['portal'], a) for x, a in points if a and x in portals]
        out += [f'Add this DNS record by hand where {zone} is kept: {n} {edgedns._addr_type(a)} {a}' for n, a in want]
    elif d['sync_error']:
        out.append(f'The records of {held} could not be written last time (see Domains): this name works once that is put right')
    elif any(not r['managed'] and r['type'] in ('A', 'AAAA', 'CNAME', 'ALIAS') and r['name'].rstrip('.') in _spellings(fqdn, held)
             for r in edgedns.records(conn, held)):
        out.append(f'{held} already has a record of yours at {fqdn}, and yours wins: remove it under Domains, Records so the name reaches the exits')
    return out


def _spellings(fqdn: str, zone: str) -> set[str]:
    return {fqdn, '@' if fqdn == zone else fqdn[:-len(zone) - 1]}


# ── service-target ──────────────────────────────────────────────────
def _retarget(run, p: dict) -> dict:
    from . import plans
    conn = run.conn
    name = plans._need(p.get('resource'), 'the resource name', plans.RESOURCE_NAME)
    row = conn.execute('SELECT protocol FROM edge_resources WHERE name = ?', (name,)).fetchone()
    if not row:
        raise plans.PlanError(f'no resource {name}', 404)
    old = edgesites.targets(conn, resource=name)
    if len(old) > 1:
        raise plans.PlanError(f'{name} is balanced over {len(old)} targets: change them one by one under Sites')
    given = p.get('protocol') or (WHERE.fullmatch(str(p.get('target') or '').strip()) or [None, None])[1]
    address, port, protocol = parse_where(p.get('target'), given or row[0])
    if protocol != row[0]:
        run.run('resource-change', name=name, protocol=protocol)
    proto = edgesites.proto_of(protocol)
    site = p.get('site')
    if not site:
        try:
            site = pick_site(conn, address, port, proto)
        except plans.PlanError:
            if not old:
                raise
            site = old[0]['site']                      # nothing says otherwise: it stays on its site
    same = old and (old[0]['site'], ipaddress.ip_address(old[0]['address']), old[0]['port']) == (site, ipaddress.ip_address(address), port)
    if same and protocol == row[0]:
        raise plans.PlanError('that changes nothing')
    grew = False
    if not same:
        grew = _forward(run, name, site, address, port, proto)
        if old:
            run.run('target-remove', resource=name, site=old[0]['site'], address=old[0]['address'], port=old[0]['port'])
    inner = edgesites.target_text(address, port, protocol).split('/')[0]
    says = [f'{name} opens {protocol}://{inner} on site {site}']
    if not old and not resourceexits.exits_of(conn, name):         # made step by step and left half done: its exits too
        res = conn.execute('SELECT domain, audience, zone FROM edge_resources WHERE name = ?', (name,)).fetchone()
        zone = res[2] or (edgedevices.SUFFIX if res[1] == 'private' else edgedns.zone_of(conn, res[0]) or res[0].split('.', 1)[1])
        exits = _allowed_exits(conn, zone, name, site)
        run.run('resource-exit', name=name, exits=exits)
        says.append(f'Served from {", ".join(e["exit"] for e in exits)}')
    if old and not same:
        says.append(f'Instead of {edgesites.target_text(old[0]["address"], old[0]["port"]).split("/")[0]} on site {old[0]["site"]}')
    if grew:
        says.append(f'Site {site} may now forward to {inner}')
    return {'name': name, 'says': says, 'warn': _site_warning(conn, site), 'summary': f'{name} now runs at {inner} on site {site}'}


# ── what plans.py calls ─────────────────────────────────────────────
def plan(ctl, conn, kind: str, p: dict, actor: str, permissions, now: int) -> tuple[dict, list[dict], str]:
    build = _publish if kind == 'service-publish' else _retarget
    steps, changes, said = _dry_run(ctl, conn, actor, permissions, now, lambda run: build(run, p))
    by = {c['object']: c for c in changes}
    rules = by.get(f'rules:{said["name"]}')
    res = by.get(f'resource:{said["name"]}')
    if rules and res and res['before'] is None and res['after']:       # a new resource's rules, once: in its own part of the diff
        res['after']['rules'] = rules['after']['rules']
        changes = [c for c in changes if c is not rules]
    summary = said.pop('summary')
    return {**said, 'steps': steps}, changes, summary


def may_apply(plan_row: dict, permissions) -> str | None:
    """The step the account may not apply, if there is one."""
    from . import plans
    return next((s['kind'] for s in plan_row['params']['steps'] if plans.PERMISSION[s['kind']] not in permissions), None)


def do(ctl, conn, plan_row: dict, actor: str, now: int, shown: dict) -> dict:
    """Every step, inside apply's transaction: one that fails takes the others back."""
    from . import plans
    for s in plan_row['params']['steps']:
        if s['kind'] == 'login-set':
            try:
                edgelogin.check_portal(conn, s['params']['exit'], s['params']['portal'])       # taken since the plan was made?
            except edgelogin.LoginError as exc:
                raise edgeexits.ExitConfError(str(exc)) from None
        plans._do(ctl, conn, {'id': plan_row['id'], 'kind': s['kind'], 'params': s['params']}, actor, now, shown)
    return {'steps': [s['kind'] for s in plan_row['params']['steps']], 'resource': plan_row['params']['name']}


# ── what the form offers ────────────────────────────────────────────
def _usual_access(conn, zone: str) -> dict | None:
    """Who gets in to the newest resource on a domain, when that is a sign-in: what the next one most likely wants."""
    for name in _newest_on(conn, zone)[:1]:
        rules, login = edgeexits.rules_of(conn, name), edgeexits.resource_row(conn, name)['login']
        if login == 'authelia' and len(rules) == 1 and rules[0].get('match') == {'source': ['any']}:
            if rules[0]['action'] == 'require-group':
                return {'access': 'groups', 'groups': rules[0]['groups']}
            if rules[0]['action'] == 'allow':
                return {'access': 'authenticated'}
    return None


def options(ctl, conn, permissions) -> dict:
    """What the form starts from: the domains, each with its exits and usual access, the sites and the addresses known on them."""
    defs = edgepolicy.resource_defaults(conn)
    settings, out = 'settings' in permissions, []
    for d in edgedns.domains(conn):
        private = d['kind'] == 'internal'
        exits = pick_exits(conn, d['name'])
        signin = private or any(_signs_in(conn, e['exit'], d['name'], settings) for e in exits)
        if private:
            usual = {'access': 'devices'}
        else:
            usual = _usual_access(conn, d['name'])
            if usual is None and defs['profile'] == 'groups' and defs['profile_groups']:
                usual = {'access': 'groups', 'groups': defs['profile_groups']}
            if not signin:
                usual = {'access': 'default'}
        out.append({'name': d['name'], 'private': private, 'by_hand': d['hosting'] == 'manual', 'exits': [e['exit'] for e in exits],
                    'signin': signin, **(usual or {'access': 'authenticated'})})
    exits = pick_exits(conn, edgedevices.SUFFIX)
    out.append({'name': edgedevices.SUFFIX, 'private': True, 'by_hand': False, 'exits': [e['exit'] for e in exits], 'signin': True,
                'access': 'devices'})
    sites = [{'name': s['name'], 'state': s['state']} for s in edgesites.listing(conn) if s['state'] != 'retired']
    known = sorted({t.rsplit('/', 1)[0] for s in sites for t in edgesites.get(conn, s['name'])['allowed']})
    return {'domains': out, 'sites': sites, 'exits': _exit_names(conn), 'known': known, 'https_ports': list(HTTPS_PORTS),
            'may_sign_in': settings, 'people': [r[0] for r in conn.execute('SELECT DISTINCT owner FROM edge_devices ORDER BY owner').fetchall()]}
