"""The edge deploy wizard's answers as one ordinary change plan (SF Edge phase 7, the design's "Deploying it: the wizard").

The wizard (static/edgewizard.js) asks where the edge controller goes, which hosts are exits (only candidates can be picked; the rest are
listed with why), which are sites with their allow lists, and an optional first resource. plan_tasks() turns the answers into tasks of
steps that exist (runtime-install, pve-ct, pve-vm, edge-exit, edge-site, edge-dnat, edge-cert, edge-route) and of steps_edgectl.py's,
in the order the deploy needs them:

    1. the edge controller's host: Docker when it has none, the edge controller with its link to the edge network (it waits for the
       link to join), and the exit that runs there too (its token made on that host by the edge controller itself)
    2. in this controller: a one-time token per other exit, from the edge controller into the vault, for that exit's host only
    3. each other exit's host: Docker when it has none, then its exit; a Proxmox VE host's forwards to its exit's guest
    4. in this controller: a one-time token per site (each waits for an exit to have joined: a site enrols through one), then each
       site's host: Docker when it has none, then its connector
    5. in this controller: the domains (edge-dns) and the first resource and its rule, once the exits have joined

The domains step: each domain is external (the exits are its nameservers, or its DNS is kept by hand) or internal (private networks
only). An exit that is a domain's nameserver publishes 53 (udp and tcp), and a Proxmox VE host forwards 53 to it as well (never 22,
8006 or the controller's ports). A domain whose DNS is at a provider is added on the edge controller's page instead: its token is
typed there and sealed, and never passes through a plan here.

Every token enrols over the edge network (storageforge_edge/bootstrap.py): the controller calls each exit at its public address (or,
for an exit on the controller's own host behind a Proxmox VE host, at its guest address), and each site joins through an exit. No
node is ever given the controller's URL, and nothing forwards to the controller. A controller installed by hand and adopted, with no
link, is the exception: its nodes still enrol and pull at its URL.

A host's script runs once, at its first task, with the secrets its steps name: so every node's host comes after its token. A site on
the edge controller's own host is set up in the second, small plan (followup), as its token can only be made once an exit has joined,
which is after that host's script has run. A certificate and the resource check need the resource to be there, which is after the
exits' own runs: they are in the followup too.

The edge controller's page is published on its host's LAN address, or 127.0.0.1 when it has none (default_bind), never on every
address or a public one unless the answers say public_ok (then a warning and a standing finding, edge-mgmt-public). This controller
reaches it there when its host (main_host) shares that network (direct); otherwise over the edge network, as a WireGuard device of
the exit on the edge controller's host (edge: steps_edgectl's edge-admin-device and edge-admin-link). As a plan's script is written
once, when it is applied, that takes plans of their own before the rest: the edge controller with its exit and the device, then the
tunnel on this controller's host (which needs what the device step read back), then the other nodes (plans, in order).

An exit in a new Proxmox VE guest is planned in two goes: the first plan makes the guest (pct or qm, Debian 13); once it is added
and scanned, the wizard runs again and picks it. Nothing is installed before a plan is applied, and each plan is checked against the
index like any other.
"""
from __future__ import annotations

import ipaddress
import random
import re
import urllib.parse

from . import alerts, edgeconnection

SUPPORTED = ('debian', 'ubuntu', 'fedora', 'rocky', 'alma', 'red hat', 'rhel', 'centos stream', 'opensuse')
DEPLOY_KEY = 'edge.deploy'
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
PLACEMENTS = {
    'exit': 'On an exit (the default): the management survives the loss of every site. Its page is not on the internet: it is published '
            'on the host\'s LAN address when it has one, else on 127.0.0.1 there, and reached from a device of the exit '
            '(edge-admin.edge.internal) and by this controller over the edge network. Its nodes reach it over the edge network only.',
    'site': 'On a site host: the management stays inside the network it serves, its page on the host\'s LAN address. It calls out to '
            'the exits over the edge network, so nothing has to be published or forwarded to it, even behind NAT.',
    'beside': 'Beside this controller: one place to manage everything, and both are lost together with that machine. Its page is on '
              'the host\'s LAN address; it calls out to the exits too: nothing has to be forwarded to it.',
}
ADMIN_PATHS = ('auto', 'direct', 'edge')
FOLLOWUP = 'Edge: the rest, once the exits have joined'
PORT_RANGE = (50000, 59999)
ROLLBACK = '10'
TEMPLATE_CT = 'debian-13-standard_13.1-2_amd64.tar.zst'
EXIT_IMAGE = 'storageforge-edgeexit:{version}'
# the first admin of the edge controller's sign-in service (its users file): the name as the sign-in service takes it
# (storageforge_edge/authelia.USER), an address for its mails, and a password of 12 to 1024 characters on one line (the step hands it
# to `authelia user add --password-stdin`, which reads one line)
ADMIN_USER = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
ADMIN_EMAIL = re.compile(r'[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}')
ADMIN_PASSWORD = (12, 1024)
SITE_IMAGE = 'storageforge-edgesite:{version}'


class DeployError(ValueError):
    """Answers that cannot be planned, with why, for a person."""


def node_name(host: str) -> str:
    n = re.sub(r'[^a-z0-9-]+', '-', (host or '').split('.')[0].lower()).strip('-')
    return n[:63] or 'node'


def _host_names(conn) -> list[str]:
    return [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]


def _globals(net: dict | None, versions=(4,)) -> list[str]:
    from .exposure import _iface_class
    out = []
    for i in (net or {}).get('interfaces') or []:
        if _iface_class(i) != 'any':
            continue
        for a in i.get('addresses') or []:
            try:
                ip = ipaddress.ip_address(a.get('ip'))
            except (ValueError, TypeError):
                continue
            if ip.is_global and ip.version in versions:
                out.append(str(ip))
    return out


def _privates(net: dict | None) -> list[str]:
    out = []
    for i in (net or {}).get('interfaces') or []:
        if i.get('kind') in ('veth', 'dummy', 'loopback', 'wireguard') or (i.get('name') or '').startswith(('docker', 'br-', 'podman', 'lo')):
            continue
        for a in i.get('addresses') or []:
            try:
                ip = ipaddress.ip_address(a.get('ip'))
            except (ValueError, TypeError):
                continue
            if ip.version == 4 and ip.is_private and not ip.is_loopback and not ip.is_link_local:
                out.append(str(ip))
    return out


def _private_nets(net: dict | None) -> list[str]:
    """The host's private networks as address/prefix (interface addresses), for what the page's port stays open to."""
    out = []
    for i in (net or {}).get('interfaces') or []:
        if i.get('kind') in ('veth', 'dummy', 'loopback', 'wireguard') or (i.get('name') or '').startswith(('docker', 'br-', 'podman', 'lo')):
            continue
        for a in i.get('addresses') or []:
            try:
                ip = ipaddress.ip_interface(f'{a.get("ip")}/{int(a.get("prefix") or (32 if ":" not in str(a.get("ip")) else 128))}')
            except (ValueError, TypeError):
                continue
            if ip.is_private and not ip.is_loopback and not ip.is_link_local:
                out.append(str(ip))
    return out


def default_bind(f: dict) -> str:
    """Where the edge controller's page is published when nobody says: the host's LAN address, else 127.0.0.1. Never every address
    or a public one."""
    return (f.get('private') or ['127.0.0.1'])[0]


def _busy(net: dict | None, proto: str, port: int) -> str | None:
    for x in (net or {}).get('listeners') or []:
        if str(x.get('proto') or '').startswith(proto) and x.get('port') == port and x.get('scope') != 'loopback':
            return x.get('process') or 'a process'
    return None


def facts(conn, host: str, wg_port: int | None = None) -> dict:
    """What the wizard needs of one host, from the index alone."""
    from . import inframeasure, netfacts, preflight, pvenode, toolbox
    net = netfacts.reading(conn, host)
    pf = preflight.facts_from_scan(conn, host)
    tb = toolbox.host_facts(conn, host)
    m = inframeasure.reading(conn, host) or {}
    os_name = (pf.get('os') or '').lower()
    guests = [{'name': g.get('name'), 'vmid': g.get('vmid'), 'kind': g.get('kind'), 'state': g.get('state')} for g in m.get('proxmox') or []] \
        if pvenode.is_proxmox_host(conn, host, m) else []
    return {'host': host, 'node': node_name(host), 'os': pf.get('os') or '', 'supported': any(w in os_name for w in SUPPORTED),
            'scanned': bool(pf.get('os')) or tb.get('scanned', False), 'docker': tb.get('docker', False), 'podman': tb.get('podman', False),
            'pm': tb.get('pm'), 'platform': pf.get('platform') or '', 'public': _globals(net), 'private': _privates(net),
            'public6': _globals(net, versions=(6,)), 'networks': _private_nets(net),
            'busy': {f'{proto}/{p}': _busy(net, proto, p) for proto, p in (('tcp', 80), ('tcp', 443), ('tcp', 8470)) + ((('udp', wg_port),) if wg_port else ())
                     if _busy(net, proto, p)},
            'proxmox': pvenode.is_proxmox_host(conn, host, m), 'guests': guests, 'network_read': net is not None}


def _exit_reasons(f: dict, wg_port: int) -> list[str]:
    why = []
    if not f['scanned']:
        why.append('not scanned yet: scan it first')
    if not f['network_read']:
        why.append('its network has not been read (measure it): its addresses and ports are not known')
    elif not f['public'] and not f['proxmox']:
        why.append('no public IPv4 address on it')
    for k in ('tcp/80', 'tcp/443', f'udp/{wg_port}'):
        if f['busy'].get(k):
            why.append(f'{k} is in use ({f["busy"][k]})')
    if f['os'] and not f['supported']:
        why.append(f'{f["os"]} is not a supported distribution (Debian, Ubuntu, Fedora, Rocky, Alma, RHEL, openSUSE)')
    if f['platform'].split()[:1] and f['platform'].split()[0] in ('truenas', 'unraid', 'synology', 'qnap', 'openmediavault'):
        why.append(f'an appliance ({f["platform"].split()[0]}): nothing is installed on it')
    if not f['docker'] and not f['pm'] and f['scanned']:
        why.append('no Docker, and no package manager the Toolbox installs it with')
    return why


def _site_reasons(f: dict) -> list[str]:
    why = []
    if not f['scanned']:
        why.append('not scanned yet: scan it first')
    if f['os'] and not f['supported']:
        why.append(f'{f["os"]} is not a supported distribution')
    if not f['docker'] and not f['pm'] and f['scanned']:
        why.append('no Docker, and no package manager the Toolbox installs it with')
    return why


def network_port(conn) -> int:
    """The edge network's WireGuard port: the one the edge controller has, else the one chosen at the last plan, else a new one."""
    data = (edgeconnection.cached(conn) or {}).get('data') or {}
    if (data.get('network') or {}).get('port'):
        return int(data['network']['port'])
    row = edgeconnection.get(conn) or {}
    if row.get('network_port'):
        return int(row['network_port'])
    last = alerts.get_setting(conn, DEPLOY_KEY) or {}
    if isinstance(last, dict) and last.get('wg_port'):
        return int(last['wg_port'])
    return random.SystemRandom().randint(*PORT_RANGE)


def candidates(conn) -> dict:
    """Every scanned host as an exit, a site and a place for the edge controller: selectable or not, and why. Each exit's public IPv4
    addresses (public) are the ones it can be reached at, the first by default; addresses lists every public address of every host and
    what it is used for. Each controller host's way_in says, for each host this controller may run on ('' for none named), whether it
    reaches the edge controller there directly or over the edge network, and why that cannot work (way_in())."""
    port = network_port(conn)
    state = current(conn)
    exits, sites, ctl, pves = [], [], [], []
    every = [(h, facts(conn, h, port)) for h in _host_names(conn)]
    planned = {e.get('host') for e in (state.get('answers') or {}).get('exits') or [] if isinstance(e, dict)}
    for h, f in every:
        why = _exit_reasons(f, port)
        exits.append({**f, 'ok': not why, 'why': why, 'needs_docker': not f['docker']})
        swhy = _site_reasons(f)
        sites.append({'host': h, 'node': f['node'], 'ok': not swhy, 'why': swhy, 'needs_docker': not f['docker'], 'docker': f['docker'],
                      'private': f['private']})
        bind = default_bind(f)
        # an exit can run there (or does, in the answers saved): else a way in over the edge network has nothing to go through, as
        # Save the plan would say (way_in's "no exit runs there"), so Placement says so too rather than send the person to the Exits step
        local_exit = not why or h in planned
        ways = {m: _way(way_in(f, h, bind, 8470, False, 'auto', m or None, mf['networks'] if m else None, local_exit))
                for m, mf in [('', f)] + every}
        ctl.append({'host': h, 'node': f['node'], 'ok': not swhy, 'why': swhy, 'public': f['public'], 'private': f['private'],
                    'bind': bind, 'networks': f['networks'], 'needs_main_host': ways['']['path'] == 'edge' and local_exit,
                    'local_exit': local_exit, 'way_in': ways})
        if f['proxmox'] and f['public']:
            pves.append({'host': h, 'public': f['public'], 'guests': f['guests']})
    return {'wg_port': port, 'exits': exits, 'sites': sites, 'controller': ctl, 'proxmox': pves, 'placements': PLACEMENTS,
            'addresses': address_uses(every, {x['host']: x for x in exits}, state.get('answers')), 'state': state}


def _way(w: dict) -> dict:
    return {'path': w['path'], 'error': w['error']}


def address_uses(every: list[tuple[str, dict]], exits: dict, answers: dict | None) -> list[dict]:
    """Every public address of every host, and what it is used for in the last answers saved: [{address, version, host, state, exit,
    text}]. state: used (by exit exit), free, unusable (the host cannot be an exit: text says why) or ipv6 (listed only: an exit is
    reached at an IPv4 address)."""
    uses: dict[tuple[str, str], tuple[str, str | None]] = {}
    for e in (answers or {}).get('exits') or []:
        if not isinstance(e, dict) or not e.get('host'):
            continue
        if e.get('pve') and e.get('public'):
            uses[(e['pve'], e['public'])] = (e.get('name') or node_name(e['host']), e['host'])
        elif e.get('address'):
            uses[(e['host'], e['address'])] = (e.get('name') or node_name(e['host']), None)
    out = []
    for h, f in every:
        why = (exits.get(h) or {}).get('why') or []
        for a in f['public']:
            used = uses.get((h, a))
            if used:
                text = f'used by exit {used[0]}' + (f', in a guest ({used[1]}) of this Proxmox VE host' if used[1] else '')
                out.append({'address': a, 'version': 4, 'host': h, 'state': 'used', 'exit': used[0], 'text': text})
            elif f['proxmox']:
                out.append({'address': a, 'version': 4, 'host': h, 'state': 'free', 'exit': None,
                            'text': 'free: an exit in a guest of this Proxmox VE host can use it'})
            elif why:
                out.append({'address': a, 'version': 4, 'host': h, 'state': 'unusable', 'exit': None,
                            'text': 'this host cannot be an exit: ' + '; '.join(why)})
            else:
                out.append({'address': a, 'version': 4, 'host': h, 'state': 'free', 'exit': None, 'text': 'free: an exit on this host can use it'})
        for a in f['public6']:
            out.append({'address': a, 'version': 6, 'host': h, 'state': 'ipv6', 'exit': None,
                        'text': 'IPv6: listed only, as an exit is reached at one of its IPv4 addresses'})
    return out


def current(conn) -> dict:
    """Where things stand: the connection, the last answers planned, and the nodes the edge controller reports."""
    last = alerts.get_setting(conn, DEPLOY_KEY)
    v = edgeconnection.view(conn)
    return {'connected': v['connection'] is not None, 'connection': v['connection'], 'answers': last if isinstance(last, dict) else None,
            'nodes': [{'name': n.get('name'), 'kind': n.get('kind'), 'host': ((v['connection'] or {}).get('nodes_hosts') or {}).get(n.get('name'))}
                      for n in v['nodes']]}


# ── the answers, checked ─────────────────────────────────────────────
def _need_host(conn, name: str, what: str) -> str:
    from .moves import find_host, hosts
    h = find_host(hosts(conn), name or '')
    if not h:
        raise DeployError(f'{what}: {name or "(none)"} is not a scanned host')
    return h['name']


def _check_controller(conn, c: dict) -> dict:
    """Where the edge controller runs and how nodes reach it. An install made by hand and adopted keeps its address, and the wizard
    leaves its container to whoever installed it: it adds and removes nodes only."""
    row = edgeconnection.get(conn) or {}
    if row.get('how') == 'adopted':
        u = urllib.parse.urlsplit(row['url'])
        host = c.get('host') if c.get('host') in _host_names(conn) else None
        return {'host': host, 'domain': u.hostname, 'port': u.port or 443, 'bind': None, 'url': row['url'].rstrip('/'), 'adopted': True}
    domain = str(c.get('domain') or '').lower().rstrip('.')
    if not DOMAIN.fullmatch(domain):
        raise DeployError('the edge controller\'s domain is a name with a dot, such as edge.example.net: browsers and nodes reach it by that name')
    try:
        cport = int(c.get('port') or 8470)
    except (TypeError, ValueError):
        cport = 0
    if not 1024 <= cport <= 65535 or cport in (8006,):
        raise DeployError('the edge controller\'s port is 1024 to 65535')
    ctl_host = _need_host(conn, c.get('host'), 'the edge controller\'s host')
    if row.get('host') and row['host'] != ctl_host:
        raise DeployError(f'the edge controller runs on {row["host"]}: to move it, restore its backup on {ctl_host} first (the edge\'s documentation, '
                          '"Moving the edge controller"), then adopt it there and run this wizard again')
    f = facts(conn, ctl_host)
    bind = str(c.get('bind') or '').strip() or default_bind(f)
    try:
        bind = str(ipaddress.ip_address(bind))
    except ValueError:
        raise DeployError('the address it is published on is an IP address') from None
    public_ok = bool(c.get('public_ok'))
    from .steps_edgectl import public_ways
    why = public_ways(conn, ctl_host, bind)
    if why and not public_ok:
        raise DeployError(f'the edge controller\'s page would be on the internet: {why}. Leave the address empty for its LAN address (or '
                          '127.0.0.1 when it has none, reached from a device of an exit), or say that you want your management page on the internet')
    main = _need_host(conn, c.get('main_host'), 'this controller\'s host') if c.get('main_host') else None
    admin = c.get('admin') or 'auto'
    if admin not in ADMIN_PATHS:
        raise DeployError(f'how this controller reaches it is one of {", ".join(ADMIN_PATHS)}')
    return {'host': ctl_host, 'domain': domain, 'port': cport, 'bind': bind, 'url': f'https://{domain}' + ('' if cport == 443 else f':{cport}'),
            'adopted': False, 'public_ok': public_ok, 'exposed': why, 'main_host': main, 'admin': admin, 'admin_url': None, 'guard': '',
            'first_admin': _check_first_admin(c.get('first_admin'))}


def check_admin_password(pw, again=None) -> None:
    """The first admin's password, as the sign-in service takes it. The errors never hold it."""
    if not isinstance(pw, str) or not ADMIN_PASSWORD[0] <= len(pw) <= ADMIN_PASSWORD[1]:
        raise DeployError(f'the first admin\'s password is {ADMIN_PASSWORD[0]} to {ADMIN_PASSWORD[1]} characters')
    if any(ch in pw for ch in '\r\n\0'):
        raise DeployError('the first admin\'s password is one line: no line breaks')
    if again not in (None, '') and again != pw:
        raise DeployError('the two passwords of the first admin are not the same')


def _check_first_admin(fa) -> dict | None:
    """{name, email} of the first admin of the edge controller's sign-in service, or None when none is asked for. Its password is
    checked here and never kept: stage() puts it in the vault, for the edge-controller step on that host only."""
    if fa in (None, '', {}):
        return None
    if not isinstance(fa, dict):
        raise DeployError('the first admin is {name, email, password}')
    name = str(fa.get('name') or '').strip().lower()
    if not name:
        if fa.get('password'):
            raise DeployError('the first admin needs a name')
        return None
    if not ADMIN_USER.fullmatch(name):
        raise DeployError('the first admin\'s name is lower-case letters, digits, dots, dashes and underscores (up to 64), and starts with a '
                          'letter or a digit')
    email = str(fa.get('email') or '').strip()
    if email and (len(email) > 254 or not ADMIN_EMAIL.fullmatch(email)):
        raise DeployError('the first admin\'s email is an address such as alice@example.org')
    if fa.get('password') not in (None, ''):
        check_admin_password(fa.get('password'), fa.get('password_again'))
    return {'name': name, 'email': email}


def _url(addr: str, port: int) -> str:
    return f'https://{f"[{addr}]" if ":" in addr else addr}' + ('' if port == 443 else f':{port}')


def way_in(f: dict, host: str, bind: str, port: int, public_ok: bool, admin: str, main_host: str | None, main_nets: list[str] | None,
           local_exit: bool) -> dict:
    """How this controller reaches the edge controller on host (its facts f), published on bind: {'path': 'direct'|'edge', 'url', 'error'}.
    direct: at an address of that host (the LAN address it is published on, which main_host's networks main_nets share, or the
    public one a person chose); edge: over the edge network, as a device of the exit on that host. error: why it cannot work, for a
    person (None when it can). Pure: check() raises the error, and candidates() gives the wizard's Placement step the same answer."""
    ip = ipaddress.ip_address(bind)
    if ip.is_unspecified:
        reach = list(f['private']) + (list(f['public']) if public_ok else [])
    elif ip.is_loopback:
        reach = []
    else:
        reach = [bind]
    if main_host and main_host != host and reach:
        mine = [ipaddress.ip_interface(n).network for n in main_nets or []]
        reach = [r for r in reach if ipaddress.ip_address(r).is_global or any(ipaddress.ip_address(r) in n for n in mine)]
    if admin == 'direct' or (admin == 'auto' and reach):
        if not reach:
            return {'path': 'direct', 'url': None,
                    'error': f'this controller has no address to reach the edge controller at: it is published on {bind} on {host}. '
                             'Publish it on an address this controller reaches, or let this controller reach it over the edge network'}
        return {'path': 'direct', 'url': _url(reach[0], port), 'error': None}
    why = None
    if not local_exit:
        why = (f'this controller cannot reach the edge controller at {bind} on {host}, and no exit runs there to reach it through: put an '
               'exit on that host, or publish the page on an address this controller reaches (its LAN address)')
    elif not main_host:
        why = 'say which host this controller runs on: it reaches the edge controller over the edge network, and its tunnel is set up on that host'
    elif main_host == host:
        why = 'this controller runs on the edge controller\'s host: publish the page on that host\'s LAN address'
    return {'path': 'edge', 'url': None, 'error': why}


def _admin_path(conn, ctl: dict, local_exits: list[dict], wg: int) -> None:
    """How this controller reaches the edge controller, into ctl (way_in), and the guard of the page's port when an exit runs there too."""
    from . import netfacts
    f = facts(conn, ctl['host'])
    main = ctl['main_host']
    nets = _private_nets(netfacts.reading(conn, main)) if main and main != ctl['host'] else None
    w = way_in(f, ctl['host'], ctl['bind'], ctl['port'], ctl['public_ok'], ctl['admin'], main, nets, bool(local_exits))
    if w['error']:
        raise DeployError(w['error'])
    if w['path'] == 'direct':
        ctl.update(admin='direct', admin_url=w['url'])
    else:
        ex = local_exits[0]
        if not ex.get('devices_port'):
            ex['devices_port'] = wg + 1
        ctl.update(admin='edge', admin_via=ex['name'])
    if local_exits and not (ctl['exposed'] and ctl['public_ok']):
        from storageforge_edge.composefiles import ui_guard_nets
        nets = ui_guard_nets(ctl['bind'], f['networks'])
        if ctl['main_host'] == ctl['host']:
            nets.append('172.16.0.0/12')          # this controller's own container, on a Docker network of that host
        elif ctl['admin'] == 'direct' and ctl['main_host']:
            nets += [n for n in facts(conn, ctl['main_host'])['private'][:1] if not any(ipaddress.ip_address(n) in ipaddress.ip_network(x) for x in nets)]
        ctl['guard'] = ' '.join(nets)


def check(conn, a: dict) -> dict:
    if not isinstance(a, dict):
        raise DeployError('the answers are an object')
    placement = a.get('placement') or 'exit'
    if placement not in PLACEMENTS:
        raise DeployError(f'the placement is one of {", ".join(PLACEMENTS)}')
    port = network_port(conn)
    ctl = _check_controller(conn, a.get('controller') or {})
    names: dict[str, str] = {}
    exits = []
    for e in a.get('exits') or []:
        via = e.get('via') or {}
        new = via.get('new') if isinstance(via, dict) else None
        if new:
            pve = _need_host(conn, via.get('pve'), 'the Proxmox VE host')
            kind = new.get('kind') or 'lxc'
            if kind not in ('lxc', 'vm'):
                raise DeployError('a new guest is an LXC container (lxc) or a VM (vm)')
            hostname = str(new.get('hostname') or '').lower()
            if not NAME.fullmatch(hostname):
                raise DeployError('the new guest\'s hostname is lower-case letters, digits and -')
            exits.append({'new': {**new, 'kind': kind, 'hostname': hostname}, 'pve': pve})
            continue
        host = _need_host(conn, e.get('host'), 'an exit')
        f = facts(conn, host, port)
        why = _exit_reasons(f, port) if not via else [w for w in _exit_reasons(f, port) if not w.startswith('no public')]
        if why:
            raise DeployError(f'{host} cannot be an exit: {"; ".join(why)}')
        name = node_name(host)
        if name in names:
            raise DeployError(f'{host} and {names[name]} would both be node {name}')
        names[name] = host
        item = {'host': host, 'name': name, 'standby_of': e.get('standby_of') or None, 'needs_docker': not f['docker'],
                'devices_port': int(e['devices_port']) if e.get('devices_port') else None,
                'address': None if via else _chosen(host, f, e.get('address'))}
        if via:
            pve = _need_host(conn, via.get('pve'), 'the Proxmox VE host')
            pf = facts(conn, pve, port)
            if not pf['proxmox']:
                raise DeployError(f'{pve} is not a Proxmox VE host')
            public = _chosen(pve, pf, via.get('public')) or ''
            guest = str(via.get('guest') or (f['private'] or [''])[0])
            if not public or not guest:
                raise DeployError(f'{host} behind {pve}: its public address and the guest\'s address are needed')
            item.update({'pve': pve, 'iface': str(via.get('iface') or 'vmbr0'), 'public': public, 'guest': guest, 'address': public})
        exits.append(item)
    real = [e for e in exits if 'new' not in e]
    used: dict[str, str] = {}
    for e in real:                      # one public address is one exit: DNS hands it out, and a Proxmox VE host forwards it to one guest
        if e.get('address') and e['address'] in used:
            raise DeployError(f'exits {used[e["address"]]} and {e["name"]} would both use {e["address"]}: pick another public address for one of them')
        if e.get('address'):
            used[e['address']] = e['name']
    for e in real:                      # answers saved before several exits: a standby of an exit here
        if e['standby_of'] and e['standby_of'] not in names:
            raise DeployError(f'{e["name"]} is a standby of {e["standby_of"]}, which is not an exit here')
    sites = []
    for s in a.get('sites') or []:
        host = _need_host(conn, s.get('host'), 'a site')
        f = facts(conn, host, port)
        why = _site_reasons(f)
        if why:
            raise DeployError(f'{host} cannot be a site: {"; ".join(why)}')
        name = node_name(host)
        if name in names:
            raise DeployError(f'{host} is named {name}, as {names[name]} is: a host is one node')
        names[name] = host
        allow = [w.strip() for w in (s.get('allow') if isinstance(s.get('allow'), list) else str(s.get('allow') or '').split(',')) if w and w.strip()]
        from storageforge_edge import edgesites
        try:
            allow = edgesites.parse_allowed(' '.join(allow))
        except edgesites.SiteError as exc:
            raise DeployError(f'{host}\'s allow list: {exc}') from None
        sites.append({'host': host, 'name': name, 'allow': allow, 'needs_docker': not f['docker']})
    if not real and not sites and not any('new' in e for e in exits) and not edgeconnection.get(conn):
        raise DeployError('pick at least one exit')
    r = a.get('resource') or None
    if r:
        rname = str(r.get('name') or '').lower()
        if not NAME.fullmatch(rname):
            raise DeployError('the resource\'s name is lower-case letters, digits and -')
        rdomain = str(r.get('domain') or '').lower().rstrip('.')
        if not DOMAIN.fullmatch(rdomain):
            raise DeployError('the resource\'s domain is a name, such as files.example.org')
        rexits = _resource_exits(r, real)
        rsite = r.get('site') or None
        if rsite and rsite not in {s['name'] for s in sites}:
            raise DeployError('the resource\'s site is one of the sites here')
        rule = r.get('rule') or 'none'
        if rule not in ('none', 'public', 'addresses'):
            raise DeployError('the first rule is none, public or addresses')
        if rsite:
            from storageforge_edge import edgesites
            want = edgesites.target_text(*edgesites.parse_target(f'{r.get("address")}:{r.get("port")}')[:2], 'tcp')
            if want not in next(s for s in sites if s['name'] == rsite)['allow']:
                raise DeployError(f'{want} is not on site {rsite}\'s allow list: add it there first')
        r = {'name': rname, 'domain': rdomain, 'exits': rexits, 'site': rsite, 'address': r.get('address') if rsite else None,
             'port': int(r.get('port')) if rsite else None, 'rule': rule, 'sources': ' '.join(r.get('sources') or []) if isinstance(r.get('sources'), list) else str(r.get('sources') or ''),
             'protocol': r.get('protocol') if r.get('protocol') in ('http', 'https') else 'https'}
    if not ctl['adopted'] and not any('new' in e for e in exits):          # a new guest first: the way in is planned with it
        _admin_path(conn, ctl, [e for e in real if e['host'] == ctl['host']], port)
    doms = _check_domains(a.get('domains'), real)
    return {'placement': placement, 'controller': ctl, 'wg_port': port, 'exits': exits, 'sites': sites, 'resource': r, 'domains': doms}


DOMAIN_HOSTINGS = ('exits', 'manual')
EXIT_ROLES = ('active', 'standby', 'drain')


def _chosen(host: str, f: dict, want) -> str | None:
    """The public address an exit on host is reached at: the one picked, which must be one of the host's public IPv4 addresses, or its
    first when none was (answers saved before the choice). None when it has none."""
    pub = list(f.get('public') or [])
    text = str(want or '').strip()
    if not text:
        return pub[0] if pub else None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise DeployError(f'{host}: {text[:64]} is not an IP address') from None
    if ip.version == 6:
        raise DeployError(f'{host}: {ip} is an IPv6 address: an exit is reached at one of its public IPv4 addresses'
                          + (f' ({", ".join(pub)})' if pub else ''))
    if str(ip) not in pub:
        raise DeployError(f'{host} has no public address {ip}: ' + (f'pick one of {", ".join(pub)}' if pub else 'it has no public IPv4 address')
                          + ' (scan it again if its addresses changed)')
    return str(ip)


def _resource_exits(r: dict, real: list[dict]) -> list[dict]:
    """The first resource's exits, [{exit, role}]: as picked (several, each active, standby or drain), or from answers saved before
    several exits (its exit active, and the exit that was a standby of it), or else every exit here, active: the resource is in DNS
    at each healthy one."""
    here = {e['name'] for e in real}
    picked = r.get('exits')
    if isinstance(picked, list):
        out, seen = [], set()
        for x in picked:
            x = x if isinstance(x, dict) else {'exit': x}
            name, role = str(x.get('exit') or ''), x.get('role') or 'active'
            if name not in here:
                raise DeployError(f'the resource\'s exits are exits here: not {name or "(none)"}')
            if role not in EXIT_ROLES:
                raise DeployError(f'an exit\'s role is active, standby or drain, not {role}')
            if name in seen:
                raise DeployError(f'{name} is named twice in the resource\'s exits')
            seen.add(name)
            out.append({'exit': name, 'role': role})
        if not any(x['role'] == 'active' for x in out):
            raise DeployError('the resource needs at least one active exit')
        return out
    if r.get('exit'):
        if r['exit'] not in here:
            raise DeployError('the resource\'s exit is one of the exits here')
        return [{'exit': r['exit'], 'role': 'active'}] + [{'exit': e['name'], 'role': 'standby'} for e in real
                                                          if e['standby_of'] == r['exit'] and e['name'] != r['exit']][:1]
    if not real:
        raise DeployError('the resource\'s exit is one of the exits here')
    return [{'exit': e['name'], 'role': 'standby' if e['standby_of'] else 'active'} for e in real]


def _check_domains(v, real: list[dict]) -> list[dict]:
    """The domains step: [{name, kind, hosting, exits, wildcard}], checked. A provider's domain is added on the edge controller's
    page, where its token is sealed: never here."""
    if v in (None, ''):
        return []
    if not isinstance(v, list) or len(v) > 16:
        raise DeployError('the domains are a list of at most 16')
    names = {e['name'] for e in real}
    out, seen = [], set()
    for d in v:
        if not isinstance(d, dict):
            raise DeployError('a domain is {name, kind, hosting, exits}')
        name = str(d.get('name') or '').lower().strip().rstrip('.')
        if not DOMAIN.fullmatch(name) and not (d.get('kind') == 'internal' and re.fullmatch(r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}', name)):
            raise DeployError(f'{name or "a domain"} is not a domain name, such as example.org')
        if name in seen:
            raise DeployError(f'{name} is there twice')
        if name == 'edge.internal' or name.endswith('.edge.internal'):
            raise DeployError('edge.internal is the remote devices\' own name space')
        seen.add(name)
        kind = d.get('kind') or 'external'
        if kind not in ('external', 'internal'):
            raise DeployError(f'{name}: a domain is external (on the internet) or internal (private networks only)')
        if d.get('hosting') == 'provider' or d.get('secret') or d.get('token'):
            raise DeployError(f'{name}: a domain at a DNS provider is added on the edge controller\'s page, where its token is sealed')
        hosting = 'internal' if kind == 'internal' else (d.get('hosting') or 'manual')
        if kind == 'external' and hosting not in DOMAIN_HOSTINGS:
            raise DeployError(f'{name}: its DNS is on the exits or kept by hand (manual)')
        exits = [str(x) for x in d.get('exits') or []] if hosting == 'exits' else []
        if hosting == 'exits':
            if not exits or len(exits) > 8 or len(set(exits)) != len(exits) or any(x not in names for x in exits):
                raise DeployError(f'{name}: its nameservers are one to eight of the exits here, each once')
            if not all(next(e for e in real if e['name'] == x).get('address') for x in exits):
                raise DeployError(f'{name}: a nameserver needs a public address (its glue)')
        out.append({'name': name, 'kind': kind, 'hosting': hosting, 'exits': exits, 'wildcard': bool(d.get('wildcard'))})
    return out


def domains_text(doms: list[dict]) -> str:
    """The domains as the edge-configure step carries them: name:kind:hosting:exit,exit:wildcard, space-separated."""
    return ' '.join(f'{d["name"]}:{d["kind"]}:{d["hosting"]}:{",".join(d["exits"])}:{"1" if d["wildcard"] else ""}'.rstrip(':') for d in doms)


def nameserver_exits(doms: list[dict]) -> set[str]:
    return {x for d in doms if d['hosting'] == 'exits' for x in d['exits']}


def registrar_ns(d: dict) -> list[tuple[str, str]]:
    """(name, exit) of each nameserver of a domain the exits serve, as the edge controller makes them: ns1.<domain> ... one per exit,
    and with one exit ns2.<domain> on it as well."""
    from storageforge_edge.edgedns import ns_hosts
    return [(n.rstrip('.'), x) for n, x in ns_hosts(d)]


def one_server_text(d: dict) -> str:
    """The warning for a domain whose nameservers are one exit, or ''."""
    if len(d['exits']) != 1:
        return ''
    return (f'ns1.{d["name"]} and ns2.{d["name"]} are both exit {d["exits"][0]}: one server under two names, no redundancy. A second '
            f'exit takes ns2.{d["name"]}: change its glue at the registrar then.')


# ── the tasks ────────────────────────────────────────────────────────
def _task(type_: str, host: str, **params) -> dict:
    return {'type': type_, 'host': host, 'params': {k: ('' if v is None else v) for k, v in params.items()}}


def _docker(host: str) -> dict:
    return _task('runtime-install', host, runtime='docker', source='distro', rootless=False, user='')


def plan_tasks(conn, answers: dict) -> dict:
    """{'tasks', 'followup', 'stage', 'notes', 'answers'} for checked answers. stage is 'guests' when new Proxmox VE guests come first."""
    a = check(conn, answers)
    news = [e for e in a['exits'] if 'new' in e]
    if news:
        tasks = []
        for e in news:
            n = e['new']
            if n['kind'] == 'lxc':
                tasks.append(_task('pve-ct', e['pve'], vmid=n.get('vmid') or '', hostname=n['hostname'], template=n.get('template') or TEMPLATE_CT,
                                   storage=n.get('storage') or 'local-lvm', disk_gb='8', cores='2', memory_mb='1024', bridge=n.get('bridge') or 'vmbr0',
                                   ip=n.get('ip') or 'dhcp', gateway=n.get('gateway') or '', ssh_key=n.get('ssh_key') or '', password_secret='',
                                   unprivileged=False, onboot=True, start=True))
            else:
                tasks.append(_task('pve-vm', e['pve'], vmid=n.get('vmid') or '', name=n['hostname'], source='image', iso='', image='debian13',
                                   storage=n.get('storage') or 'local-lvm', disk_gb='16', cores='2', memory_mb='2048', bridge=n.get('bridge') or 'vmbr0',
                                   ostype='l26', user='debian', ssh_key=n.get('ssh_key') or '', onboot=True, start=True))
        return {'stage': 'guests', 'tasks': tasks, 'followup': [], 'plans': [('Edge: new guest', tasks)], 'answers': a,
                'notes': ['First the new guest: apply this plan, add the guest as a host and scan it, then run the wizard again and pick it as the exit '
                          '(behind its Proxmox VE host). An LXC container that runs Docker is made privileged here, as Docker inside an '
                          'unprivileged container needs nesting the pct step does not set: prefer a VM when that matters.']}
    ctl = a['controller']
    url, wg = ctl['url'], a['wg_port']
    # a controller deployed here has its link: its nodes never get its URL. One adopted from a hand install may have none
    node_url = url if ctl['adopted'] else ''
    from . import __version__
    images = alerts.get_setting(conn, 'edge.images')
    images = images if isinstance(images, dict) else {}
    exit_image = images.get('exit') or EXIT_IMAGE.format(version=__version__)
    site_image = images.get('site') or SITE_IMAGE.format(version=__version__)
    nodes = [{'kind': 'exit', **e} for e in a['exits']] + [{'kind': 'site', **s} for s in a['sites']]
    here = [n for n in nodes if n['host'] == ctl['host'] and not ctl['adopted']]
    local = [n for n in here if n['kind'] == 'exit']
    late = [n for n in here if n['kind'] == 'site']          # a site on the controller's host: in the followup
    others = [n for n in nodes if n not in here]

    ns_exits = nameserver_exits(a['domains'])

    def node_task(n):
        if n['kind'] == 'exit':
            return _task('edge-exit', n['host'], secret=f'edge-token-{n["name"]}', url=node_url, image=exit_image, wg_port=str(wg),
                         devices_port=str(n['devices_port'] or ''), state='present', dns='yes' if n['name'] in ns_exits else 'no')
        return _task('edge-site', n['host'], secret=f'edge-token-{n["name"]}', url=node_url, image=site_image, state='present')

    def enrol_task(n):
        way = {}
        if n['kind'] == 'exit':
            way = {'endpoint': n.get('address') or '', 'controller_endpoint': n.get('guest') or '' if n['host'] == ctl['host'] else ''}
        return _task('edge-enrol', 'edge:controller', node=n['name'], kind=n['kind'], allow=' '.join(n.get('allow') or []),
                     secret=f'edge-token-{n["name"]}', target=n['host'], **way, wait='300')

    def local_word(n):
        # name:kind:endpoint:controller endpoint. An exit beside the controller behind a Proxmox VE host is called at its guest
        # address: the host's forwards match its public interface only, so its public address does not loop back
        return ':'.join([n['name'], n['kind'], n.get('address') or '', n.get('guest') or '']).rstrip(':')

    first_admin = _first_admin_of(conn, ctl, answers)
    tasks = []
    if not ctl['adopted'] and not facts(conn, ctl['host'])['docker']:
        tasks.append(_docker(ctl['host']))
    edge_way = not ctl['adopted'] and ctl.get('admin') == 'edge'
    if not ctl['adopted']:
        tasks.append(_task('edge-controller', ctl['host'], domain=ctl['domain'], bind=ctl['bind'], port=str(ctl['port']),
                           url=ctl.get('admin_url') or url, wg_port=str(wg), nodes=' '.join(local_word(n) for n in local), state='present',
                           public_ok=bool(ctl.get('public_ok')), guard=ctl.get('guard') or '', admin=ctl.get('admin') or 'direct',
                           admin_user=first_admin['name'] if first_admin else '', admin_email=first_admin['email'] if first_admin else '',
                           admin_secret=edgeconnection.ADMIN_SECRET if first_admin else ''))
        tasks += [node_task(n) for n in local]
    first = []
    if edge_way:
        wgset = alerts.get_setting(conn, edgeconnection.WG_SETTING)
        public = wgset.get('public') if isinstance(wgset, dict) and (wgset.get('main_host'), wgset.get('ctl_host')) == (ctl['main_host'], ctl['host']) else ''
        tasks.append(_task('edge-admin-device', ctl['host'], client=edgeconnection.CLIENT, exit=ctl['admin_via'], public=public or '',
                           secret=edgeconnection.WG_PSK_SECRET, wait='300'))
        first, tasks = tasks, []
    seen = set()
    o_exits, o_sites = [n for n in others if n['kind'] == 'exit'], [n for n in others if n['kind'] == 'site']
    tasks += [enrol_task(n) for n in o_exits]
    for n in o_exits:
        if n['host'] not in seen and n.get('needs_docker'):
            tasks.append(_docker(n['host']))
            seen.add(n['host'])
        tasks.append(node_task(n))
    for e in a['exits']:
        if e.get('pve'):
            ports = [str(wg)] + ([str(e['devices_port'])] if e.get('devices_port') else [])
            tasks.append(_task('edge-dnat', e['pve'], state='present', iface=e['iface'], public=e['public'], exit=e['guest'], wg_ports=' '.join(ports),
                               rollback=ROLLBACK, dns='yes' if e.get('name') in ns_exits else 'no'))
    tasks += [enrol_task(n) for n in o_sites]
    for n in o_sites:
        if n['host'] not in seen and n.get('needs_docker'):
            tasks.append(_docker(n['host']))
            seen.add(n['host'])
        tasks.append(node_task(n))
    r = a['resource'] or {}
    endpoints = ' '.join(f'{e["name"]}={e["address"]}' for e in a['exits'] if e.get('address'))
    if endpoints or r or a['domains']:
        tasks.append(_task('edge-configure', 'edge:controller', endpoints=endpoints, domains=domains_text(a['domains']), resource=r.get('name'), domain=r.get('domain'),
                           protocol=r.get('protocol') or 'https', exits=' '.join(f'{x["exit"]}:{x["role"]}' for x in r.get('exits') or []), site=r.get('site'), address=r.get('address'),
                           port=str(r.get('port') or ''), rule=r.get('rule') or 'none', sources=r.get('sources') or '', wait='300'))
    followup = []
    for n in late:
        followup += [enrol_task(n), node_task(n)]
    if r:
        for e in a['exits']:
            if e['name'] in {x['exit'] for x in r.get('exits') or []}:
                followup.append(_task('edge-cert', e['host'], domain=r['domain']))
                followup.append(_task('edge-route', e['host'], name=r['name']))
    plans = []
    if edge_way:
        plans += [('Edge: set up the edge controller', first),
                  ('Edge: this controller\'s tunnel to it', [_task('edge-admin-link', ctl['main_host'], state='present', key=edgeconnection.WG_KEY_SECRET,
                                                                     secret=edgeconnection.WG_PSK_SECRET)])]
    plans += [('Edge: set up', tasks), (FOLLOWUP, followup)]
    plans = [(n, ts) for n, ts in plans if ts]
    notes = [PLACEMENTS[a['placement']]]
    if ctl['adopted']:
        notes.append(f'The edge controller at {url} was installed by hand and adopted: this plan adds and removes nodes, and leaves its own '
                     'container as it is.')
    elif ctl.get('exposed'):
        notes.append(f'The edge controller\'s page is on the internet, as you chose ({ctl["exposed"]}): it is behind the sign-in service, and '
                     'a warning (edge-mgmt-public) stays here and on the edge controller while it is.')
    else:
        notes.append(f'The edge controller\'s page is published on {ctl["bind"]}, port {ctl["port"]}, of {ctl["host"]} only: not on the '
                     'internet. People reach it from that network, or from a device of an exit as edge-admin.edge.internal once the page is '
                     'turned on for devices there.')
    if edge_way:
        notes.append(f'This controller reaches the edge controller over the edge network: its host ({ctl["main_host"]}) becomes a device of exit '
                     f'{ctl["admin_via"]} (udp {next(e["devices_port"] for e in local)} there). Apply the plans in order: the edge controller first, '
                     'then the tunnel on this controller\'s host, then the rest.')
    elif not ctl['adopted']:
        notes.append(f'This controller reaches the edge controller at {ctl["admin_url"]}.')
    if ctl.get('guard'):
        notes.append(f'An exit runs on {ctl["host"]} too: its tcp {ctl["port"]} is refused there to everything but {ctl["guard"]}, the edge '
                     'network and the remote devices.')
    if not ctl['adopted']:
        notes.append('Nothing is forwarded to the edge controller, wherever it runs: it calls out to each exit. Each exit\'s WireGuard port has to '
                     'reach the exit from the controller\'s host, as from the sites.')
    for d in a['domains']:
        if d['hosting'] == 'exits':
            ns = registrar_ns(d)
            glue = ', '.join(f'{n} = {next((e.get("address") for e in a["exits"] if e.get("name") == x), "?")}' for n, x in ns)
            warn = one_server_text(d)
            notes.append(f'{d["name"]}: at its registrar, set its nameservers to ' + ', '.join(n for n, _x in ns)
                         + f' with glue {glue}. The edge controller keeps every record; its page shows them, and the DS records if '
                         'DNSSEC is turned on there.' + (f' {warn}' if warn else ''))
        elif d['hosting'] == 'manual':
            notes.append(f'{d["name"]}: its DNS stays where it is; the edge controller keeps its records and exports them as a zone file.')
        else:
            notes.append(f'{d["name"]}: internal, answered on private networks only (remote devices by their exit, the LAN by the edge controller).')
    if first_admin:
        notes.append(f'Once the edge controller runs, its plan makes {first_admin["name"]} the first admin of its sign-in service (a user of that '
                     'name that is there already is left as it is). The password is in the vault, released to that step on '
                     f'{ctl["host"]} only, and taken out of the vault once the user exists. Then sign in on its page and register a second '
                     f'factor: the one-time code it asks for is read on {ctl["host"]}, with `authelia codes` in the edge controller\'s container '
                     '(Finish setup gives the whole command).')
    elif ctl.get('first_admin') and not ctl['adopted']:
        notes.append(f'{ctl["first_admin"]["name"]} is the first admin of the edge controller\'s sign-in service already: nothing is asked for it.')
    if late:
        notes.append(f'Site {", ".join(n["name"] for n in late)} runs on the edge controller\'s host: it is set up by the second plan, once an exit '
                     'has joined (a site enrols through one).')
    return {'stage': 'deploy', 'tasks': first + tasks, 'followup': followup, 'plans': plans, 'answers': a, 'notes': notes}


CODES_COMMAND = 'docker compose -p sf-edge -f /etc/storageforge-edge/compose.yml exec edge storageforge-edge authelia codes'


def raw_password(answers) -> str | None:
    """The first admin's password as the wizard sent it, or None. Never kept: stage() puts it in the vault."""
    c = answers.get('controller') if isinstance(answers, dict) else None
    fa = c.get('first_admin') if isinstance(c, dict) else None
    pw = fa.get('password') if isinstance(fa, dict) else None
    return pw if isinstance(pw, str) and pw else None


def _first_admin_of(conn, ctl: dict, answers: dict) -> dict | None:
    """The first admin the edge-controller step makes, or None: none was asked for, the controller is adopted, or it is made already
    (its step said so) or the controller runs already and no new password was given (Add hosts, Move). A first admin of a controller
    that does not run yet needs its password, now or in the vault from an earlier save."""
    fa = ctl.get('first_admin')
    if not fa or ctl['adopted']:
        return None
    made = alerts.get_setting(conn, edgeconnection.FIRST_ADMIN_KEY)
    given = raw_password(answers) is not None
    if not given and isinstance(made, dict) and made.get('name') == fa['name']:
        return None
    if given or edgeconnection.has_secret(conn, edgeconnection.ADMIN_SECRET):
        return fa
    if edgeconnection.get(conn):
        return None
    raise DeployError(f'the first admin {fa["name"]} needs a password ({ADMIN_PASSWORD[0]} characters or more)')


def removal_tasks(conn) -> list[dict]:
    """Every node's container and the forwards taken off, the edge controller stopped, the connection forgotten; its backup kept first."""
    last = alerts.get_setting(conn, DEPLOY_KEY)
    a = last if isinstance(last, dict) else {}
    row = edgeconnection.get(conn) or {}
    tasks = [_task('edge-backup', 'edge:controller')] if row else []
    hosts_of = dict(row.get('nodes_hosts') or {})
    kinds = {}
    for e in a.get('exits') or []:
        if e.get('host'):
            hosts_of.setdefault(e['name'], e['host'])
            kinds[e['name']] = 'exit'
    for s in a.get('sites') or []:
        hosts_of.setdefault(s['name'], s['host'])
        kinds[s['name']] = 'site'
    for n in ((edgeconnection.cached(conn) or {}).get('data') or {}).get('nodes') or []:
        kinds.setdefault(n['name'], n.get('kind'))
    url = (a.get('controller') or {}).get('url') or row.get('url') or 'https://edge.invalid:8470'
    from . import __version__
    exit_image, site_image = EXIT_IMAGE.format(version=__version__), SITE_IMAGE.format(version=__version__)
    for name, host in sorted(hosts_of.items()):
        if not host:
            continue
        if kinds.get(name) == 'exit':
            tasks.append(_task('edge-exit', host, secret=f'edge-token-{name}', url=url, image=exit_image, wg_port=str(a.get('wg_port') or ''), devices_port='',
                               state='absent'))
            tasks.append(_task('edge-exit-purge', host, project='sf-edge-exit', confirm='sf-edge-exit'))
        elif kinds.get(name) == 'site':
            tasks.append(_task('edge-site', host, secret=f'edge-token-{name}', url=url, image=site_image, state='absent'))
            tasks.append(_task('edge-site-purge', host, project='sf-edge-site', confirm='sf-edge-site'))
    for e in a.get('exits') or []:
        if e.get('pve'):
            tasks.append(_task('edge-dnat', e['pve'], state='absent', iface=e['iface'], public=e['public'], exit=e['guest'], wg_ports=str(a.get('wg_port') or ''),
                               rollback=ROLLBACK))
    ctl_host = (a.get('controller') or {}).get('host') or row.get('host')
    if ctl_host and row.get('how') != 'adopted':          # an adopted install's container is whoever installed it's to remove
        c = a.get('controller') or {}
        if c.get('admin') == 'edge' and c.get('main_host'):
            tasks.append(_task('edge-admin-link', c['main_host'], state='absent', key=edgeconnection.WG_KEY_SECRET, secret=edgeconnection.WG_PSK_SECRET))
        tasks.append(_task('edge-controller', ctl_host, domain=c.get('domain') or 'edge.invalid', bind=c.get('bind') or '127.0.0.1',
                           port=str(c.get('port') or 8470), url=url, wg_port='', nodes='', state='absent'))
    if row:
        tasks.append(_task('edge-forget', 'edge:controller'))
    return tasks


def stage(conn, answers: dict | None, actor: str, remove: bool = False, db=None) -> dict:
    """The plan(s) saved: {'plan_id', 'followup_id', 'plans', 'stage', 'notes', 'tasks'}, plans in the order they are applied. Nothing
    runs until a person applies them. db: to make this controller's WireGuard key for a way in over the edge network, when it needs one."""
    from . import changes
    if remove:
        tasks = removal_tasks(conn)
        if not tasks:
            raise DeployError('there is nothing of the edge to remove')
        pid = changes.stage(conn, 'Edge: remove', tasks, actor)
        return {'plan_id': pid, 'followup_id': None, 'plans': [{'id': pid, 'name': 'Edge: remove'}], 'stage': 'remove', 'tasks': len(tasks),
                'notes': ['Removes every node\'s container (and, with destructive steps allowed, its keys), the Proxmox VE forwards and the edge '
                          'controller, after one last backup, which stays here.']}
    a = check(conn, answers)
    ctl = a['controller']
    if not ctl['adopted'] and ctl.get('admin') == 'edge':
        if db is None:
            raise DeployError('this controller\'s way in over the edge network needs its vault')
        from .vault import VaultError
        try:
            edgeconnection.ensure_wg(db, conn, ctl['main_host'], ctl['host'])
        except VaultError as exc:
            raise DeployError(f'this controller\'s WireGuard key for its way in could not be made: {exc}') from None
    made = plan_tasks(conn, answers)
    pw = raw_password(answers)
    stored = False
    if pw and made['stage'] == 'deploy' and any(t['type'] == 'edge-controller' and t['params'].get('admin_secret') for t in made['tasks']):
        if db is None:
            raise DeployError('the first admin\'s password goes into the vault, which this needs')
        import time
        from .vault import Vault, VaultError
        try:
            with Vault(db, conn).unlock() as v:
                v.store_credential(edgeconnection.ADMIN_SECRET, 'secret', pw, policy={'hosts': [ctl['host']], 'steps': ['edge-controller']},
                                   made={'origin': 'given', 'created_at': int(time.time())})
            stored = True
        except VaultError as exc:
            raise DeployError(f'the first admin\'s password could not be put in the vault: {exc}') from None
        finally:
            pw = None
    kept = []
    if made['stage'] == 'deploy':
        from . import edgesetup
        kept = edgesetup.kept_marks(conn, made['answers'])        # read before the new answers replace the old
        was = alerts.get_setting(conn, edgeconnection.SETUP_KEY)
        dns_marked = was.get('dns_marked') if 'dns' in kept and isinstance(was, dict) else None
        alerts.set_setting(conn, DEPLOY_KEY, made['answers'], actor)
    plans = [{'id': changes.stage(conn, name, ts, actor), 'name': name} for name, ts in made['plans']]
    if made['stage'] == 'deploy':
        import time
        alerts.set_setting(conn, edgeconnection.SETUP_KEY, {'plans': plans, 'followup': next((p['id'] for p in plans if p['name'] == FOLLOWUP), None),
                                                           'saved_at': int(time.time()), 'saved_by': actor, 'done': kept,
                                                           **({'dns_marked': dns_marked} if dns_marked is not None else {})}, actor)
    return {'plan_id': plans[0]['id'], 'followup_id': plans[-1]['id'] if len(plans) > 1 else None, 'plans': plans, 'stage': made['stage'],
            'tasks': len(made['tasks']), 'notes': made['notes'], 'password_stored': stored}
