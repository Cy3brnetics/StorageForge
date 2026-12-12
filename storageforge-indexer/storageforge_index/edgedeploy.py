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
    5. in this controller: the first resource and its rule, once the exits have joined

Every token enrols over the edge network (storageforge_edge/bootstrap.py): the controller calls each exit at its public address (or,
for an exit on the controller's own host behind a Proxmox VE host, at its guest address), and each site joins through an exit. No
node is ever given the controller's URL, and nothing forwards to the controller. A controller installed by hand and adopted, with no
link, is the exception: its nodes still enrol and pull at its URL.

A host's script runs once, at its first task, with the secrets its steps name: so every node's host comes after its token. A site on
the edge controller's own host is set up in the second, small plan (followup), as its token can only be made once an exit has joined,
which is after that host's script has run. A certificate and the resource check need the resource to be there, which is after the
exits' own runs: they are in the followup too.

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
    'exit': 'On an exit (the default): the management survives the loss of every site. Its page is published on the exit\'s address '
            'for you, behind the sign-in service; its nodes reach it over the edge network only.',
    'site': 'On a site host: the management stays inside the network it serves. It calls out to the exits over the edge network, so '
            'nothing has to be published or forwarded to it, even behind NAT.',
    'beside': 'Beside this controller: one place to manage everything, and both are lost together with that machine. It calls out to '
              'the exits too: nothing has to be forwarded to it.',
}
PORT_RANGE = (50000, 59999)
ROLLBACK = '10'
TEMPLATE_CT = 'debian-13-standard_13.1-2_amd64.tar.zst'
EXIT_IMAGE = 'storageforge-edgeexit:{version}'
SITE_IMAGE = 'storageforge-edgesite:{version}'


class DeployError(ValueError):
    """Answers that cannot be planned, with why, for a person."""


def node_name(host: str) -> str:
    n = re.sub(r'[^a-z0-9-]+', '-', (host or '').split('.')[0].lower()).strip('-')
    return n[:63] or 'node'


def _host_names(conn) -> list[str]:
    return [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]


def _globals(net: dict | None) -> list[str]:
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
            if ip.is_global and ip.version == 4:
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
    """Every scanned host as an exit, a site and a place for the edge controller: selectable or not, and why."""
    port = network_port(conn)
    exits, sites, ctl, pves = [], [], [], []
    for h in _host_names(conn):
        f = facts(conn, h, port)
        why = _exit_reasons(f, port)
        exits.append({**f, 'ok': not why, 'why': why, 'needs_docker': not f['docker']})
        swhy = _site_reasons(f)
        sites.append({'host': h, 'node': f['node'], 'ok': not swhy, 'why': swhy, 'needs_docker': not f['docker'], 'docker': f['docker'],
                      'private': f['private']})
        ctl.append({'host': h, 'node': f['node'], 'ok': not swhy, 'why': swhy, 'public': f['public'], 'private': f['private']})
        if f['proxmox'] and f['public']:
            pves.append({'host': h, 'public': f['public'], 'guests': f['guests']})
    return {'wg_port': port, 'exits': exits, 'sites': sites, 'controller': ctl, 'proxmox': pves, 'placements': PLACEMENTS,
            'state': current(conn)}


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
    bind = str(c.get('bind') or '0.0.0.0')
    try:
        ipaddress.ip_address(bind)
    except ValueError:
        raise DeployError('the address it is published on is an IP address') from None
    return {'host': ctl_host, 'domain': domain, 'port': cport, 'bind': bind, 'url': f'https://{domain}' + ('' if cport == 443 else f':{cport}'),
            'adopted': False}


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
                'devices_port': int(e['devices_port']) if e.get('devices_port') else None, 'address': (f['public'] or [None])[0]}
        if via:
            pve = _need_host(conn, via.get('pve'), 'the Proxmox VE host')
            pf = facts(conn, pve, port)
            if not pf['proxmox']:
                raise DeployError(f'{pve} is not a Proxmox VE host')
            public = str(via.get('public') or (pf['public'] or [''])[0])
            guest = str(via.get('guest') or (f['private'] or [''])[0])
            if not public or not guest:
                raise DeployError(f'{host} behind {pve}: its public address and the guest\'s address are needed')
            item.update({'pve': pve, 'iface': str(via.get('iface') or 'vmbr0'), 'public': public, 'guest': guest, 'address': public})
        exits.append(item)
    real = [e for e in exits if 'new' not in e]
    for e in real:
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
        rexit = r.get('exit') or (real[0]['name'] if real else None)
        if rexit not in {e['name'] for e in real}:
            raise DeployError('the resource\'s exit is one of the exits here')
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
        standby = next((e['name'] for e in real if e['standby_of'] == rexit), None)
        r = {'name': rname, 'domain': rdomain, 'exit': rexit, 'standby': standby, 'site': rsite, 'address': r.get('address') if rsite else None,
             'port': int(r.get('port')) if rsite else None, 'rule': rule, 'sources': ' '.join(r.get('sources') or []) if isinstance(r.get('sources'), list) else str(r.get('sources') or ''),
             'protocol': r.get('protocol') if r.get('protocol') in ('http', 'https') else 'https'}
    return {'placement': placement, 'controller': ctl, 'wg_port': port, 'exits': exits, 'sites': sites, 'resource': r}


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
        return {'stage': 'guests', 'tasks': tasks, 'followup': [], 'answers': a,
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

    def node_task(n):
        if n['kind'] == 'exit':
            return _task('edge-exit', n['host'], secret=f'edge-token-{n["name"]}', url=node_url, image=exit_image, wg_port=str(wg),
                         devices_port=str(n['devices_port'] or ''), state='present')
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

    tasks = []
    if not ctl['adopted'] and not facts(conn, ctl['host'])['docker']:
        tasks.append(_docker(ctl['host']))
    if not ctl['adopted']:
        tasks.append(_task('edge-controller', ctl['host'], domain=ctl['domain'], bind=ctl['bind'], port=str(ctl['port']), url=url, wg_port=str(wg),
                           nodes=' '.join(local_word(n) for n in local), state='present'))
        tasks += [node_task(n) for n in local]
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
                               rollback=ROLLBACK))
    tasks += [enrol_task(n) for n in o_sites]
    for n in o_sites:
        if n['host'] not in seen and n.get('needs_docker'):
            tasks.append(_docker(n['host']))
            seen.add(n['host'])
        tasks.append(node_task(n))
    r = a['resource'] or {}
    endpoints = ' '.join(f'{e["name"]}={e["address"]}' for e in a['exits'] if e.get('address'))
    if endpoints or r:
        tasks.append(_task('edge-configure', 'edge:controller', endpoints=endpoints, resource=r.get('name'), domain=r.get('domain'),
                           protocol=r.get('protocol') or 'https', exit=r.get('exit'), standby=r.get('standby'), site=r.get('site'), address=r.get('address'),
                           port=str(r.get('port') or ''), rule=r.get('rule') or 'none', sources=r.get('sources') or '', wait='300'))
    followup = []
    for n in late:
        followup += [enrol_task(n), node_task(n)]
    if r:
        for e in a['exits']:
            if e['name'] in (r.get('exit'), r.get('standby')):
                followup.append(_task('edge-cert', e['host'], domain=r['domain']))
                followup.append(_task('edge-route', e['host'], name=r['name']))
    notes = [PLACEMENTS[a['placement']]]
    if ctl['adopted']:
        notes.append(f'The edge controller at {url} was installed by hand and adopted: this plan adds and removes nodes, and leaves its own '
                     'container as it is.')
    elif ctl['bind'] in ('0.0.0.0', '::'):
        notes.append(f'The edge controller\'s page is published on every address of {ctl["host"]}, port {ctl["port"]}, for you; its nodes never '
                     'use it: they enrol and pull over the edge network, which the controller\'s link joins by calling out to each exit.')
    if not ctl['adopted']:
        notes.append('Nothing is forwarded to the edge controller, wherever it runs: it calls out to each exit. Each exit\'s WireGuard port has to '
                     'reach the exit from the controller\'s host, as from the sites.')
    if late:
        notes.append(f'Site {", ".join(n["name"] for n in late)} runs on the edge controller\'s host: it is set up by the second plan, once an exit '
                     'has joined (a site enrols through one).')
    return {'stage': 'deploy', 'tasks': tasks, 'followup': followup, 'answers': a, 'notes': notes}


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
        tasks.append(_task('edge-controller', ctl_host, domain=c.get('domain') or 'edge.invalid', bind=c.get('bind') or '127.0.0.1',
                           port=str(c.get('port') or 8470), url=url, wg_port='', nodes='', state='absent'))
    if row:
        tasks.append(_task('edge-forget', 'edge:controller'))
    return tasks


def stage(conn, answers: dict | None, actor: str, remove: bool = False) -> dict:
    """The plan(s) saved: {'plan_id', 'followup_id', 'stage', 'notes', 'tasks'}. Nothing runs until a person applies them."""
    from . import changes
    if remove:
        tasks = removal_tasks(conn)
        if not tasks:
            raise DeployError('there is nothing of the edge to remove')
        pid = changes.stage(conn, 'Edge: remove', tasks, actor)
        return {'plan_id': pid, 'followup_id': None, 'stage': 'remove', 'tasks': len(tasks),
                'notes': ['Removes every node\'s container (and, with destructive steps allowed, its keys), the Proxmox VE forwards and the edge '
                          'controller, after one last backup, which stays here.']}
    made = plan_tasks(conn, answers)
    if made['stage'] == 'deploy':
        alerts.set_setting(conn, DEPLOY_KEY, made['answers'], actor)
    pid = changes.stage(conn, 'Edge: set up' if made['stage'] == 'deploy' else 'Edge: new guest', made['tasks'], actor)
    fid = changes.stage(conn, 'Edge: the rest, once the exits have joined', made['followup'], actor) if made['followup'] else None
    return {'plan_id': pid, 'followup_id': fid, 'stage': made['stage'], 'tasks': len(made['tasks']), 'notes': made['notes']}
