"""The edge controller's own wizard, for an install with no main controller (the design's "Installing it without StorageForge",
owner's answer 12). It asks what the main controller's wizard asks, but for each host it gives files instead of a plan of steps:

    an exit     setup.sh and compose.yml: the exit and CrowdSec, with the node's one-time token in a file only root reads
    a site      setup.sh and compose.yml: the site connector, with its one-time token, after the site is added with its allow list
    a Proxmox VE host with one public address, in front of an exit in a guest
                nftables.nft: the forwards to the guest (80, 443 and the WireGuard ports, never 22, 8006 or 8470), as the edge-dnat step
                writes them, to load with nft -f, since this controller has no way into the Proxmox host

An exit marked dns is to be a domain's nameserver (edge-dns, the wizard's domains step): its compose file publishes 53 (udp and tcp)
and its Proxmox VE host forwards 53 to it. The domain itself is added on the Domains page once the exit has joined and has its public
address, as a nameserver needs that for its glue.

It is a plan like any other (deploy-kit: made, reviewed as a diff, applied with a fresh second factor, audited). The tokens are made
when it is applied and are in that one answer only (shown_once.kit): never in the plan, its result, or the audit log. The edge network
is made then too if there is none yet, since each exit's compose file publishes its port.

Once this controller is on its edge network (its link has joined: bootstrap.py), every token in a kit enrols over the edge network,
and no file names this controller's URL: the controller calls each exit at its public address (or the address its own host reaches
it at, controller_endpoint, for an exit on the same host or behind the same NAT), and each site joins through an exit that has joined
already. So a kit with sites needs an enrolled exit: the exits' kit first, the sites' once one has joined. Before the link has joined
(a controller with no link), the hosts are given its URL, as before.

The first resource is not part of the kit: a resource's exit has to be enrolled before it can be given one, so it is made on the
Resources page once the exits have joined.

What the files say in prose names no product (white-label); the image, project, environment and table names in them are identifiers.
"""
from __future__ import annotations

import json
import re

from storageforge_index import __version__

from . import bootstrap, composefiles, edgenet, edgesites, tokens

MAX_HOSTS = 32
SHOWN_ONCE = ('Each host\'s files hold its one-time token, good for 24 hours and shown only now. Copy them to the host, run setup.sh there '
              'as root, and delete them once it has joined.')
IPV4 = re.compile(r'(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}')
DEFAULT_IMAGES = {'exit': f'storageforge-edgeexit:{__version__}', 'site': f'storageforge-edgesite:{__version__}'}


class KitError(ValueError):
    pass


def _port(v, what: str) -> int | None:
    if v in (None, ''):
        return None
    if not str(v).isdigit() or not 1024 <= int(v) <= 65535 or int(v) in composefiles.NEVER:
        raise KitError(f'{what} is a port from 1024 to 65535')
    return int(v)


def check(conn, p: dict) -> dict:
    """The answers, checked and kept as the plan's params. Nothing secret is in them."""
    if not isinstance(p, dict):
        raise KitError('the answers are an object')
    url = str(p.get('url') or '').strip()
    network = bootstrap.ready(conn)
    if network is not None:
        url = ''                         # the hosts enrol over the edge network: they are never given the URL
    elif not composefiles.EDGE_URL.fullmatch(url):
        raise KitError('the address the hosts reach this controller at is https://address:port, such as https://edge.example.net:8470 '
                       '(this controller is not on its edge network yet: its link has not joined)')
    images = {**DEFAULT_IMAGES, **{k: str(v).strip() for k, v in (p.get('images') or {}).items() if k in DEFAULT_IMAGES and str(v or '').strip()}}
    for k, v in images.items():
        if not composefiles.IMAGE.fullmatch(v):
            raise KitError(f'the {k} image is not an image name')
    exits, sites, seen = [], [], set()
    for e in p.get('exits') or []:
        name = str((e or {}).get('name') or '')
        try:
            tokens.check_name(name, 'exit')
        except tokens.TokenError as exc:
            raise KitError(str(exc)) from None
        if name in seen:
            raise KitError(f'{name} is named twice')
        seen.add(name)
        if conn.execute('SELECT 1 FROM edge_nodes WHERE name = ?', (name,)).fetchone():
            raise KitError(f'{name} is enrolled already: its host has its files')
        address = str(e.get('address') or '').strip()
        ctl_ep = str(e.get('controller_endpoint') or '').strip()
        for v in (address, ctl_ep):
            if v:
                try:
                    edgenet.parse_endpoint(v)
                except edgenet.NetError as exc:
                    raise KitError(f'{name}: {exc}') from None
        if network is not None and not address:
            raise KitError(f'{name}: its public address is needed: this controller calls the exit there to enrol it')
        standby = str(e.get('standby_of') or '').strip() or None
        rec = {'name': name, 'address': address or None, 'standby_of': standby, 'devices_port': _port(e.get('devices_port'), f'{name}: the devices\' port'),
               'dns': bool(e.get('dns'))}
        if ctl_ep:
            rec['controller_endpoint'] = ctl_ep
        px = e.get('proxmox') or None
        if px:
            iface, public, guest = str(px.get('iface') or '').strip(), str(px.get('public') or '').strip(), str(px.get('guest') or '').strip()
            try:
                composefiles.dnat_ruleset(iface, guest, [51820], public)
            except composefiles.DnatError as exc:
                raise KitError(f'{name}, its Proxmox VE host: {exc}') from None
            rec['proxmox'] = {'iface': iface, 'public': public, 'guest': guest}
        exits.append(rec)
    for e in exits:
        if e['standby_of'] and (e['standby_of'] == e['name'] or e['standby_of'] not in {x['name'] for x in exits}):
            raise KitError(f'{e["name"]} is a standby of an exit in this kit, not of {e["standby_of"]}')
    for s in p.get('sites') or []:
        name = str((s or {}).get('name') or '')
        if name in seen:
            raise KitError(f'{name} is named twice')
        seen.add(name)
        try:
            name, _host, allowed = edgesites.check_add(conn, name, None, s.get('allow') or [])
        except edgesites.SiteError as exc:
            raise KitError(str(exc)) from None
        rec = {'name': name, 'allow': allowed}
        if network is not None:
            via = str(s.get('via') or '').strip() or None
            try:
                rec['via'] = bootstrap.pick_via(network, via)
            except bootstrap.BootstrapError as exc:
                raise KitError(f'{name}: {exc} (a kit with sites comes after one with exits, once an exit has joined)') from None
        sites.append(rec)
    if not exits and not sites:
        raise KitError('name at least one exit or one site')
    if len(exits) + len(sites) > MAX_HOSTS:
        raise KitError(f'at most {MAX_HOSTS} hosts in one kit')
    return {'url': url, 'images': images, 'exits': exits, 'sites': sites}


def plan(conn, p: dict, change) -> tuple[dict, list[dict], str]:
    """(params, changes, summary) for plans.py. change(obj, after) is plans._change."""
    kept = check(conn, p)
    network = edgenet.load(conn)
    changes = []
    for e in kept['exits']:
        after = {'kind': 'exit', 'enrolment token': f'one new, shown once in its host\'s files when this plan is applied, good for {tokens.HOURS} hours',
                 'files': 'setup.sh and compose.yml' + (', and nftables lines for its Proxmox VE host' if e.get('proxmox') else '')}
        if e['standby_of']:
            after['standby of'] = e['standby_of']
        if network is not None and bootstrap.ready(conn):
            after['enrols'] = f'over the edge network: this controller calls it at {e.get("controller_endpoint") or e["address"]}'
        if e.get('dns'):
            after['nameserver'] = 'publishes 53 (udp and tcp) for the domains it serves (Domains, once it has joined)'
        if e.get('proxmox'):
            after['forwards on the Proxmox VE host'] = (f'tcp 80 and 443 and the edge network\'s WireGuard port'
                                                       + (f' and {e["devices_port"]}/udp' if e['devices_port'] else '')
                                                       + (' and 53 (udp and tcp)' if e.get('dns') else '')
                                                       + f' on {e["proxmox"]["iface"]} to {e["proxmox"]["guest"]}; never 22, 8006 or this controller\'s 8470')
        changes.append(change(f'node:{e["name"]}', after))
    for s in kept['sites']:
        changes.append(change(f'site:{s["name"]}', {'host': '(not named)', 'allows': s['allow'] or '(nothing yet)',
                                                    'connector': f'a one-time token in its host\'s files, shown once, good for {tokens.HOURS} hours',
                                                    'targets': 0, **({'enrols': f'over the edge network, through exit {s["via"]}'} if s.get('via') else {})}))
    if network is None:
        changes.append(change('net:edge', {'network': 'made when this plan is applied: each exit\'s compose file publishes its port'}))
    n, m = len(kept['exits']), len(kept['sites'])
    return kept, changes, f'files for {n} exit{"" if n == 1 else "s"} and {m} site{"" if m == 1 else "s"}, each with a one-time token'


def _prose_free(text: str) -> str:
    """The files without their first comment line, which is the main controller's (it names who wrote them)."""
    lines = text.split('\n')
    while lines and lines[0].startswith('#'):
        lines.pop(0)
    return '\n'.join(lines)


def _setup(token: str, compose: str, crowdsec: bool) -> str:
    lines = ['#!/bin/sh', '# Run as root, in an empty folder of its own on this host. It writes the one-time token where only root reads it,',
             '# then starts the containers. Delete this file once the node has joined: the token is used up then.', 'set -eu', 'umask 077',
             "cat > token <<'END'", token, 'END']
    if crowdsec:
        lines += ['[ -s .env ] || printf "STORAGEFORGE_EDGE_CROWDSEC_KEY=%s\\n" "$(od -An -N32 -tx1 /dev/urandom | tr -d \' \\n\')" > .env']
    lines += ["cat > compose.yml <<'END'", compose.rstrip('\n'), 'END', 'docker compose up -d', '']
    return '\n'.join(lines)


def apply(ctl, conn, plan_: dict, actor: str, now: int, shown: dict) -> dict:
    """Inside plans.apply's transaction: the network when there is none, a token per exit, each site with its token, and the files.
    The files go into shown (this answer only); the result keeps what was made, never a token."""
    p = plan_['params']
    network = edgenet.load(conn)
    if network is None:
        network = edgenet.create(conn)
        ctl.audit(conn, actor, 'net-create', 'ok', None, {'range': network['range'], 'port': network['port'], 'iface': network['iface'],
                                                          'plan': plan_['id']})
    port = int(network['port'])
    kit: dict[str, dict[str, str]] = {}
    for e in p['exits']:
        token = bootstrap.make_token(ctl, conn, e['name'], 'exit', actor, now, endpoint=e.get('address') if not p['url'] else None,
                                     ctl_endpoint=e.get('controller_endpoint') if not p['url'] else None)
        ctl.audit(conn, actor, 'token-new', 'ok', e['name'], {'kind': 'exit', 'replace': False, 'plan': plan_['id'], 'kit': True,
                                                              'expires_at': now + tokens.HOURS * 3600})
        over = token.startswith(tokens.PREFIX2)
        compose = _prose_free(composefiles.exit_compose('' if over else p['url'], p['images']['exit'], port, folder='.', devices_port=e.get('devices_port'),
                                                            dns=bool(e.get('dns'))))
        files = {'setup.sh': _setup(token, compose, crowdsec=True), 'compose.yml': compose}
        if over:
            notes = [f'This controller calls exit {e["name"]} at {e.get("controller_endpoint") or e["address"]} to enrol it, over the edge network: '
                     f'its WireGuard port, {port}/udp, has to reach it from this controller\'s host. Nothing reaches this controller from the exit '
                     'but over that tunnel.']
        else:
            notes = [f'Then, on this controller, give exit {e["name"]} its public address (Network: Endpoint) so sites can call it'
                     + (f': {e["address"]}' if e.get('address') else '') + '.']
        if e.get('proxmox'):
            px = e['proxmox']
            udp = [port] + ([e['devices_port']] if e.get('devices_port') else [])
            nft = _prose_free(composefiles.dnat_ruleset(px['iface'], px['guest'], udp, px['public'], dns=bool(e.get('dns'))))
            files['nftables.nft'] = ('# On the Proxmox VE host, as root: nft -f nftables.nft. To keep it across reboots, add the file to\n'
                                     '# /etc/nftables.conf (include it), or load it from a systemd unit after the network is up.\n'
                                     '# The guest\'s default gateway has to be the Proxmox VE host.\n' + nft)
        files['next.txt'] = '\n'.join(notes) + '\n'
        kit[f'exit {e["name"]}'] = files
    for s in p['sites']:
        edgesites.add(conn, s['name'], None, s['allow'], actor, now)
        ctl.audit(conn, actor, 'site-add', 'ok', s['name'], {'host': None, 'allowed': s['allow'], 'plan': plan_['id'], 'kit': True})
        token = bootstrap.make_token(ctl, conn, s['name'], 'site', actor, now, via=s.get('via'))
        ctl.audit(conn, actor, 'token-new', 'ok', s['name'], {'kind': 'site', 'replace': False, 'plan': plan_['id'], 'kit': True,
                                                              'expires_at': now + tokens.HOURS * 3600})
        compose = _prose_free(composefiles.site_compose('' if token.startswith(tokens.PREFIX2) else p['url'], p['images']['site'], './token'))
        kit[f'site {s["name"]}'] = {'setup.sh': _setup(token, compose, crowdsec=False), 'compose.yml': compose}
    shown['kit'] = kit
    return {'exits': [e['name'] for e in p['exits']], 'sites': [s['name'] for s in p['sites']], 'port': port,
            'expires_at': now + tokens.HOURS * 3600, 'files': json.dumps(sorted((h, sorted(f)) for h, f in kit.items()))[:2000]}
