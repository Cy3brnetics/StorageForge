"""The network map, cable by cable: how routers, switches, access points and the hosts behind them are joined, from what the devices
themselves report. Reads only what readings already hold; it never talks to a device.

Where a link comes from, most trusted first:
    LLDP, then CDP and MNDP   a device's /ip/neighbor rows. A neighbour is matched to a managed device or host by MAC, then by
                              address, then by name, each only where exactly one fits (a VRRP MAC two routers share matches nothing).
    spanning tree             a bridge port's role: the root port is the way up, and an alternate or backup port is a blocked cable.
    OSPF                      an adjacency crosses tunnels that discovery cannot see. A lost one stays on the map, down.
    the ARP and lease tables  a managed host no discovery heard hangs off the router that sees it, its port not known.
    by hand                   your own nodes (the internet, the ISP modem, a firewall from another vendor), links you draw, links you hide.

A port that hears several neighbours over CDP or MNDP is a broadcast domain, not a cable: the neighbours become one shared-segment node.
Sightings of the same two devices over VLAN, bridge or bond interfaces fold into the cable between them (+N), and over a tunnel are drawn
dotted. What someone arranged (positions, colours, drawn links, hidden links, names given to neighbours) is one shared drawing, kept in
the settings table under STATE_KEY.
"""
from __future__ import annotations

import re
import time

from . import netdevice, netfacts
from .db import Conn

STATE_KEY = 'netmap.state'
NODE_ID = re.compile(r'^(dev|host|ext|own|seg|ospf):[\w.:@-]{1,160}$')
COLOR = re.compile(r'^#[0-9a-fA-F]{6}$')
EXT_SAFE = re.compile(r'[^\w.:@-]')
OWN_KINDS = ('internet', 'modem', 'firewall', 'router', 'switch', 'ap', 'server', 'nas', 'printer', 'camera', 'phone', 'computer', 'other')
TOP_KINDS = ('internet', 'modem', 'firewall', 'router')     # the top of its part of the map, when it is yours or you said so
TREE_KINDS = ('cable', 'logical', 'segment', 'seen', 'hand', 'stp')
MAX_OWN, MAX_HAND, MAX_HIDDEN, MAX_POS = 500, 1000, 1000, 5000
DOWN_AFTER = 3        # reads missed in a row before a device counts as not answering
BLOCKED_ROLES = ('alternate-port', 'backup-port', 'alternate', 'backup')
PHYSICAL = ('ethernet', 'wireless', 'sfp', 'unknown')


class MapError(ValueError):
    pass


# ── the saved drawing ───────────────────────────────────────────────
def _blank() -> dict:
    return {'nodes': [], 'links': [], 'hidden': [], 'positions': {}, 'colors': {}, 'names': {}, 'seq': 0}


def state(conn: Conn) -> dict:
    from .alerts import get_setting
    got = get_setting(conn, STATE_KEY)
    out = _blank()
    if isinstance(got, dict):
        out.update({k: got[k] for k in out if k in got and isinstance(got[k], type(out[k]))})
    return out


def _save(conn: Conn, st: dict, actor: str):
    from .alerts import set_setting
    set_setting(conn, STATE_KEY, st, str(actor)[:60])


def _text(v, limit: int, what: str, required: bool = False) -> str | None:
    s = str(v or '').strip()
    if not s:
        if required:
            raise MapError(f'{what} is needed')
        return None
    if len(s) > limit or any(ord(c) < 32 for c in s):
        raise MapError(f'{what} is at most {limit} characters, on one line')
    return s


def _node_id(v) -> str:
    s = str(v or '')
    if not NODE_ID.fullmatch(s):
        raise MapError('a link joins two things on the map: give each one\'s id')
    return s


def save_layout(conn: Conn, body: dict, actor: str) -> dict:
    """Merges card positions and link colours into what is saved. A null forgets one."""
    st = state(conn)
    for nid, at in (body.get('positions') or {}).items():
        _node_id(nid)
        if at is None:
            st['positions'].pop(nid, None)
            continue
        x, y = (at or {}).get('x'), (at or {}).get('y')
        if not all(isinstance(v, (int, float)) and abs(v) < 1e6 for v in (x, y)):
            raise MapError('a position is {x, y} in numbers')
        st['positions'][nid] = {'x': round(float(x), 1), 'y': round(float(y), 1)}
    for lid, color in (body.get('colors') or {}).items():
        _text(lid, 400, 'a link id', True)
        if color is None:
            st['colors'].pop(lid, None)
        elif not COLOR.fullmatch(str(color)):
            raise MapError('a colour is #rrggbb')
        else:
            st['colors'][lid] = str(color).lower()
    if len(st['positions']) > MAX_POS or len(st['colors']) > MAX_HAND:
        raise MapError('that is more than the map keeps')
    _save(conn, st, actor)
    return {'ok': True, 'positions': len(st['positions']), 'colors': len(st['colors'])}


def reset_layout(conn: Conn, body: dict, actor: str) -> dict:
    """Forgets where the given cards were put (all of them when none are named). Colours stay, as they say what a link is."""
    st = state(conn)
    keys = body.get('keys')
    if keys is None:
        st['positions'] = {}
    else:
        for k in keys if isinstance(keys, list) else []:
            st['positions'].pop(str(k), None)
    _save(conn, st, actor)
    return {'ok': True}


def add_node(conn: Conn, body: dict, actor: str) -> dict:
    st = state(conn)
    if len(st['nodes']) >= MAX_OWN:
        raise MapError(f'the map keeps {MAX_OWN} of your own nodes')
    kind = str(body.get('kind') or '')
    if kind not in OWN_KINDS:
        raise MapError('kind is one of ' + ', '.join(OWN_KINDS))
    st['seq'] += 1
    node = {'id': f'own:{st["seq"]}', 'name': _text(body.get('name'), 64, 'a name', True), 'kind': kind, 'address': _text(body.get('address'), 128, 'an address'),
            'notes': _text(body.get('notes'), 500, 'notes'), 'by': str(actor)[:60], 'at': int(time.time())}
    st['nodes'].append(node)
    _save(conn, st, actor)
    return node


def edit_node(conn: Conn, nid: str, body: dict, actor: str) -> dict:
    st = state(conn)
    node = next((n for n in st['nodes'] if n['id'] == nid), None)
    if not node:
        raise MapError('no node of yours by that id')
    if 'name' in body:
        node['name'] = _text(body.get('name'), 64, 'a name', True)
    if 'kind' in body:
        if body['kind'] not in OWN_KINDS:
            raise MapError('kind is one of ' + ', '.join(OWN_KINDS))
        node['kind'] = body['kind']
    for k, limit in (('address', 128), ('notes', 500)):
        if k in body:
            node[k] = _text(body.get(k), limit, k)
    _save(conn, st, actor)
    return node


def delete_node(conn: Conn, nid: str, actor: str) -> dict:
    st = state(conn)
    before = len(st['nodes'])
    st['nodes'] = [n for n in st['nodes'] if n['id'] != nid]
    if len(st['nodes']) == before:
        raise MapError('no node of yours by that id')
    st['links'] = [x for x in st['links'] if nid not in (x['a'], x['b'])]       # its links go with it
    st['positions'].pop(nid, None)
    _save(conn, st, actor)
    return {'ok': True}


def add_link(conn: Conn, body: dict, actor: str) -> dict:
    st = state(conn)
    if len(st['links']) >= MAX_HAND:
        raise MapError(f'the map keeps {MAX_HAND} links drawn by hand')
    a, b = _node_id(body.get('a')), _node_id(body.get('b'))
    if a == b:
        raise MapError('a link joins two different things')
    st['seq'] += 1
    link = {'id': f'hand:{st["seq"]}', 'a': a, 'b': b, 'a_port': _text(body.get('a_port'), 64, 'a port'), 'b_port': _text(body.get('b_port'), 64, 'a port'),
            'label': _text(body.get('label'), 64, 'a label'), 'a_name': _text(body.get('a_name'), 64, 'a name'), 'b_name': _text(body.get('b_name'), 64, 'a name'),
            'by': str(actor)[:60], 'at': int(time.time())}
    st['links'].append(link)
    _save(conn, st, actor)
    return link


def edit_link(conn: Conn, lid: str, body: dict, actor: str) -> dict:
    st = state(conn)
    link = next((x for x in st['links'] if x['id'] == lid), None)
    if not link:
        raise MapError('no link drawn by hand by that id')
    for k in ('a_port', 'b_port', 'label'):
        if k in body:
            link[k] = _text(body.get(k), 64, k.replace('_', ' '))
    _save(conn, st, actor)
    return link


def delete_link(conn: Conn, lid: str, actor: str) -> dict:
    st = state(conn)
    before = len(st['links'])
    st['links'] = [x for x in st['links'] if x['id'] != lid]
    if len(st['links']) == before:
        raise MapError('no link drawn by hand by that id')
    _save(conn, st, actor)
    return {'ok': True}


def hide_link(conn: Conn, body: dict, actor: str) -> dict:
    st = state(conn)
    key = _text(body.get('key'), 400, 'the link', True)
    if not key.startswith(('cable:', 'logical:', 'tunnel:', 'ospf:', 'seen:', 'seg:', 'stp:')):
        raise MapError('only a discovered link can be hidden: a link drawn by hand is removed')
    if len(st['hidden']) >= MAX_HIDDEN:
        raise MapError(f'the map keeps {MAX_HIDDEN} hidden links')
    if not any(h['key'] == key for h in st['hidden']):
        st['hidden'].append({'key': key, 'label': _text(body.get('label'), 200, 'a label'), 'by': str(actor)[:60], 'at': int(time.time())})
    _save(conn, st, actor)
    return {'ok': True}


def unhide_link(conn: Conn, key: str, actor: str) -> dict:
    st = state(conn)
    st['hidden'] = [h for h in st['hidden'] if h['key'] != key]
    _save(conn, st, actor)
    return {'ok': True}


def name_neighbour(conn: Conn, nid: str, body: dict, actor: str) -> dict:
    """A better name and type for a neighbour discovery found; both empty go back to what discovery says."""
    if not str(nid).startswith(('ext:', 'ospf:')):
        raise MapError('only a neighbour the map found can be named here: a device is named on its own page')
    _node_id(nid)
    st = state(conn)
    name, kind = _text(body.get('name'), 64, 'a name'), body.get('kind') or None
    if kind is not None and kind not in OWN_KINDS:
        raise MapError('kind is one of ' + ', '.join(OWN_KINDS))
    if name is None and kind is None:
        st['names'].pop(nid, None)
    else:
        st['names'][nid] = {'name': name, 'kind': kind}
    _save(conn, st, actor)
    return {'ok': True}


# ── reading the fleet ───────────────────────────────────────────────
def _status(d: dict, now: int, every: int) -> str:
    if d.get('last_error'):
        return 'down'
    if not d.get('last_read_at'):
        return 'unknown'
    return 'up' if now - d['last_read_at'] <= every * DOWN_AFTER else 'stale'


def device_role(d: dict, net: dict, facts: dict) -> str:
    """What a device does, as far as its reading says: a firewall platform, a router (a default route out of the fleet, or routing),
    an access point (radios with clients and nothing routed), else a switch."""
    if d['platform'] in ('pfsense', 'opnsense'):
        return 'firewall'
    if not net and not facts:
        return 'unknown'          # never read: nothing says what it does yet
    ifaces = net.get('interfaces') or []
    wireless = any(i.get('kind') == 'wireless' for i in ifaces)
    routes_out = any(r.get('dst') == 'default' for r in net.get('routes') or [])
    routing = bool((facts.get('routing') or {}).get('ospf') or (facts.get('routing') or {}).get('bgp'))
    serving = bool(facts.get('dhcp_scopes'))
    if serving or routing or (routes_out and d.get('wan')):
        return 'router'
    if wireless:
        return 'ap'
    if d['platform'] == 'openwrt':
        return 'router' if routes_out else 'ap'
    return 'switch' if sum(1 for i in ifaces if i.get('kind') == 'ethernet') >= 3 or any(i.get('kind') == 'bridge' for i in ifaces) else ('router' if routes_out else 'switch')


def _ext_type(n: dict) -> str:
    caps = str(n.get('caps') or '').lower()
    blob = ' '.join(str(n.get(k) or '') for k in ('platform', 'description', 'board')).lower()
    if re.search(r'\b(uap|u6|u7|unifi ap|aironet|c9120|c9130|ap\d|aruba ap|access point|cap ac|wap|cap ax)\b', blob):
        return 'ap'
    if 'router' in caps:
        return 'router'
    if 'wlan' in caps or 'access-point' in caps:
        return 'ap'
    if 'telephone' in caps or 'phone' in caps:
        return 'phone'
    if 'bridge' in caps or 'switch' in caps:
        # a computer running a software bridge (Hyper-V, a Linux bridge) says bridge too
        return 'computer' if re.search(r'\b(linux|windows|hyper-v|ubuntu|debian|proxmox|esxi)\b', blob) else 'switch'
    if re.search(r'\b(linux|windows|macos|freebsd)\b', blob) or 'station' in caps:
        return 'computer'
    if 'mikrotik' in blob or 'routeros' in blob:
        return 'router'
    return 'computer' if not caps and not n.get('name') else 'other'


class _Index:
    """Which node a MAC, address or name is, where exactly one node has it."""
    def __init__(self):
        self.by: dict[str, dict[str, set]] = {'mac': {}, 'ip': {}, 'name': {}}

    def add(self, kind: str, key, nid: str):
        if key:
            self.by[kind].setdefault(str(key).lower(), set()).add(nid)

    def find(self, kind: str, key) -> str | None:
        got = self.by[kind].get(str(key or '').lower()) if key else None
        return next(iter(got)) if got and len(got) == 1 else None


def _pick_port(via: str | None, kinds: dict) -> tuple[str | None, str]:
    """A neighbour's local interface, which RouterOS may give as `ether2,bridge` or `bridge/ether2`: the physical port where there is
    one, and whether what was heard on is a cable, a logical interface (VLAN, bridge, bond) or a tunnel."""
    parts = [p for p in re.split(r'[,/]', str(via or '')) if p]
    if not parts:
        return None, 'cable'
    phys = next((p for p in parts if kinds.get(p) in PHYSICAL or re.match(r'^(ether|sfp|qsfp|combo|wlan|wifi|eth|en|Gi|Te|Fa)', p)), None)
    port = phys or parts[0]
    kind = kinds.get(port)
    if kind in ('wireguard', 'tunnel') or re.match(r'^(wg|gre|eoip|l2tp|ipip|pptp|ovpn|sstp|vxlan|zt|tun|tap)', port):
        return port, 'tunnel'
    if not phys and (kind in ('vlan', 'bridge', 'bond') or re.match(r'^(vlan|br|bridge|bond|lag|Po|Vlan)', port)):
        return port, 'logical'
    return port, 'cable'


def _protos(text) -> set:
    return {p.strip().lower() for p in re.split(r'[,\s]+', str(text or '')) if p.strip()}


def build(conn: Conn) -> dict:
    now = int(time.time())
    every = netdevice.READ_OFTEN if netdevice.traffic.enabled(conn) else netdevice.READ_EVERY
    st = state(conn)
    hidden = {h['key'] for h in st['hidden']}
    nodes: dict[str, dict] = {}
    idx = _Index()
    readings: dict[str, tuple] = {}

    for d in netdevice.list_devices(conn):
        net = netfacts.reading(conn, d['name']) or {}
        facts = netdevice.facts_of(conn, d['name']) or {}
        nid = f'dev:{d["name"]}'
        readings[nid] = (d, net, facts)
        kinds = {i.get('name'): i.get('kind') for i in net.get('interfaces') or []}
        nodes[nid] = {'id': nid, 'kind': 'device', 'type': device_role(d, net, facts), 'name': d['name'], 'address': d['address'], 'platform': d['label'],
                      'model': facts.get('board'), 'version': facts.get('version'), 'latest': facts.get('latest_version'), 'status': _status(d, now, every),
                      'identity': facts.get('identity'), 'cpu': facts.get('cpu'), 'mem': facts.get('mem'), 'uptime': facts.get('uptime'), 'chips': [], '_kinds': kinds}
        idx.add('name', d['name'], nid)
        if facts.get('identity') and str(facts['identity']).lower() != d['name'].lower():
            idx.add('name', facts['identity'], nid)
        idx.add('ip', d['address'], nid)
        for i in net.get('interfaces') or []:
            idx.add('mac', i.get('mac'), nid)
            for a in i.get('addresses') or []:
                idx.add('ip', a.get('ip'), nid)
        for b in (facts.get('stp') or {}).get('bridges') or []:
            idx.add('mac', b.get('mac'), nid)

    devices = set(nodes)
    for name, ip in conn.all('SELECT hostname, ip_address FROM hosts ORDER BY hostname'):
        nid = f'dev:{name}'
        if nid in devices:
            continue
        hid = f'host:{name}'
        net = netfacts.reading(conn, name) or {}
        nodes[hid] = {'id': hid, 'kind': 'host', 'type': 'server', 'name': name, 'address': ip, 'status': 'up' if net.get('read_at') and now - net['read_at'] < 2 * 86400 else 'stale',
                      'chips': [], '_kinds': {i.get('name'): i.get('kind') for i in net.get('interfaces') or []}}
        idx.add('name', name, hid)
        idx.add('ip', ip, hid)
        for i in net.get('interfaces') or []:
            if i.get('kind') in ('loopback', 'bridge', 'vlan', 'wireguard', 'tunnel', 'veth', 'docker') or str(i.get('name') or '').startswith(('veth', 'docker', 'br-', 'virbr', 'cni', 'flannel', 'tailscale', 'wg')):
                continue           # a host's own bridges and containers share MACs with nothing outside it
            idx.add('mac', i.get('mac'), hid)
            for a in i.get('addresses') or []:
                if a.get('scope') != 'link':
                    idx.add('ip', a.get('ip'), hid)

    for n in st['nodes']:
        nodes[n['id']] = {'id': n['id'], 'kind': 'own', 'type': n['kind'], 'name': n['name'], 'address': n.get('address'), 'notes': n.get('notes'), 'status': 'unknown', 'chips': [], 'top': n['kind'] in TOP_KINDS}

    # ── half links: what each device heard on each of its ports ──
    halves: list[dict] = []
    ext: dict[str, dict] = {}
    segments: list[dict] = []
    for nid, (d, net, facts) in readings.items():
        kinds = nodes[nid]['_kinds']
        by_port: dict[str, list] = {}
        for n in facts.get('discovered') or []:
            port, how = _pick_port(n.get('via'), kinds)
            target = idx.find('mac', n.get('mac')) or idx.find('ip', n.get('ip')) or idx.find('name', n.get('name'))
            if target == nid:
                continue
            if not target:
                key = (n.get('name') or n.get('mac') or n.get('ip') or '').lower()
                if not key:
                    continue
                target = 'ext:' + EXT_SAFE.sub('_', key)[:120]
                got = ext.setdefault(target, {'id': target, 'kind': 'external', 'type': _ext_type(n), 'name': n.get('name') or n.get('mac') or n.get('ip'), 'address': n.get('ip'),
                                              'mac': n.get('mac'), 'model': n.get('board') or n.get('platform'), 'version': n.get('version'), 'description': n.get('description'),
                                              'status': 'unknown', 'chips': [], 'seen_by': []})
                got['seen_by'].append(d['name'])
                got['address'] = got['address'] or n.get('ip')
            by_port.setdefault(port or '?', []).append({'a': nid, 'a_port': port, 'b': target, 'b_port': n.get('remote_port'), 'protos': _protos(n.get('protocol')) or {'mndp'}, 'how': how})
        for port, heard in by_port.items():
            lldp = [h for h in heard if 'lldp' in h['protos']]
            rest = [h for h in heard if 'lldp' not in h['protos']]
            if lldp:
                # LLDP is point to point; what CDP or MNDP also heard on a port where LLDP names a switch is behind that switch
                switchy = any(nodes.get(h['b'], ext.get(h['b'], {})).get('type') in ('switch', 'router') for h in lldp)
                halves += lldp + ([] if switchy else [h for h in rest if h['b'] in {x['b'] for x in lldp}])
            elif len({h['b'] for h in rest}) == 1 or heard[0]['how'] != 'cable':
                halves += rest
            else:            # a broadcast domain, not a cable: which of them is plugged in can't be said
                sid = 'seg:' + EXT_SAFE.sub('_', f'{d["name"]}@{port}')[:150]
                members = sorted({h['b'] for h in rest})
                segments.append({'id': sid, 'a': nid, 'a_port': port if port != '?' else None, 'members': members})
    nodes.update(ext)

    for s in segments:
        names = [nodes[m]['name'] for m in s['members'] if m in nodes]
        nodes[s['id']] = {'id': s['id'], 'kind': 'segment', 'type': 'switch', 'name': 'Shared segment', 'address': None, 'status': 'unknown', 'chips': [],
                          'members': names, 'description': f'{len(names)} devices heard on one port, over CDP or MNDP: an unmanaged switch or hub'}
        halves.append({'a': s['a'], 'a_port': s['a_port'], 'b': s['id'], 'b_port': None, 'protos': {'segment'}, 'how': 'segment'})
        for m in s['members']:
            if m.startswith(('dev:', 'host:')):
                halves.append({'a': s['id'], 'a_port': None, 'b': m, 'b_port': None, 'protos': {'segment'}, 'how': 'segment'})

    # ── halves into edges: each cable once, with both ports ──
    edges: list[dict] = []
    pair: dict[tuple, list] = {}

    def add_edge(h: dict, kind: str) -> dict:
        a, b, pa, pb = h['a'], h['b'], h.get('a_port'), h.get('b_port')
        if a > b:
            a, b, pa, pb = b, a, pb, pa
        for e in pair.get((a, b), []):
            if e['kind'] != kind:
                continue
            if (not pa or not e['a_port'] or e['a_port'] == pa) and (not pb or not e['b_port'] or e['b_port'] == pb):
                e['a_port'], e['b_port'] = e['a_port'] or pa, e['b_port'] or pb
                e['protos'] |= h['protos']
                return e
        e = {'a': a, 'b': b, 'a_port': pa, 'b_port': pb, 'kind': kind, 'protos': set(h['protos']), 'status': 'up', 'extra': []}
        pair.setdefault((a, b), []).append(e)
        edges.append(e)
        return e

    for h in sorted(halves, key=lambda h: ('lldp' not in h['protos'], h['how'] != 'cable')):
        add_edge(h, 'segment' if h['how'] == 'segment' else h['how'])

    # sightings over VLANs, bridges, bonds and tunnels fold into the cable between the two, or into one line where there is none
    for key, group in list(pair.items()):
        cables = [e for e in group if e['kind'] == 'cable']
        folds = [e for e in group if e['kind'] in ('logical', 'tunnel')]
        if not folds:
            continue
        keep = cables[0] if cables else next((e for e in folds if e['kind'] == 'tunnel'), folds[0])
        for e in folds:
            if e is keep:
                continue
            keep['extra'].append(' ↔ '.join(p for p in (e['a_port'], e['b_port']) if p) or e['kind'])
            keep['protos'] |= e['protos']
            edges.remove(e)
            group.remove(e)

    # ── spanning tree: roles on each end, blocked cables, and each device's way up ──
    up: dict[str, str] = {}
    for nid, (d, net, facts) in readings.items():
        roles = {p['iface']: p for p in (facts.get('stp') or {}).get('ports') or []}
        for e in edges:
            for end in ('a', 'b'):
                if e[end] == nid and e[f'{end}_port'] in roles:
                    p = roles[e[f'{end}_port']]
                    e[f'{end}_role'] = p['role']
                    if p['role'] in BLOCKED_ROLES or p.get('status') == 'discarding':
                        e['status'] = 'blocked'
                    if p['role'] in ('root-port', 'root') and e['status'] != 'blocked':
                        up.setdefault(nid, e['b' if end == 'a' else 'a'])

    # ── OSPF: adjacencies across tunnels discovery doesn't cross ──
    for nid, (d, net, facts) in readings.items():
        for o in (facts.get('routing') or {}).get('ospf') or []:
            target = idx.find('ip', o.get('address')) or idx.find('ip', o.get('neighbor_id'))
            if target == nid:
                continue
            if not target:
                rid = str(o.get('neighbor_id') or o.get('address') or '')
                if not rid:
                    continue
                target = f'ospf:{rid}'
                nodes.setdefault(target, {'id': target, 'kind': 'external', 'type': 'router', 'name': f'OSPF {rid}', 'address': o.get('address'), 'status': 'unknown', 'chips': ['not managed']})
            a, b = sorted((nid, target))
            if any(e for e in pair.get((a, b), [])):
                continue
            full = str(o.get('state') or '').lower() == 'full'
            e = add_edge({'a': nid, 'a_port': o.get('iface'), 'b': target, 'b_port': None, 'protos': {'ospf'}}, 'ospf')
            if not full:
                e['status'] = 'down'
                e['extra'].append(f'state {o.get("state") or "unknown"}')

    # ── clients: who each device sees, drawn where they connect ──
    wifi_at: dict[str, tuple] = {}
    for nid, (d, net, facts) in readings.items():
        for w in facts.get('wireless_clients') or []:
            if w.get('mac'):
                wifi_at[w['mac']] = (nid, w)
    clients: dict[str, dict] = {}
    for nid, (d, net, facts) in readings.items():
        arp = {n.get('mac'): n for n in net.get('neighbours') or [] if n.get('mac')}
        leases = {x.get('mac'): x for x in facts.get('leases') or [] if x.get('mac')}
        for mac in set(arp) | {m for m, x in leases.items() if str(x.get('state') or 'bound').lower() == 'bound'}:
            managed = idx.find('mac', mac)
            if managed:
                if managed.startswith('host:') and managed != nid:
                    a, b = sorted((nid, managed))
                    if not pair.get((a, b)):
                        add_edge({'a': nid, 'a_port': (arp.get(mac) or {}).get('dev'), 'b': managed, 'b_port': None, 'protos': {'arp'}}, 'seen')
                continue
            if mac in wifi_at:
                continue
            got = clients.setdefault(mac, {'mac': mac, 'at': nid, 'wifi': False})
            got.update({k: v for k, v in (('ip', (leases.get(mac) or arp.get(mac) or {}).get('ip')), ('name', (leases.get(mac) or {}).get('name')), ('iface', (arp.get(mac) or {}).get('dev'))) if v and not got.get(k)})
    for mac, (nid, w) in wifi_at.items():
        if idx.find('mac', mac):
            continue
        clients[mac] = {'mac': mac, 'at': nid, 'wifi': True, 'iface': w.get('iface'), 'ssid': w.get('ssid'), 'signal': w.get('signal')}
    lease_names = {}
    for nid, (d, net, facts) in readings.items():
        for x in facts.get('leases') or []:
            if x.get('mac'):
                lease_names.setdefault(x['mac'], (x.get('name'), x.get('ip')))
    by_node: dict[str, list] = {}
    for c in clients.values():
        name, ip = lease_names.get(c['mac'], (None, None))
        c['name'], c['ip'] = c.get('name') or name, c.get('ip') or ip
        by_node.setdefault(c['at'], []).append(c)
    for nid, cs in by_node.items():
        cs.sort(key=lambda c: (not c['wifi'], str(c.get('name') or c.get('ip') or c['mac'])))
        nodes[nid]['clients'] = {'total': len(cs), 'wifi': sum(1 for c in cs if c['wifi']), 'list': cs[:300]}

    # ── hand-drawn links, then what was hidden ──
    for x in st['links']:
        for end in ('a', 'b'):
            nid = x[end]
            if nid not in nodes:        # a neighbour you linked stays, even once discovery stops seeing it
                nodes[nid] = {'id': nid, 'kind': 'external', 'type': 'other', 'name': x.get(f'{end}_name') or nid.split(':', 1)[1], 'status': 'unknown', 'chips': ['no longer seen by discovery']}
        edges.append({'id': x['id'], 'a': x['a'], 'b': x['b'], 'a_port': x.get('a_port'), 'b_port': x.get('b_port'), 'kind': 'hand', 'protos': {'hand'}, 'status': 'up', 'extra': [], 'label': x.get('label')})
    for e in edges:
        if 'id' not in e:
            e['id'] = f'{"seg" if e["kind"] == "segment" else e["kind"]}:' + '|'.join(sorted((f'{e["a"]}@{e["a_port"] or ""}', f'{e["b"]}@{e["b_port"] or ""}')))
    shown = [e for e in edges if e['id'] not in hidden]
    # a neighbour that only hidden links reached goes with them
    reached = {e['a'] for e in shown} | {e['b'] for e in shown}
    for nid in [n for n in nodes if n.startswith(('ext:', 'seg:', 'ospf:')) and n not in reached and not any(x['a'] == n or x['b'] == n for x in st['links'])]:
        del nodes[nid]

    # names given by hand
    for nid, over in st['names'].items():
        if nid in nodes:
            nodes[nid]['named'] = True
            if over.get('name'):
                nodes[nid]['name'] = over['name']
            if over.get('kind'):
                nodes[nid]['type'] = over['kind']
                nodes[nid]['top'] = over['kind'] in TOP_KINDS

    # ── the top of each part, and everything's way up ──
    for nid, (d, net, facts) in readings.items():
        out = [r for r in net.get('routes') or [] if r.get('dst') == 'default' and (r.get('table') or 'main') == 'main']
        if nodes[nid]['type'] in ('router', 'firewall') and out and not any(idx.find('ip', r.get('via')) for r in out if r.get('via')):
            nodes[nid]['top'] = True
            nodes[nid]['chips'].append('gateway')
    stp = spanning_tree(readings, nodes)
    for nid in stp['roots']:
        if nid in nodes:
            nodes[nid]['chips'].append('stp root')
    adj: dict[str, list] = {}
    for e in shown:
        if e['kind'] in TREE_KINDS and e['status'] != 'blocked':
            adj.setdefault(e['a'], []).append(e['b'])
            adj.setdefault(e['b'], []).append(e['a'])
    parent = {k: v for k, v in up.items() if v in nodes and v in adj.get(k, [])}
    depth: dict[str, int] = {}

    def walk(starts: list[str]):
        queue = [s for s in starts if s not in depth]
        for s in queue:
            depth[s] = 0
            parent.pop(s, None)
        while queue:
            cur = queue.pop(0)
            for nxt in sorted(adj.get(cur, []), key=lambda n: (not n.startswith('dev:'), n)):
                if nxt in depth:
                    continue
                if parent.get(nxt) and parent[nxt] != cur and parent[nxt] not in depth and parent[nxt] in adj:
                    continue           # spanning tree says it goes up elsewhere: wait for that one
                parent[nxt] = parent.get(nxt) if parent.get(nxt) in depth else cur
                depth[nxt] = depth[parent[nxt]] + 1
                queue.append(nxt)
    # what you said is the edge of your network (the internet, the modem) goes above the gateway it feeds, then the gateways,
    # then each part with no top, from its best-connected router
    walk([n for n, v in nodes.items() if v.get('top') and v['kind'] in ('own', 'external')])
    walk([n for n, v in nodes.items() if v.get('top') and n not in depth])
    for nid in sorted((n for n in nodes if n in adj), key=lambda n: (not n.startswith('dev:'), nodes[n].get('type') != 'router', -len(adj.get(n, [])), n)):
        walk([nid])
    for nid, n in nodes.items():
        n.pop('_kinds', None)
        n['depth'] = depth.get(nid)
        n['up'] = parent.get(nid) if nid in depth else None
        n['linked'] = nid in adj or nid in reached

    out_edges = []
    for e in shown:
        e['protos'] = sorted(e['protos'])
        e['color'] = st['colors'].get(e['id'])
        out_edges.append(e)
    return {'nodes': list(nodes.values()), 'edges': out_edges, 'stp': stp, 'hidden': st['hidden'], 'hand': st['links'], 'own': st['nodes'],
            'positions': st['positions'], 'generated_at': now, 'clients': len(clients)}


def _prio(v) -> int | None:
    try:
        s = str(v or '').strip()
        return int(s, 16) if s.lower().startswith('0x') else int(s)
    except ValueError:
        return None


def spanning_tree(readings: dict, nodes: dict) -> dict:
    """Every tree among the bridges read: its root, each bridge's mode, priority and cost, and what is worth saying about it."""
    trees: dict[str, dict] = {}
    off, roots, notes = [], set(), []
    for nid, (d, net, facts) in readings.items():
        for b in (facts.get('stp') or {}).get('bridges') or []:
            row = {'device': d['name'], 'node': nid, 'bridge': b['name'], 'mode': b.get('mode'), 'priority': b.get('priority'), 'root_port': b.get('root_port'),
                   'cost': b.get('root_cost'), 'root': b.get('root')}
            if str(b.get('mode') or '').lower() == 'none':
                off.append(row)
                continue
            key = b.get('root_id') or (f'{d["name"]}/{b["name"]}' if b.get('root') else None)
            if not key:
                continue
            t = trees.setdefault(key, {'root_id': b.get('root_id'), 'root': None, 'bridges': []})
            t['bridges'].append(row)
            if b.get('root'):
                t['root'] = row
                roots.add(nid)
    for t in trees.values():
        t['bridges'].sort(key=lambda r: (not r['root'], _prio(r['priority']) or 0x8000, r['device']))
        if t['root'] and _prio(t['root']['priority']) == 0x8000:
            notes.append({'level': 'warn', 'text': f'{t["root"]["device"]} is spanning-tree root on its default priority (0x8000): it won on lowest MAC address, not by anyone\'s choice'
                          + (', and it is an access point' if nodes.get(t['root']['node'], {}).get('type') == 'ap' else '')})
        if not t['root']:
            notes.append({'level': 'note', 'text': f'the root of tree {t["root_id"] or "?"} is not managed here'})
        for r in t['bridges']:
            if str(r['mode'] or '').lower() == 'stp':
                notes.append({'level': 'note', 'text': f'{r["device"]} {r["bridge"]} runs classic STP: RSTP converges in seconds rather than a minute'})
    if len(trees) > 1:
        notes.append({'level': 'warn', 'text': f'the bridges form {len(trees)} separate trees: if they share one network, a link between them is dropping BPDUs, and neither tree guards the other from a loop'})
    for r in off:
        notes.append({'level': 'warn', 'text': f'{r["device"]} {r["bridge"]} has spanning tree off: one stray cable makes a loop'})
    return {'trees': list(trees.values()), 'off': off, 'roots': sorted(roots), 'notes': notes}
