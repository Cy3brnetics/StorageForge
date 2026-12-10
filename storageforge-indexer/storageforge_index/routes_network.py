"""Web routes: network devices, the one network language, the management planner's fleet view, the opt-in scanner and traffic statistics. Reading a device runs commands on it; only
/api/devices/changes/<id>/apply changes one, and only with a rollback timer already planted on it."""
from __future__ import annotations

import ipaddress
import re

from flask import jsonify, request
from flask_login import current_user, login_required

from . import changes, deploy, exposure, hostkeys, inframeasure, netdash, netdevice, netfacts, netmap, netscan, reach, rostranspiler, secretstore, traffic, workloads
from .vault import Vault


def fleet(conn) -> dict:
    """Everything the management planner starts from: every machine StorageForge knows, and what it can do with each."""
    devices = {d['name']: d for d in netdevice.list_devices(conn)}
    access = {a['host']: a['state'] for a in deploy.access(conn)}
    forwards = netdevice.forwards(conn)
    rows = []
    for name, os_info, ip, last in conn.all('SELECT hostname, os_info, ip_address, last_scanned_at FROM hosts ORDER BY hostname'):
        d = devices.get(name)
        net, infra = netfacts.reading(conn, name), inframeasure.reading(conn, name)
        fw = (infra or {}).get('firewall') or {}
        report = exposure.host_report(net, infra, workloads.containers_of(conn, name), name, forwards)
        exposed = [i for i in report['items'] if i['level'] == 'any']
        rows.append({'name': name, 'kind': 'device' if d else 'host', 'platform': d['platform'] if d else None, 'label': d['label'] if d else 'Linux host', 'os': os_info, 'address': ip,
                     'backends': fw.get('backends') or [], 'firewall_read': bool(fw.get('readable')), 'interfaces': len((net or {}).get('interfaces') or []), 'routes': len((net or {}).get('routes') or []),
                     'rules': len(fw.get('rules') or []), 'nat': len(fw.get('nat') or []), 'exposed': len(exposed), 'read_at': (d or {}).get('last_read_at') or (net or {}).get('read_at'),
                     'deploy': access.get(name), 'encrypted': d['encrypted'] if d else True, 'error': (d or {}).get('last_error'), 'target': rostranspiler_target(d, fw)})
    pending = [c for c in netdevice.changes_of(conn, limit=20) if c['status'] in ('unconfirmed', 'applying', 'rolling-back')]
    for name, d in devices.items():
        if not any(r['name'] == name for r in rows):       # added, never read
            rows.append({'name': name, 'kind': 'device', 'platform': d['platform'], 'label': d['label'], 'os': None, 'address': d['address'], 'backends': [], 'firewall_read': False, 'interfaces': 0, 'routes': 0, 'rules': 0, 'nat': 0, 'exposed': 0,
                         'read_at': None, 'deploy': None, 'encrypted': d['encrypted'], 'error': d['last_error'], 'target': netdevice.PLATFORMS[d['platform']]['target']})
    rows.sort(key=lambda r: (r['kind'] != 'device', r['name']))
    return {'machines': rows, 'pending': pending, 'warnings': netdevice.warnings(conn), 'forwards': forwards, 'scanner': {k: v for k, v in netscan.settings(conn).items() if k in ('enabled', 'nmap')}, 'traffic': traffic.enabled(conn), 'anomalies': traffic.anomalies(conn) if traffic.enabled(conn) else []}


def rostranspiler_target(device: dict | None, fw: dict) -> str:
    """Which emitter suits this machine."""
    if device:
        return netdevice.PLATFORMS[device['platform']]['target']
    for b in ('firewalld', 'ufw', 'nftables', 'iptables'):
        if b in (fw.get('backends') or []):
            return b
    return 'nftables'


# What each plan step can say, statement by statement. A statement with anything else in it is not staged at all: a step that
# dropped dst-address or an address list would open more than the operator read in the preview and the what-if.
FILTER_PLAIN = {'chain', 'action', 'protocol', 'dst-port', 'src-address', 'in-interface', 'comment', 'place-before'}
FILTER_LIST = {'chain', 'action', 'protocol', 'dst-port', 'src-address-list', 'dst-address-list', 'in-interface', 'comment', 'place-before'}
NAT_MODEL = {'chain', 'action', 'protocol', 'dst-port', 'to-addresses', 'to-ports', 'in-interface', 'out-interface', 'src-address', 'dst-address',
             'src-address-list', 'dst-address-list', 'comment'}


def _extra(s, allowed: set) -> str:
    """What the statement says beyond what a step can, as the reason it is left, or '' when nothing."""
    more = sorted(set(s.attrs) - allowed - {'disabled'})
    return f'the plan step has no {", ".join(more)}' if more else ''


def _negated(s) -> str:
    bad = sorted(k for k, v in s.attrs.items() if str(v).startswith('!'))
    return f'the plan step cannot match "not" ({", ".join(bad)})' if bad else ''


def _v4(v: str) -> bool:
    try:
        return ipaddress.ip_network(v, strict=False).version == 4
    except ValueError:
        return False


def _filter_tasks(s) -> tuple[list, str]:
    action = {'accept': 'allow', 'drop': 'deny', 'reject': 'deny'}.get(s.get('action'))
    if not action:
        return [], f'a plan step allows or drops; action {s.get("action")} is not one of those'
    if s['chain'] not in ('input', 'forward'):
        return [], f'a plan step writes chain input or forward, not {s["chain"]}'
    if s.get('place-before') not in (None, '0'):
        return [], 'a plan step goes first or last in its chain: place-before other than 0 is not kept'
    if s.get('protocol') not in (None, 'tcp', 'udp'):
        return [], f'a plan step matches tcp or udp, not {s["protocol"]}'
    why = _negated(s)
    if why:
        return [], why
    ports = s['dst-port'].split(',') if s.get('dst-port') else []
    if s.get('src-address-list') or s.get('dst-address-list'):
        if s.get('src-address-list') and s.get('dst-address-list'):
            return [], 'a drop by address list takes one list, source or destination'
        why = _extra(s, FILTER_LIST)
        if why:
            return [], why
        if action != 'deny':
            return [], 'an address list is staged only in a drop: an accept by list would sit in a chain of its own and let nothing more in'
        if ports and not s.get('protocol'):
            return [], 'a port needs protocol=tcp or protocol=udp'
        name, direction = (s['src-address-list'], 'src') if s.get('src-address-list') else (s['dst-address-list'], 'dst')
        return [{'type': 'fw-list', 'params': {'list_name': name, 'direction': direction, 'hook': s['chain'], 'proto': s.get('protocol', ''), 'port': port,
                                                'iface': s.get('in-interface', ''), 'state': 'present', 'rollback': '10'}} for port in ports or ['']], ''
    why = _extra(s, FILTER_PLAIN)
    if why:
        return [], why
    if not s.get('protocol') or not ports:
        return [], 'fw-rule takes a protocol (tcp or udp) and a port'
    if '-' in s.get('src-address', ''):
        return [], 'fw-rule takes an address or a network, not a range'
    # a step takes one port or range, so a list is several steps
    return [{'type': 'fw-rule', 'params': {'hook': s['chain'], 'action': action, 'proto': s['protocol'], 'port': port, 'source': s.get('src-address', ''),
                                           'iface': s.get('in-interface', ''), 'state': 'present'}} for port in ports], ''


def _nat_tasks(s) -> tuple[list, str]:
    if s.get('action') not in ('dst-nat', 'src-nat') or not s.get('to-addresses'):
        return [], 'fw-nat takes dst-nat or src-nat to an address; masquerade and redirect are not plan steps'
    ch = s.get('chain')
    want = 'dstnat' if s['action'] == 'dst-nat' else 'srcnat'
    if ch != want:
        return [], f'{s["action"]} belongs in chain {want}'
    why = _extra(s, NAT_MODEL) or _negated(s)
    if why:
        return [], why
    if s.get('protocol') not in (None, 'any', 'tcp', 'udp'):
        return [], f'fw-nat matches tcp, udp or every protocol, not {s["protocol"]}'
    proto = '' if s.get('protocol') in (None, 'any') else s['protocol']
    if (s.get('dst-port') or s.get('to-ports')) and not proto:
        return [], 'a port needs protocol=tcp or protocol=udp'
    if '-' in s['to-addresses'] or not _v4(s['to-addresses']):
        return [], 'fw-nat goes to one IPv4 address'
    for k in ('src-address', 'dst-address'):
        if s.get(k) and ('-' in s[k] or not _v4(s[k])):
            return [], f'fw-nat takes an IPv4 address or network in {k}'
    iface = s.get('in-interface') if ch == 'dstnat' else s.get('out-interface')
    other = s.get('out-interface') if ch == 'dstnat' else s.get('in-interface')
    if other:
        return [], f'fw-nat takes {"in-interface" if ch == "dstnat" else "out-interface"} in chain {ch}, not the other one'
    ports = s['dst-port'].split(',') if s.get('dst-port') else ['']
    return [{'type': 'fw-nat', 'params': {'chain': ch, 'action': s['action'], 'proto': proto, 'dport': port, 'to_addr': s['to-addresses'], 'to_port': s.get('to-ports', ''),
                                          'iface': iface or '', 'source': s.get('src-address', ''), 'dst_addr': s.get('dst-address', ''), 'src_list': s.get('src-address-list', ''),
                                          'dst_list': s.get('dst-address-list', ''), 'state': 'present', 'rollback': '10'}} for port in ports], ''


def _mtu(name: str, s) -> list:
    """An MTU on a new interface is a step of its own after the one that makes it."""
    return [{'type': 'net-mtu', 'params': {'iface': name, 'mtu': s['mtu'], 'rollback': '10'}}] if s.get('mtu') else []


def tasks_of(stmts: list) -> tuple[list, list]:
    """What's expressible as the plan steps a Linux host deploys through: firewall rules, NAT rules, address lists, bridges, VLANs,
    bonds, addresses, routes, DHCP clients and WireGuard peers, each with its own checks and rollback. A statement that says more than
    its step can is not staged in part: it goes back in `left`, with the reason, and so does one about an interface left out."""
    tasks, left = [], []
    refused: set = set()                    # interfaces the draft makes that are not staged, so nothing is staged on them either
    ports_of: dict = {}                     # bridge ports go into the bridge's own step
    made = {s.get('name') for s in stmts if s.path == ('interface', 'bridge')}
    for s in stmts:
        if s.path == ('interface', 'bridge', 'port') and s['bridge'] in made and s.get('pvid') in (None, '1'):
            ports_of.setdefault(s['bridge'], []).append(s['interface'])
    for s in stmts:
        got, why = [], ''
        iface = s.get('interface') or s.get('in-interface') or s.get('out-interface')
        if rostranspiler.disabled(s):
            why = 'disabled, so not staged'
        elif iface in refused:
            why = f'{iface} is not staged, so nothing on it is'
        elif s.path == rostranspiler.FILTER:
            got, why = _filter_tasks(s)
        elif s.path == rostranspiler.NAT:
            got, why = _nat_tasks(s)
        elif s.path == rostranspiler.ALIST:
            got = [{'type': 'fw-set', 'params': {'list_name': s['list'], 'address': s['address'], 'state': 'present', 'rollback': '10'}}]
        elif s.path == ('interface', 'bridge'):
            if s.get('vlan-filtering') in ('yes', 'true'):
                why = 'net-bridge makes a bridge without VLAN filtering'
            else:
                got = [{'type': 'net-bridge', 'params': {'name': s['name'], 'ports': ','.join(ports_of.get(s['name'], [])), 'address': '', 'rollback': '10'}}] + _mtu(s['name'], s)
        elif s.path == ('interface', 'bridge', 'port'):
            if s['bridge'] in refused:
                why = f'{s["bridge"]} is not staged, so nothing on it is'
            elif s['bridge'] in made and s.get('pvid') in (None, '1'):
                continue                    # in the bridge's step
            else:
                why = 'a port with a VLAN id other than 1 is not a plan step' if s['bridge'] in made else f'a port goes into the step that makes its bridge, and {s["bridge"]} is not made here'
        elif s.path == ('interface', 'vlan'):
            name = f'{s["interface"]}.{s["vlan-id"]}'
            if s['name'] != name or len(name) > 15:
                why = f'net-vlan names the VLAN {name}: write name={name} to stage it' if len(name) <= 15 else f'net-vlan names the VLAN {name}, which is too long for an interface'
            else:
                got = [{'type': 'net-vlan', 'params': {'parent': s['interface'], 'vlan_id': str(s['vlan-id']), 'address': '', 'rollback': '10'}}] + _mtu(name, s)
        elif s.path == ('interface', 'bonding'):
            got = [{'type': 'net-bond', 'params': {'name': s['name'], 'ports': s['slaves'], 'mode': s.get('mode', 'active-backup'), 'address': '', 'dhcp': False, 'rollback': '10'}}] + _mtu(s['name'], s)
        elif s.path in (('ip', 'address'), ('ipv6', 'address')):
            got = [{'type': 'net-address', 'params': {'iface': s['interface'], 'address': s['address'], 'state': 'present', 'rollback': '10'}}]
        elif s.path in (('ip', 'route'), ('ipv6', 'route')):
            if s.get('routing-table') not in (None, 'main'):
                why = f'net-route writes the main table, not {s["routing-table"]}'
            else:
                got = [{'type': 'net-route', 'params': {'dst': s['dst-address'], 'via': s['gateway'], 'iface': '', 'metric': str(s.get('distance') or ''), 'state': 'present', 'rollback': '10'}}]
        elif s.path == ('ip', 'dhcp-client'):
            if s.get('add-default-route') in ('no', 'false') or s.get('use-peer-dns') in ('no', 'false'):
                why = 'net-dhcp takes the default route and the DNS servers DHCP gives: add-default-route=no and use-peer-dns=no are not plan steps'
            else:
                got = [{'type': 'net-dhcp', 'params': {'iface': s['interface'], 'family': 'ipv4', 'state': 'on', 'rollback': '10'}}]
        elif s.path == ('interface', 'wireguard', 'peers'):
            ep = s.get('endpoint-address', '')
            if ep and s.get('endpoint-port'):
                ep = f'[{ep}]:{s["endpoint-port"]}' if ':' in ep else f'{ep}:{s["endpoint-port"]}'
            keep = str(s.get('persistent-keepalive') or '')
            keep = keep[:-1] if re.fullmatch(r'\d+s', keep) else keep
            # the preshared key by its vault name (preshared-key=vault:<name>): the step's psk, which the apply sends from the vault
            psk = str(s.get('preshared-key') or '')
            psk = psk[len(rostranspiler.VAULT_REF):] if psk.startswith(rostranspiler.VAULT_REF) else ''
            got = [{'type': 'wg-peer', 'params': {'iface': s['interface'], 'pubkey': s['public-key'], 'allowed': s.get('allowed-address', ''), 'state': 'present', 'endpoint': ep, 'keepalive': keep, 'psk': psk}}]
        else:
            why = 'no plan step writes this'
        # a step that would not pass the plan's own checks is not staged: the statement says why
        for t in got:
            try:
                changes.normalize({'name': 'dsl', 'tasks': [{**t, 'host': 'dsl'}]})
            except ValueError as exc:
                why = re.sub(r'^task 1 \(([^)]*)\): ', r'\1: ', str(exc))
                got = []
                break
        if why:
            left.append(f'{s.text()}  ({why})')
            if s.path in (('interface', 'bridge'), ('interface', 'vlan'), ('interface', 'bonding')):
                refused.add(s.get('name'))
            continue
        tasks += got
    return tasks, left


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    @web.errorhandler(netdevice.DeviceError)
    @web.errorhandler(rostranspiler.DslError)
    @web.errorhandler(netscan.ScanRefused)
    def refused(exc):
        return jsonify(error=str(exc)), 400

    # ── the fleet and its devices ───────────────────────────────────
    @web.get('/api/fleet')
    @login_required
    def api_fleet():
        data = fleet(conn())
        if 'security.view' not in current_user.permissions:     # what gets in is for those who may see firewall rules
            data['forwards'] = []
            for m in data['machines']:
                m.pop('exposed', None)
            data['pending'] = [{k: c[k] for k in ('id', 'device', 'status', 'actor', 'rollback_at')} for c in data['pending']]
        return jsonify(data)

    @web.get('/api/devices')
    @login_required
    def api_devices():
        return jsonify(devices=netdevice.list_devices(conn()), platforms={k: v['label'] for k, v in netdevice.PLATFORMS.items()}, warnings=netdevice.warnings(conn()),
                       snmp={'auth': list(netdevice.SNMP_AUTH), 'priv': list(netdevice.SNMP_PRIV)})

    @web.post('/api/devices')
    @login_required
    @password_confirmed
    def api_device_add():
        d = netdevice.add(conn(), json_body(), actor())
        core.audit(conn(), actor(), 'device.add', 'ok', d['name'], {'platform': d['platform'], 'address': d['address'], 'transport': d['transport']})
        return jsonify(d)

    @web.get('/api/devices/credentials')
    @login_required
    def api_device_credentials():
        """Device logins only: plan steps' secrets and API tokens share the vault's table, and are listed and removed under Keys."""
        with Vault(db, conn()).unlock() as v:
            rows = v.list_credentials()
        return jsonify(credentials=[r for r in rows if secretstore.held_as(conn(), r['name']) == 'device'])

    @web.post('/api/devices/credentials')
    @login_required
    @password_confirmed
    def api_device_credential_add():
        """Sealed in the vault. Nothing returns it: not this, not the list. Storing under a device credential's name replaces it,
        which is how its password changes. A name that a plan step's secret or an API token holds is refused, and so is turning a
        device credential into a step's secret by the user name that marks one."""
        body = json_body()
        name, username = str(body.get('name') or ''), body.get('username') or None
        secretstore.free_for(conn(), name, 'device')
        if username == secretstore.USERNAME and secretstore.held_as(conn(), name):
            raise secretstore.SecretError(f'{name} is a device credential, and the user name {username} would make it a secret for plan steps: remove it first, or use another name')
        with Vault(db, conn()).unlock() as v:
            res = v.store_credential(name, username, str(body.get('password') or ''), body.get('enable') or None)
        core.audit(conn(), actor(), 'device.credential', 'ok', None, {'name': res['name']})
        return jsonify(res)

    @web.delete('/api/devices/credentials/<name>')
    @login_required
    @password_confirmed
    def api_device_credential_remove(name):
        """Only a device credential: a plan step's secret or an API token of that name is refused, as storing over one is."""
        secretstore.removable_as(conn(), name, 'device')
        with Vault(db, conn()).unlock() as v:
            n = v.remove_credential(name)
        core.audit(conn(), actor(), 'device.credential.remove', 'ok', None, {'name': name})
        return jsonify(ok=bool(n))

    @web.post('/api/devices/<name>/hostkey')
    @login_required
    @password_confirmed
    def api_device_hostkey(name):
        """What this device's SSH key is, for someone to compare, before a password goes to it. hostkeys.py is the same step a host has."""
        d = netdevice.get(conn(), name)
        body = json_body()
        if body.get('confirm'):
            got = hostkeys.confirm(conn(), d['address'], d['port'], body['confirm'], actor())
            core.audit(conn(), actor(), 'device.hostkey', 'ok', d['name'], {'fingerprint': body['confirm']})
            return jsonify(got)
        return jsonify(keys=hostkeys.offered(d['address'], d['port']))

    @web.get('/api/devices/changes/<int:change_id>')
    @login_required
    def api_device_change(change_id):
        return jsonify(netdevice.change(conn(), change_id))

    @web.post('/api/devices/changes/<int:change_id>/apply')
    @login_required
    @password_confirmed
    def api_device_apply(change_id):
        body = json_body()
        rollback = body.get('rollback', netdevice.DEFAULT_ROLLBACK)
        res = netdevice.apply(db, conn(), change_id, actor(), rollback, body.get('hold') is True)
        core.audit(conn(), actor(), 'device.apply', 'ok' if res.get('ok') else 'failed', netdevice.change(conn(), change_id)['device'], {'change': change_id, 'rollback': rollback, 'status': res.get('status')})
        return jsonify(res), 200 if res.get('ok') else 409

    @web.post('/api/devices/changes/<int:change_id>/confirm')
    @login_required
    @password_confirmed
    def api_device_confirm(change_id):
        res = netdevice.confirm(db, conn(), change_id)
        core.audit(conn(), actor(), 'device.confirm', 'ok', res['device'], {'change': change_id})
        return jsonify(res)

    @web.get('/api/devices/<name>')
    @login_required
    def api_device(name):
        d = netdevice.get(conn(), name)
        secure = 'security.view' in current_user.permissions
        infra = inframeasure.reading(conn(), d['name']) or {}
        facts = netdevice.facts_of(conn(), d['name']) or {}
        history = netdevice.changes_of(conn(), d['name'], 20)
        if not secure:         # a rule is how to get in
            history = [{k: c[k] for k in ('id', 'device', 'status', 'actor', 'created_at', 'applied_at', 'finished_at')} for c in history]
        return jsonify(device=d, network=netfacts.reading(conn(), d['name']), firewall=infra.get('firewall') if secure else None, facts={k: v for k, v in facts.items() if secure or k != 'config'},
                       changes=history, dsl=netdevice.as_dsl(conn(), d['name']) if secure else None)

    @web.delete('/api/devices/<name>')
    @login_required
    @password_confirmed
    def api_device_remove(name):
        res = netdevice.remove(conn(), name)
        core.audit(conn(), actor(), 'device.remove', 'ok', res['name'], {'kex_exception': res['kex_exception']} if res.get('kex_exception') else {})
        core.alerts_wake.set()
        return jsonify(res)

    @web.post('/api/devices/<name>/read')
    @login_required
    def api_device_read(name):
        res = netdevice.read(db, conn(), name, actor())
        core.audit(conn(), actor(), 'device.read', 'ok' if res['ok'] else 'failed', res['device'], {'error': res.get('error')})
        core.alerts_wake.set()
        return jsonify(res), 200 if res['ok'] else 409

    @web.post('/api/devices/<name>/report')
    @login_required
    def api_device_report(name):
        body = json_body()
        res = netdevice.report(db, conn(), name, str(body.get('dsl') or ''), actor())
        core.audit(conn(), actor(), 'device.report', 'ok', res['device'], {'change': res['id']})
        return jsonify(res)

    # ── the network map and dashboard ───────────────────────────────
    @web.errorhandler(netmap.MapError)
    def map_refused(exc):
        return jsonify(error=str(exc)), 400

    @web.get('/api/netdash')
    @login_required
    def api_netdash():
        return jsonify(netdash.dashboard(conn(), str(request.args.get('range') or '6h'), 'security.view' in current_user.permissions))

    @web.get('/api/netmap')
    @login_required
    def api_netmap():
        return jsonify(netmap.build(conn()))

    def _netmap_audit(action, res, detail=None):
        core.audit(conn(), actor(), f'netmap.{action}', 'ok', None, detail or {})
        return jsonify(res)

    @web.put('/api/netmap/layout')
    @login_required
    def api_netmap_layout():
        return jsonify(netmap.save_layout(conn(), json_body(), actor()))         # moving a card is not worth an audit entry each time

    @web.post('/api/netmap/layout/reset')
    @login_required
    def api_netmap_layout_reset():
        return _netmap_audit('layout.reset', netmap.reset_layout(conn(), json_body(), actor()))

    @web.post('/api/netmap/nodes')
    @login_required
    def api_netmap_node_add():
        node = netmap.add_node(conn(), json_body(), actor())
        return _netmap_audit('node.add', node, {'name': node['name'], 'kind': node['kind']})

    @web.put('/api/netmap/nodes/<nid>')
    @login_required
    def api_netmap_node_edit(nid):
        return _netmap_audit('node.edit', netmap.edit_node(conn(), nid, json_body(), actor()), {'node': nid})

    @web.delete('/api/netmap/nodes/<nid>')
    @login_required
    def api_netmap_node_delete(nid):
        return _netmap_audit('node.delete', netmap.delete_node(conn(), nid, actor()), {'node': nid})

    @web.post('/api/netmap/links')
    @login_required
    def api_netmap_link_add():
        link = netmap.add_link(conn(), json_body(), actor())
        return _netmap_audit('link.add', link, {'a': link['a'], 'b': link['b']})

    @web.put('/api/netmap/links/<lid>')
    @login_required
    def api_netmap_link_edit(lid):
        return _netmap_audit('link.edit', netmap.edit_link(conn(), lid, json_body(), actor()), {'link': lid})

    @web.delete('/api/netmap/links/<lid>')
    @login_required
    def api_netmap_link_delete(lid):
        return _netmap_audit('link.delete', netmap.delete_link(conn(), lid, actor()), {'link': lid})

    @web.post('/api/netmap/hidden')
    @login_required
    def api_netmap_hide():
        body = json_body()
        return _netmap_audit('link.hide', netmap.hide_link(conn(), body, actor()), {'key': str(body.get('key') or '')[:200]})

    @web.delete('/api/netmap/hidden')
    @login_required
    def api_netmap_unhide():
        key = str(request.args.get('key') or '')
        return _netmap_audit('link.show', netmap.unhide_link(conn(), key, actor()), {'key': key[:200]})

    @web.put('/api/netmap/neighbours/<nid>')
    @login_required
    def api_netmap_name(nid):
        return _netmap_audit('neighbour.name', netmap.name_neighbour(conn(), nid, json_body(), actor()), {'node': nid})

    # ── the one language ────────────────────────────────────────────
    @web.post('/api/dsl/compile')
    @login_required
    def api_dsl_compile():
        """What it would be on each target asked for. Sends nothing anywhere."""
        body = json_body()
        stmts = rostranspiler.parse(str(body.get('dsl') or ''))
        wanted = body.get('targets') or list(rostranspiler.TARGETS)
        # a short list of known names, each once (SF-60): a long one made the same text compile again and again, and the cost was checked only after
        if not isinstance(wanted, list) or len(wanted) > len(rostranspiler.TARGETS) or len(set(map(str, wanted))) != len(wanted) \
                or any(not isinstance(t, str) or t not in rostranspiler.TARGETS for t in wanted):
            raise rostranspiler.DslError('targets: a list of at most ' + str(len(rostranspiler.TARGETS)) + ' different names, from ' + ', '.join(rostranspiler.TARGETS))
        out ={t: rostranspiler.emit(stmts, t) for t in wanted}
        for got in out.values():         # a private key stays out of what's shown
            got['text'] = rostranspiler.redact_text(got['text'], stmts)
            got['files'] = {n: rostranspiler.redact_text(v, stmts) for n, v in got['files'].items()}
        return jsonify(statements=[s.text() for s in stmts], targets=out)

    @web.get('/api/dsl/of')
    @login_required
    def api_dsl_of():
        """What a host or device runs, in the one syntax."""
        return jsonify(host=request.args.get('host'), dsl=netdevice.as_dsl(conn(), str(request.args.get('host') or '')))

    @web.post('/api/dsl/whatif')
    @login_required
    def api_dsl_whatif():
        """A reach question before and after these rules go on this machine. Reads the index only."""
        body = json_body()
        host, a, b, port = str(body.get('host') or ''), body.get('from'), body.get('to'), body.get('port')
        if not a or not b or not isinstance(port, int) or not 0 < port < 65536:
            raise ValueError('asks for host, from, to and a port')
        stmts = rostranspiler.parse(str(body.get('dsl') or ''))
        proto = 'udp' if body.get('proto') == 'udp' else 'tcp'
        fleet_now = reach.load(conn())
        before = reach.query(fleet_now, a, b, port, proto)
        notes = []
        if host in fleet_now.hosts and (fleet_now.hosts[host].get('infra') or {}).get('firewall'):
            fw = fleet_now.hosts[host]['infra']['firewall']
            notes = rostranspiler.shadowed_notes(fw['rules'], stmts)
            # RouterOS appends unless place-before is given, so a rule below a chain's final drop means nothing: the operator sees the same order the device would have
            chains = fw.get('chains') or [{'backend': 'dsl', 'table': 'filter', 'name': h, 'hook': h, 'prio': 0, 'policy': 'accept', 'family': None} for h in ('input', 'forward', 'output')]     # a host with no firewall has no chains yet
            fw = {**fw, 'chains': chains, 'backends': fw.get('backends') or ['dsl']}
            add = rostranspiler.lay_on(fw, stmts)       # on the chains this machine walks, as a device change's what-if lays them
            notes += [f'a rule for chain {h} has no chain to land in on {host}, so it is left out' for h in sorted({r.get("chain") for r in add['unplaced']})]
            fleet_now.hosts[host]['infra']['firewall'] = {**fw, 'rules': sorted(fw['rules'] + add['rules'], key=lambda r: r.get('order') or 0), 'nat': fw['nat'] + add['nat']}
        after = reach.query(fleet_now, a, b, port, proto)
        return jsonify(before=before, after=after, changed=before['verdict'] != after['verdict'], notes=notes)

    @web.post('/api/dsl/stage')
    @login_required
    def api_dsl_stage():
        """A Linux host's firewall rules, as steps in Changes, where they get a report and a signed deploy like any other."""
        body = json_body()
        host = body.get('host')
        known = conn().scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': str(host or '')})
        if not known or netdevice.is_device(conn(), known):
            raise ValueError('that is not a scanned Linux host: a device takes a report, from its own page')
        tasks, left = tasks_of(rostranspiler.parse(str(body.get('dsl') or '')))
        if not tasks:
            return jsonify(ok=False, tasks=0, left=left, message='nothing here is something a plan step writes: each line says why')
        for t in tasks:
            t['host'] = known
        name = f'Network: {known}'[:80]
        plan_id = changes.stage(conn(), name, tasks, actor(), on_clash='append')
        core.audit(conn(), actor(), 'dsl.stage', 'ok', known, {'plan': plan_id, 'steps': len(tasks)})
        return jsonify(ok=True, plan_id=plan_id, tasks=len(tasks), left=left, check=changes.check(conn(), changes.get_plan(conn(), plan_id)))

    @web.post('/api/dsl/wg-psk')
    @login_required
    @password_confirmed
    def api_dsl_wg_psk():
        """A preshared key for a WireGuard peer that WinBox stages on a device or a Linux host: made in the vault, released only to that
        machine's wg-peer use, and named in the draft as preshared-key=vault:<name>. The key is in this answer, once, for the peer."""
        from . import tbadapters
        body = json_body()
        machine, iface, pubkey = str(body.get('machine') or ''), str(body.get('iface') or ''), str(body.get('pubkey') or '')
        name = (conn().scalar('SELECT name FROM network_devices WHERE lower(name) = lower(:h)', {'h': machine})
                or conn().scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': machine}))
        if not name:
            raise ValueError('that is not a device or a scanned host')
        if not rostranspiler.NAME.fullmatch(iface) or not rostranspiler.WGKEY.fullmatch(pubkey):
            raise ValueError('give the WireGuard interface and the peer\'s public key')
        psk, _old = tbadapters._make_peer_psk(conn(), name, {'iface': iface, 'pubkey': pubkey}, lambda: Vault(db, conn()).unlock())
        core.audit(conn(), actor(), 'dsl.wg-psk', 'ok', name, {'secret': psk['name'], 'iface': iface})
        resp = jsonify(name=psk['name'], ref=rostranspiler.VAULT_REF + psk['name'], line=psk['line'])
        psk = None
        resp.headers['Cache-Control'] = 'no-store'          # the key is in this answer and in no other
        return resp, 201

    # ── the scanner, which is off until someone turns it on ─────────
    @web.get('/api/netscan')
    @login_required
    def api_netscan():
        return jsonify(settings=netscan.settings(conn()), scans=netscan.scans(conn()), results=netscan.results(conn(), request.args.get('scan', type=int)))

    @web.post('/api/netscan/settings')
    @login_required
    @password_confirmed
    def api_netscan_settings():
        res = netscan.save_settings(conn(), json_body(), actor())
        core.audit(conn(), actor(), 'netscan.settings', 'ok', None, {'enabled': res['enabled'], 'ranges': res['ranges']})
        core.alerts_wake.set()
        return jsonify(res)

    @web.post('/api/netscan/run')
    @login_required
    def api_netscan_run():
        res = netscan.run(db, conn(), json_body().get('target'), actor())
        core.audit(conn(), actor(), 'netscan.run', 'ok', None, {'targets': res['targets'], 'scan': res['scan_id']})
        core.alerts_wake.set()
        return jsonify(res)

    @web.get('/api/netscan/graph')
    @login_required
    def api_netscan_graph():
        return jsonify(netscan.graph(conn(), request.args.get('scan', type=int)))

    # ── traffic ─────────────────────────────────────────────────────
    @web.get('/api/traffic')
    @login_required
    def api_traffic():
        return jsonify(enabled=traffic.enabled(conn()), interfaces=traffic.stats(conn(), request.args.get('host') or None), anomalies=traffic.anomalies(conn()))

    @web.post('/api/traffic/settings')
    @login_required
    @password_confirmed
    def api_traffic_settings():
        res = traffic.set_enabled(conn(), json_body().get('enabled') is True, actor())
        core.audit(conn(), actor(), 'traffic.settings', 'ok', None, res)
        return jsonify(res)
