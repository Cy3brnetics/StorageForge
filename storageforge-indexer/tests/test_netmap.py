"""The network map and dashboard: cables from LLDP on both ends, shared segments, folded VLAN sightings, OSPF that is down, spanning
tree roles, a Linux host found by its MAC, your own nodes, drawn and hidden links, and the dashboard's history and what it says to handle."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import time
import unittest

from storageforge_index import netdash, netdevice, netmap, permissions, routeros, users
from test_security import PW, Base


def iface(name, mac, kind='ether', addr=None, running=True):
    return {'name': name, 'type': kind, 'mac-address': mac, 'running': running, 'disabled': False}, ([{'address': addr, 'interface': name}] if addr else [])


def tables(ifaces, neighbours=(), ospf=(), bridges=(), ports=(), wifi=(), leases=(), arp=(), routes=()):
    rows, addrs = [], []
    for i in ifaces:
        r, a = iface(*i)
        rows.append(r)
        addrs += a
    return {'address': addrs, 'interface': rows, 'route': list(routes), 'filter': [], 'nat': [], 'neighbor': list(neighbours), 'ospf_neighbor': list(ospf), 'bridge': list(bridges),
            'bridge_port': list(ports), 'wifi_reg': list(wifi), 'lease': list(leases), 'arp': list(arp)}


class NetMap(Base):
    def store(self, name, t, extra=None):
        if not any(d['name'] == name for d in netdevice.list_devices(self.conn)):
            netdevice.add(self.conn, {'name': name, 'platform': 'routeros', 'address': (t['address'] or [{'address': '10.9.9.9/24'}])[0]['address'].split('/')[0]}, 'a')
        d = netdevice.get(self.conn, name)
        info = {'version': '7.20', **(extra or {})}
        netdevice.store(self.db, self.conn, d, {'net': routeros.network(t), 'firewall': routeros.firewall(t), 'facts': routeros.facts(t, info), 'os': 'RouterOS 7.20', 'identity': name, 'config': None})

    def lab(self):
        self.store('gw', tables([('ether1', 'aa:00:00:00:00:01', 'ether', '203.0.113.2/30'), ('ether2', 'aa:00:00:00:00:02', 'ether', '10.0.0.1/24'), ('ether5', 'aa:00:00:00:00:05'), ('wg0', None, 'wg', '10.99.0.1/30'),
                                 ('vlan20', 'aa:00:00:00:00:02', 'vlan', '10.0.20.1/24')],
                                neighbours=[{'interface': 'ether2', 'mac-address': 'BB:00:00:00:00:01', 'identity': 'core', 'discovered-by': 'lldp', 'interface-name': 'sfp1'},
                                            {'interface': 'vlan20', 'mac-address': 'BB:00:00:00:00:01', 'identity': 'core', 'discovered-by': 'cdp', 'interface-name': 'vlan20'},
                                            {'interface': 'ether5', 'mac-address': 'CC:00:00:00:00:01', 'identity': 'phone-1', 'discovered-by': 'cdp'},
                                            {'interface': 'ether5', 'mac-address': 'CC:00:00:00:00:02', 'identity': 'phone-2', 'discovered-by': 'mndp'}],
                                ospf=[{'address': '10.99.0.2', 'router-id': '10.255.0.9', 'state': 'ExStart', 'interface': 'wg0'}],
                                leases=[{'address': '10.0.0.50', 'mac-address': 'DD:00:00:00:00:50', 'host-name': 'laptop', 'status': 'bound', 'dynamic': True}],
                                arp=[{'address': '10.0.0.60', 'mac-address': 'EE:00:00:00:00:60', 'interface': 'ether2'}],
                                routes=[{'dst-address': '0.0.0.0/0', 'gateway': '203.0.113.1', 'active': True}]), {'cpu': 12.0, 'mem': 40.0, 'latest_version': '7.21'})
        self.store('core', tables([('sfp1', 'bb:00:00:00:00:01', 'ether', '10.0.0.2/24'), ('ether3', 'bb:00:00:00:00:03'), ('bridge', 'bb:00:00:00:00:01', 'bridge')],
                                  neighbours=[{'interface': 'sfp1,bridge', 'mac-address': 'AA:00:00:00:00:02', 'identity': 'gw', 'discovered-by': 'lldp,mndp', 'interface-name': 'ether2'},
                                              {'interface': 'ether3', 'mac-address': 'AB:CD:00:00:00:03', 'identity': 'unifi-sw', 'discovered-by': 'lldp', 'system-caps-enabled': 'bridge', 'interface-name': 'Port 1'}],
                                  bridges=[{'name': 'bridge', 'protocol-mode': 'rstp', 'priority': '0x8000', 'mac-address': 'BB:00:00:00:00:01'}],
                                  wifi=[{'interface': 'wifi1', 'mac-address': 'DD:00:00:00:00:50', 'ssid': 'home', 'signal': -60}]),
                   {'bridge_status': {'bridge': {'root-bridge': True, 'root-bridge-id': '0x8000.BB:00:00:00:00:01'}},
                    'port_status': [{'interface': 'sfp1', 'bridge': 'bridge', 'role': 'designated-port'}, {'interface': 'ether3', 'bridge': 'bridge', 'role': 'alternate-port', 'status': 'discarding'}]})

    def test_the_lab_becomes_a_map(self):
        self.lab()
        self.conn.execute("UPDATE hosts SET ip_address = '10.0.0.60' WHERE hostname = 'nas'")
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas'")
        self.conn.execute('INSERT INTO host_network (host_id, data_json, updated_at) VALUES (:h, :d, :t)',
                          {'h': hid, 'd': json.dumps({'interfaces': [{'name': 'eth0', 'kind': 'ethernet', 'mac': 'ee:00:00:00:00:60', 'addresses': [{'ip': '10.0.0.60', 'prefix': 24, 'scope': 'global'}]}]}), 't': int(time.time())})
        m = netmap.build(self.conn)
        nodes = {n['id']: n for n in m['nodes']}
        cables = [e for e in m['edges'] if {e['a'], e['b']} == {'dev:gw', 'dev:core'}]
        self.assertEqual(len(cables), 1, 'both ends reporting the same cable draw one line')
        c = cables[0]
        ports = {c['a']: c['a_port'], c['b']: c['b_port']}
        self.assertEqual(ports, {'dev:gw': 'ether2', 'dev:core': 'sfp1'})
        self.assertEqual(c['kind'], 'cable')
        self.assertTrue(c['extra'], 'the VLAN sighting folds into the cable')
        self.assertIn('lldp', c['protos'])
        seg = [n for n in m['nodes'] if n['kind'] == 'segment']
        self.assertEqual(len(seg), 1, 'two phones over CDP/MNDP on one port are a broadcast domain')
        self.assertEqual(sorted(seg[0]['members']), ['phone-1', 'phone-2'])
        ospf = [e for e in m['edges'] if e['kind'] == 'ospf']
        self.assertEqual((len(ospf), ospf[0]['status']), (1, 'down'))
        self.assertIn('ospf:10.255.0.9', nodes)
        blocked = [e for e in m['edges'] if 'ext:unifi-sw' in (e['a'], e['b'])]
        self.assertEqual(blocked[0]['status'], 'blocked', 'an alternate port is a blocked cable')
        self.assertEqual(nodes['ext:unifi-sw']['type'], 'switch')
        self.assertTrue(nodes['dev:gw']['top'])
        self.assertIn('gateway', nodes['dev:gw']['chips'])
        self.assertIn('stp root', nodes['dev:core']['chips'])
        self.assertEqual(nodes['dev:core']['up'], 'dev:gw')
        self.assertEqual(nodes['dev:core']['depth'], 1)
        self.assertTrue(any({e['a'], e['b']} == {'dev:gw', 'host:nas'} and e['kind'] == 'seen' for e in m['edges']), 'a managed host the router sees by MAC hangs off it')
        self.assertEqual(nodes['dev:core']['clients']['wifi'], 1, 'a wireless client is drawn at its access point')
        self.assertNotIn('clients', nodes['dev:gw'], 'and not again at the router that leased it its address')
        notes = ' '.join(n['text'] for n in m['stp']['notes'])
        self.assertIn('default priority', notes)

    def test_the_drawing_is_shared_and_kept(self):
        self.lab()
        own = self.client.post('/api/netmap/nodes', json={'name': 'ISP', 'kind': 'modem', 'address': '203.0.113.1'}).get_json()
        self.assertEqual(own['id'], 'own:1')
        link = self.client.post('/api/netmap/links', json={'a': own['id'], 'b': 'dev:gw', 'b_port': 'ether1', 'label': 'WAN'}).get_json()
        self.assertEqual(link['id'], 'hand:2')
        self.assertEqual(self.client.put('/api/netmap/layout', json={'positions': {'dev:gw': {'x': 10, 'y': 20}}, 'colors': {link['id']: '#ff0000'}}).status_code, 200)
        m = self.client.get('/api/netmap').get_json()
        ids = {n['id']: n for n in m['nodes']}
        self.assertTrue(ids['own:1']['top'], 'a modem of your own is the top of its part')
        self.assertEqual((ids['own:1']['depth'], ids['dev:gw']['depth'], ids['dev:gw']['up']), (0, 1, 'own:1'), 'and the gateway it feeds hangs under it')
        self.assertEqual(m['positions']['dev:gw'], {'x': 10.0, 'y': 20.0})
        self.assertEqual(next(e for e in m['edges'] if e['id'] == 'hand:2')['color'], '#ff0000')
        cable = next(e for e in m['edges'] if {e['a'], e['b']} == {'dev:gw', 'dev:core'})
        self.assertEqual(self.client.post('/api/netmap/hidden', json={'key': cable['id'], 'label': 'gw to core'}).status_code, 200)
        m = self.client.get('/api/netmap').get_json()
        self.assertFalse(any(e['id'] == cable['id'] for e in m['edges']))
        self.assertEqual(m['hidden'][0]['key'], cable['id'])
        self.assertEqual(self.client.delete('/api/netmap/hidden?key=' + cable['id']).status_code, 200)
        self.assertTrue(any(e['id'] == cable['id'] for e in self.client.get('/api/netmap').get_json()['edges']))
        self.assertEqual(self.client.post('/api/netmap/hidden', json={'key': 'hand:2'}).status_code, 400, 'a drawn link is removed, not hidden')
        self.assertEqual(self.client.put('/api/netmap/neighbours/ext:unifi-sw', json={'name': 'Closet switch', 'kind': 'switch'}).status_code, 200)
        self.assertEqual({n['id']: n for n in self.client.get('/api/netmap').get_json()['nodes']}['ext:unifi-sw']['name'], 'Closet switch')
        self.assertEqual(self.client.delete('/api/netmap/nodes/own:1').status_code, 200)
        self.assertFalse(any(e['id'] == 'hand:2' for e in self.client.get('/api/netmap').get_json()['edges']), 'a node\'s links go with it')
        for bad in ({'name': 'x', 'kind': 'nope'}, {'kind': 'modem'}, {'name': 'a\nb', 'kind': 'modem'}):
            self.assertEqual(self.client.post('/api/netmap/nodes', json=bad).status_code, 400, bad)
        self.assertEqual(self.client.post('/api/netmap/links', json={'a': 'dev:gw', 'b': 'evil:1'}).status_code, 400)

    def test_who_may_look_and_who_may_draw(self):
        users.create(self.conn, 'viewer1', PW, 'viewer')
        self.login('viewer1')
        self.assertEqual(self.client.get('/api/netmap').status_code, 200)
        self.assertEqual(self.client.get('/api/netdash').status_code, 200)
        self.assertEqual(self.client.put('/api/netmap/layout', json={'positions': {}}).status_code, 403)
        self.assertEqual(self.client.post('/api/netmap/nodes', json={'name': 'x', 'kind': 'modem'}).status_code, 403)
        for path in ('/api/netmap/nodes/own:3', '/api/netmap/links/hand:4', '/api/netmap/neighbours/ext:x', '/api/netmap/hidden', '/api/netmap/layout/reset'):
            self.assertEqual(permissions.required('POST' if path.endswith('reset') else 'PUT' if 'hidden' not in path else 'POST', path), 'devices.manage', path)

    def test_the_dashboard_says_what_to_handle_and_keeps_history(self):
        self.lab()
        netdevice.add(self.conn, {'name': 'old', 'platform': 'routeros', 'address': '10.0.0.9', 'transport': 'telnet', 'credential': 'x'}, 'a')
        self.conn.execute("UPDATE network_devices SET last_error = 'timed out' WHERE name = 'old'")
        now = int(time.time())
        self.assertTrue(netdash.record(self.conn, now - 600))
        self.assertFalse(netdash.record(self.conn, now - 500), 'one sample per five minutes')
        self.assertTrue(netdash.record(self.conn, now))
        got = self.client.get('/api/netdash?range=1h').get_json()
        s = got['summary']
        self.assertEqual((s['devices'], s['online']), (3, 2))
        self.assertEqual(s['clients'], 1, 'the laptop leased and on Wi-Fi is one client, and what is only in ARP is not counted')
        self.assertEqual(s['wireless'], 1)
        self.assertEqual(s['updates'], 1)
        kinds = [(i['level'], i['kind']) for i in got['insights']]
        self.assertEqual(kinds[0], ('crit', 'unreachable'))
        self.assertIn(('warn', 'transport'), kinds)
        self.assertIn(('note', 'firmware'), kinds)
        self.assertIn(('warn', 'ospf'), kinds)
        self.assertEqual(len(got['series']['points']), 2)
        self.assertEqual(got['devices'][0]['availability'] is None, False)
        self.assertEqual(netdash.availability(self.conn)['devices']['old']['outages'], 1)
        self.assertTrue(any(a['action'] == 'device.add' or a['action'].startswith('device.') for a in got['activity']) or got['activity'] == [])
        self.assertEqual((got['mix'].get('router'), got['mix'].get('switch'), got['mix'].get('unknown')), (1, 1, 1), 'a device never read is not guessed at')

    def test_a_device_off_its_usual_hour_is_flagged(self):
        now = int(time.time())
        for day in range(1, 9):
            at = now - day * 86400
            self.conn.execute('INSERT INTO netdash_samples (at, data_json) VALUES (:t, :d)', {'t': at, 'd': json.dumps({'per': {'ap1': [1, 10 + day % 2, 20 + day % 3]}})})
        self.conn.execute('INSERT INTO netdash_samples (at, data_json) VALUES (:t, :d)', {'t': now - 60, 'd': json.dumps({'per': {'ap1': [1, 90, 21]}})})
        found = netdash.anomalies(self.conn, now)
        self.assertEqual([(a['device'], a['metric']) for a in found], [('ap1', 'cpu')])


class RouterOsStp(unittest.TestCase):
    def test_roles_and_resources(self):
        t = {'bridge': [{'name': 'bridge', 'protocol-mode': 'rstp', 'priority': '0x1000', 'mac-address': 'AA:BB:CC:00:00:01'}, {'name': 'off', 'protocol-mode': 'none', 'disabled': True}],
             'bridge_port': [{'interface': 'ether1', 'bridge': 'bridge', 'role': 'root-port'}]}
        got = routeros.stp(t, {'bridge': {'root-bridge': False, 'root-port': 'ether1'}}, None)
        self.assertEqual([b['name'] for b in got['bridges']], ['bridge'], 'a disabled bridge takes no part')
        self.assertEqual(got['bridges'][0]['root_port'], 'ether1')
        self.assertEqual(got['ports'][0]['role'], 'root-port', 'a print row with a role is read when the monitor could not be')
        r = routeros.resources({'cpu-load': 7, 'free-memory': 268435456, 'total-memory': 1073741824})
        self.assertEqual((r['cpu'], r['mem']), (7.0, 75.0))

    def test_what_a_real_chr_says(self):
        """Output of RouterOS 7.25.1 (the lab CHR, 2026-12-11), trimmed: the priority serializes as a float, a single row as an object, no
        port as null, and the port monitor names neither the bridge nor a discarding status (forwarding says it)."""
        bridges = routeros.parse_table('[{"name":"br-test","mac-address":"DE:11:22:A1:D9:FD","priority":32768.000000,"protocol-mode":"rstp","disabled":false}]')
        status = routeros.parse_table('{"bridge-id":"0x8000.52:54:00:77:03:1E","root-bridge":true,"root-bridge-id":"0x8000.52:54:00:77:03:1E","root-path-cost":0,"root-port":"none"}')
        printed = routeros.parse_table('[{"bridge":"br-test","interface":"sf-stp-probe","edge":"auto"}]')
        monitor = routeros.parse_table('{"interface":"sf-stp-probe","role":"designated-port","status":"in-bridge","forwarding":true,"edge-port":true,'
                                       '"designated-bridge-id":"0x8000.52:54:00:77:03:1E","port-id":128.062500}')
        got = routeros.stp({'bridge': bridges, 'bridge_port': printed}, {'br-test': status[0]}, monitor)
        self.assertEqual(got['bridges'][0]['priority'], '32768')
        self.assertEqual(netmap._prio(got['bridges'][0]['priority']), 0x8000, 'the default priority is found however it is written')
        self.assertTrue(got['bridges'][0]['root'])
        self.assertIsNone(got['bridges'][0]['root_port'], 'a root bridge has no root port, though it says none')
        self.assertEqual(got['bridges'][0]['root_cost'], '0')
        self.assertEqual(got['ports'], [{'iface': 'sf-stp-probe', 'bridge': 'br-test', 'role': 'designated-port', 'status': 'in-bridge',
                                         'designated_bridge': '0x8000.52:54:00:77:03:1E', 'edge': True}])
        blocked = routeros.stp({'bridge': bridges, 'bridge_port': printed}, {}, [{'interface': 'sf-stp-probe', 'role': 'alternate-port', 'status': 'in-bridge', 'forwarding': False}])
        self.assertEqual(blocked['ports'][0]['status'], 'discarding')
        self.assertIsNone(routeros.parse_table('null'), 'a bridge with no ports: the print rows are used')
        r = routeros.resources(routeros.parse_table('{"architecture-name":"x86_64","board-name":"CHR QEMU","cpu-load":0,"free-memory":47517696,"total-memory":268435456}')[0])
        self.assertEqual((r['cpu'], r['mem'], r['arch']), (0.0, 82.3, 'x86_64'))

    def test_collect_reads_the_new_tables_and_survives_their_absence(self):
        asked = []

        def run(cmd):
            asked.append(cmd)
            if 'bridge/monitor' in cmd:
                return '{"root-bridge": true, "root-bridge-id": "0x8000.AA:BB:CC:00:00:01"}'
            if '/interface/bridge/print' in cmd:
                return '[{"name": "bridge", "protocol-mode": "rstp", "priority": "0x8000"}]'
            if 'latest-version' in cmd:
                return '7.21.1\n'
            if 'port/monitor' in cmd:
                return 'bad command name monitor'
            return '[]'
        got = routeros.collect(run)
        self.assertEqual(got['facts']['latest_version'], '7.21.1')
        self.assertTrue(got['facts']['stp']['bridges'][0]['root'])
        self.assertTrue(any('monitor [find name="bridge"]' in a for a in asked))


if __name__ == '__main__':
    unittest.main()
