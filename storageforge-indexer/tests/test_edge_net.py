"""The edge network, sfedge (phase 2 of the SF Edge design): its own range, port and interface name; who peers with whom (a site
trusts only its exits' /32, an exit only its resources' sites'); a preshared key on every pair, sealed to both ends with X25519 +
ML-KEM-1024 and never kept in the clear; the node setting its interface up from a bundle and putting the old one back when a step
fails; and the same, for real, with the kernel's WireGuard in a network namespace of the test's own."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from storageforge_edge import edgenet, inventory, keys, plans, resourceexits, seal, store
from storageforge_edge import node as edgenode
from storageforge_index import sfnet

from edgefake import Edge

ROOT = Path(__file__).resolve().parent.parent
ALL = frozenset({'view', 'audit', 'change', 'settings'})


class FakeIp:
    """ip and wg as a node runs them, without a kernel: interfaces are kept in a dict, every command is written down, and the
    file wg setconf is given is read when it is given (it is removed right after). fail: words that make the next command naming one
    fail, once. Anything but ip and wg (a bundle's check or reload) really runs."""

    def __init__(self):
        self.links, self.calls, self.confs, self.fail = {}, [], [], set()

    def __call__(self, argv, cwd, env):
        if argv[0] == 'storageforge-edge-site':
            self.calls.append(list(argv))
            return 0, 'stand-in'
        if argv[0] not in ('ip', 'wg'):
            return edgenode.run_command(argv, cwd, env)
        self.calls.append(list(argv))
        hit = self.fail & set(argv)
        if hit:
            self.fail -= hit
            return 2, f'{argv[0]}: refused'
        if argv[:3] == ['ip', 'link', 'show']:
            return (0, '') if argv[-1] in self.links else (1, 'does not exist')
        if argv[:3] == ['ip', 'link', 'add']:
            self.links[argv[4]] = {'up': False, 'addr': None}
        elif argv[:3] == ['ip', 'link', 'del']:
            self.links.pop(argv[-1], None)
        elif argv[:2] == ['wg', 'setconf']:
            self.confs.append((argv[2], Path(argv[3]).read_text(), oct(os.stat(argv[3]).st_mode & 0o777)))
        elif argv[:3] == ['ip', 'address', 'add']:
            self.links[argv[-1]]['addr'] = argv[3]
        elif argv[:3] == ['ip', 'link', 'set']:
            self.links[argv[4]]['up'] = True
        return 0, ''


def add_resource(e, name, exit_, *targets, standby=None):
    """A resource on exit_ with targets [(site, address, port)], written as phase 3's plans will."""
    with e.ctl.connect() as conn, store.tx(conn):
        conn.execute("INSERT INTO edge_resources (name, domain, exit_host, standby_host, protocol, created_at, created_by) "
                     "VALUES (?, ?, ?, ?, 'https', 0, 'test')", (name, f'{name}.example.org', exit_, standby))
        resourceexits.set_exits(conn, name, resourceexits.from_legacy(conn, name, exit_, standby))
        for site, address, port in targets:
            conn.execute('INSERT INTO edge_targets (resource, site, address, port) VALUES (?, ?, ?, ?)', (name, site, address, port))


class Net(unittest.TestCase):
    """A controller with two exits and two sites joined, and their nodes."""

    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.nodes = {n: self.e.join(n, k) for n, k in (('exit1', 'exit'), ('exit2', 'exit'), ('site1', 'site'), ('site2', 'site'))}

    def network(self):
        with self.e.ctl.connect() as conn:
            return edgenet.load(conn)

    def publish(self):
        with self.e.ctl.connect() as conn:
            return self.e.ctl.publish(conn, 'test')['made']

    def net_json(self, node):
        with self.e.ctl.connect() as conn:
            row = conn.execute('SELECT manifest FROM edge_bundles WHERE node = ? ORDER BY serial DESC LIMIT 1', (node,)).fetchone()
        if not row:
            return None
        f = next((f for f in json.loads(row[0])['files'] if f['path'] == edgenet.NET_FILE), None)
        return json.loads(f['content']) if f else None

    def address(self, name):
        return edgenet.member(self.network(), name)['address']


class Range(unittest.TestCase):
    def test_its_own_range_port_and_interface_never_the_storage_networks(self):
        storage = sfnet.new()
        with tempfile.TemporaryDirectory() as tmp:
            from storageforge_edge.controller import Controller
            ctl, _ = Controller.init(Path(tmp) / 'c', 'test')
            with ctl.connect() as conn, store.tx(conn):
                edge = edgenet.create(conn)
            self.assertNotEqual(edge['range'], storage['range'], 'taken from the other end of the same list')
            self.assertRegex(edge['iface'], r'^sfe-[0-9a-f]{8}$')
            self.assertNotEqual(edge['port'], storage['port'])
            self.assertTrue(52000 <= edge['port'] < 60000)
            with ctl.connect() as conn, store.tx(conn), self.assertRaisesRegex(edgenet.NetError, 'exists already'):
                edgenet.create(conn)
        self.assertEqual(edgenet.pick_range(), '172.22.208.0/20')
        self.assertEqual(edgenet.pick_range(['172.22.208.1/32', '172.29.160.0/20']), '10.151.112.0/20')
        every = list(sfnet.CANDIDATES)
        with self.assertRaisesRegex(edgenet.NetError, 'in use'):
            edgenet.pick_range(every)

    def test_a_range_or_port_it_is_told_to_avoid_is_never_taken(self):
        with tempfile.TemporaryDirectory() as tmp:
            from storageforge_edge.controller import Controller
            ctl, _ = Controller.init(Path(tmp) / 'c', 'test')
            with ctl.connect() as conn, store.tx(conn), self.assertRaisesRegex(edgenet.NetError, 'meets 10.203.0.0/20'):
                edgenet.create(conn, '10.203.4.0/24', avoid=['10.203.0.0/20'])
            with ctl.connect() as conn, store.tx(conn):
                net = edgenet.create(conn, avoid=['172.22.208.0/20', '10.203.0.0/20', '52001'], port=None)
            self.assertEqual(net['range'], '172.29.160.0/20')


class Peers(Net):
    def test_a_site_trusts_only_its_exits_and_an_exit_only_its_resources_sites(self):
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        add_resource(self.e, 'wiki', 'exit2', ('site2', '192.168.2.10', 80), ('site1', '192.168.1.11', 80))
        self.publish()
        a = {n: self.address(n) for n in self.nodes}
        peers = {n: {p['name']: p['allowed'] for p in (self.net_json(n) or {'peers': []})['peers']} for n in self.nodes}
        self.assertEqual(peers['site1'], {'exit1': [f'{a["exit1"]}/32'], 'exit2': [f'{a["exit2"]}/32']})
        self.assertEqual(peers['site2'], {'exit2': [f'{a["exit2"]}/32']}, 'site2 has no resource on exit1')
        self.assertEqual(peers['exit1'], {'site1': [f'{a["site1"]}/32'], 'exit2': [f'{a["exit2"]}/32']},
                         'exit1 serves nothing on site2; the exits peer with each other')
        self.assertEqual(peers['exit2'], {'site1': [f'{a["site1"]}/32'], 'site2': [f'{a["site2"]}/32'], 'exit1': [f'{a["exit1"]}/32']})
        network = self.network()
        for n, ps in peers.items():
            for p in ps.values():
                self.assertNotIn(network['range'], p, 'never the whole range: an exit is no route into anything')

    def test_no_resource_no_peer_and_no_network_file(self):
        self.assertEqual(self.publish(), {})
        self.assertIsNone(self.net_json('site1'))

    def test_a_standby_exit_peers_with_the_sites_too(self):
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443), standby='exit2')
        self.publish()
        self.assertEqual({p['name'] for p in self.net_json('site1')['peers']}, {'exit1', 'exit2'})

    def test_the_site_calls_the_exit_at_its_endpoint_and_keeps_the_path_open(self):
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        with self.e.ctl.connect() as conn:
            plan = plans.make(self.e.ctl, conn, 'exit-endpoint', {'name': 'exit1', 'endpoint': '203.0.113.7:51999'}, 'test', ALL)
            done = plans.apply(self.e.ctl, conn, plan['id'], 'test', ALL)
        self.assertIn('site1', done['published']['made'])
        p = self.net_json('site1')['peers'][0]
        self.assertEqual((p['endpoint'], p['keepalive']), ('203.0.113.7:51999', edgenet.KEEPALIVE))
        self.assertIsNone(self.net_json('exit1')['peers'][0]['endpoint'], 'the exit waits for the site to call')
        with self.e.ctl.connect() as conn:
            for bad in ('exit1.example.org', '127.0.0.1', '203.0.113.7:0', '0.0.0.0'):
                with self.assertRaises(plans.PlanError, msg=bad):
                    plans.make(self.e.ctl, conn, 'exit-endpoint', {'name': 'exit1', 'endpoint': bad}, 'test', ALL)
            with self.assertRaisesRegex(plans.PlanError, 'not an exit'):
                plans.make(self.e.ctl, conn, 'exit-endpoint', {'name': 'site1', 'endpoint': '203.0.113.9'}, 'test', ALL)

    def test_publishing_twice_makes_nothing_new(self):
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        self.assertEqual(set(self.publish()), {'exit1', 'site1'})
        self.assertEqual(self.publish(), {})

    def test_a_removed_node_comes_off_its_peers_at_once(self):
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        self.publish()
        with self.e.ctl.connect() as conn:
            plan = plans.make(self.e.ctl, conn, 'node-remove', {'name': 'site1'}, 'test', ALL)
            done = plans.apply(self.e.ctl, conn, plan['id'], 'test', ALL)
        self.assertIn('exit1', done['published']['made'])
        self.assertEqual([p['name'] for p in self.net_json('exit1')['peers']], ['exit2'],
                         'the exit keeps its interface, with no site left: only the other exit')
        self.assertEqual(edgenet.member(self.network(), 'site1')['state'], 'revoked')
        self.assertIn(('test', 'net-leave', 'ok'), self.e.audit())


class PresharedKeys(Net):
    def setUp(self):
        super().setUp()
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        self.publish()

    def opened(self, node, peer):
        cfg = self.net_json(node)
        p = next(x for x in cfg['peers'] if x['name'] == peer)
        key = seal.load(self.e.root / f'node-{node}' / 'seal.key')
        return key.open(p['psk'], edgenet.psk_context(sfnet.pair_key(node, peer), p['gen'], node)).decode()

    def test_both_ends_open_the_same_key_and_nobody_else_does(self):
        psk = self.opened('site1', 'exit1')
        self.assertEqual(psk, self.opened('exit1', 'site1'))
        self.assertEqual(len(base64.b64decode(psk)), 32)
        cfg = self.net_json('site1')
        other = seal.load(self.e.root / 'node-site2' / 'seal.key')
        with self.assertRaises(seal.SealError):
            other.open(cfg['peers'][0]['psk'], edgenet.psk_context(sfnet.pair_key('site1', 'exit1'), 1, 'site1'))
        mine = seal.load(self.e.root / 'node-site1' / 'seal.key')
        with self.assertRaises(seal.SealError, msg='another generation or pair'):
            mine.open(cfg['peers'][0]['psk'], edgenet.psk_context(sfnet.pair_key('site1', 'exit1'), 2, 'site1'))

    def test_the_key_is_in_no_file_of_the_controller_no_audit_and_no_page(self):
        psk = self.opened('site1', 'exit1')
        raw = base64.b64decode(psk)
        for f in self.e.ctl.path.rglob('*'):
            if f.is_file():
                data = f.read_bytes()
                self.assertNotIn(psk.encode(), data, f.name)
                self.assertNotIn(raw, data, f.name)
        b = self.e.browser('alice', 'admin')
        for path in ('/api/net', '/api/audit', '/api/overview', '/api/crypto', '/api/plans'):
            body = b.get(path).get_data(as_text=True)
            self.assertNotIn(psk, body, path)
            self.assertNotIn('"psk": {', body, path)
        self.assertIn(('system', 'net-psk', 'ok'), self.e.audit())

    def test_renewing_makes_a_new_generation(self):
        before = self.opened('site1', 'exit1')
        with self.e.ctl.connect() as conn:
            plan = plans.make(self.e.ctl, conn, 'net-renew', {}, 'test', ALL)
            plans.apply(self.e.ctl, conn, plan['id'], 'test', ALL)
        self.assertEqual(self.net_json('site1')['peers'][0]['gen'], 2)
        self.assertNotEqual(self.opened('site1', 'exit1'), before)
        self.assertEqual(self.opened('site1', 'exit1'), self.opened('exit1', 'site1'))

    def test_a_node_enrolled_again_gets_a_new_address_and_its_pairs_new_keys(self):
        old_address, before = self.address('site1'), self.opened('exit1', 'site1')
        from storageforge_edge import node as edgenode
        edgenode.join(self.e.root / 'node-site1-again', self.e.transport, self.e.token('site1', 'site', replace=True), self.e.root / 'root-site1-again')
        self.assertNotEqual(self.address('site1'), old_address)
        self.publish()
        mine = next(p for p in self.net_json('exit1')['peers'] if p['name'] == 'site1')
        self.assertEqual(mine['allowed'], [f'{self.address("site1")}/32'])
        self.assertEqual(mine['gen'], 2)
        key = seal.load(self.e.root / 'node-site1-again' / 'seal.key')
        p = next(x for x in self.net_json('site1')['peers'] if x['name'] == 'exit1')
        self.assertNotEqual(key.open(p['psk'], edgenet.psk_context(sfnet.pair_key('site1', 'exit1'), p['gen'], 'site1')).decode(), before)

    def test_a_node_without_a_seal_key_gets_no_peers_and_the_inventory_says_so(self):
        with self.e.ctl.connect() as conn, store.tx(conn):
            conn.execute("UPDATE edge_nodes SET seal_public = NULL WHERE name = 'site1'")
        self.publish()
        self.assertEqual(self.net_json('site1')['peers'], [])
        self.assertEqual([p['name'] for p in self.net_json('exit1')['peers']], ['exit2'],
                         'no peer is ever written without its preshared key: only the other exit is left')
        with self.e.ctl.connect() as conn:
            rows = {r['id']: r for r in inventory.inventory(self.e.ctl, conn)['rows']}
        self.assertEqual(rows['wireguard-node-keys']['status'], 'needs-action')
        self.assertIn('enrol it again', rows['wireguard-node-keys']['detail'])

    def test_with_a_key_on_every_pair_wireguard_is_a_recorded_exception(self):
        with self.e.ctl.connect() as conn:
            rows = {r['id']: r for r in inventory.inventory(self.e.ctl, conn)['rows']}
        self.assertEqual(rows['wireguard-node-keys']['status'], 'classical-exception')
        self.assertEqual(rows['psk-delivery']['status'], 'hybrid')
        self.assertIn('ML-KEM-1024', rows['psk-delivery']['mechanism'])
        self.assertEqual(rows['edge-net-psk']['status'], 'pq')


class Seal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = seal.generate(Path(self.tmp.name) / 'seal.key')

    def test_it_opens_for_its_key_and_context_only(self):
        box = seal.seal(self.key.public, b'secret', 'ctx')
        self.assertEqual(seal.load(Path(self.tmp.name) / 'seal.key').open(box, 'ctx'), b'secret')
        for bad in ({**box, 'ct': base64.b64encode(b'x' * 22).decode()}, {**box, 'epk': seal.seal(self.key.public, b'x', 'ctx')['epk']},
                    {**box, 'kem': seal.seal(self.key.public, b'x', 'ctx')['kem']}):
            with self.assertRaises(seal.SealError):
                self.key.open(bad, 'ctx')
        with self.assertRaises(seal.SealError):
            self.key.open(box, 'other')
        self.assertEqual(oct(os.stat(Path(self.tmp.name) / 'seal.key').st_mode & 0o777), '0o600')

    def test_a_public_key_with_a_missing_or_wrong_half_is_refused(self):
        for bad in ({'x25519': self.key.public['x25519']}, {**self.key.public, 'mlkem1024': base64.b64encode(b'x' * 10).decode()}, 'text'):
            with self.assertRaises(seal.SealError):
                seal.seal(bad, b'x', 'ctx')

    def test_the_controller_refuses_an_enrolment_whose_seal_key_is_not_one(self):
        e = Edge()
        self.addCleanup(e.close)
        from storageforge_edge.controller import Refused
        with e.ctl.connect() as conn, self.assertRaisesRegex(Refused, 'seal_public'):
            e.ctl.enrol(conn, {'token': 'x', 'wg_public': keys.generate_wireguard(Path(self.tmp.name) / 'wg'), 'sign_public': {},
                               'proof': {}, 'seal_public': {'x25519': 'AA=='}})


class NodeApplies(Net):
    """apply_bundle with the network part, against FakeIp."""

    def setUp(self):
        super().setUp()
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        with self.e.ctl.connect() as conn:
            plans.apply(self.e.ctl, conn, plans.make(self.e.ctl, conn, 'exit-endpoint', {'name': 'exit1', 'endpoint': '203.0.113.7'}, 'test', ALL)['id'],
                        'test', ALL)
        self.ip = FakeIp()
        self.site = self.nodes['site1']

    def pull(self):
        return self.site.pull_once(self.e.transport, run=self.ip)

    def test_the_interface_is_made_keyed_addressed_and_brought_up(self):
        result = self.pull()
        self.assertTrue(result['ok'], result)
        cfg = self.net_json('site1')
        iface = cfg['iface']
        self.assertEqual(self.ip.links[iface], {'up': True, 'addr': f'{cfg["address"]}/{cfg["prefix"]}'})
        self.assertIn(['ip', 'link', 'add', 'dev', iface, 'type', 'wireguard'], self.ip.calls)
        (name, conf, mode), = self.ip.confs
        self.assertEqual(mode, '0o600')
        private = (self.e.root / 'node-site1' / 'wg.key').read_text().strip()
        self.assertIn(f'PrivateKey = {private}', conf)
        self.assertIn('PresharedKey = ', conf)
        self.assertIn('Endpoint = 203.0.113.7:', conf)
        self.assertIn('PersistentKeepalive = 25', conf)
        self.assertEqual(list((self.e.root / 'node-site1' / 'run').iterdir()), [], 'the file with the keys is gone at once')
        self.assertNotIn(private, json.dumps(result))
        self.assertNotIn('PresharedKey', json.dumps(result))
        self.assertIn('each with a preshared key', result['reason'])

    def test_a_step_that_fails_puts_the_previous_network_and_set_back(self):
        self.assertTrue(self.pull()['ok'])
        first = os.readlink(self.e.root / 'root-site1' / 'current')
        add_resource(self.e, 'wiki', 'exit2', ('site1', '192.168.1.11', 80))
        with self.e.ctl.connect() as conn:
            plans.apply(self.e.ctl, conn, plans.make(self.e.ctl, conn, 'exit-endpoint', {'name': 'exit2', 'endpoint': '198.51.100.9'}, 'test', ALL)['id'],
                        'test', ALL)
        self.ip.calls.clear()
        self.ip.confs.clear()
        self.ip.fail = {'setconf'}
        result = self.pull()
        self.assertFalse(result['ok'])
        self.assertIn('could not be set up', result['reason'])
        self.assertIn('the previous configuration is back', result['reason'])
        self.assertEqual(os.readlink(self.e.root / 'root-site1' / 'current'), first)
        self.assertEqual(sum(1 for c in self.ip.calls if c[:2] == ['wg', 'setconf']), 2, 'the new one, then the old one again')

    def test_a_failed_reload_puts_the_network_back_too(self):
        self.assertTrue(self.pull()['ok'])
        cfg_before = self.net_json('site1')
        with self.e.ctl.connect() as conn:
            plans.apply(self.e.ctl, conn, plans.make(self.e.ctl, conn, 'net-renew', {}, 'test', ALL)['id'], 'test', ALL)
            self.e.ctl.make_bundle(conn, 'site1', [(edgenet.NET_FILE, 0o600, edgenet.config_text(self.net_json('site1')))], None,
                                   [sys.executable, '-c', 'raise SystemExit(4)'], 'test')
        self.ip.confs.clear()
        result = self.pull()
        self.assertFalse(result['ok'])
        self.assertIn('and so is the edge network', result['reason'])
        self.assertEqual(len(self.ip.confs), 2)
        site_key = seal.load(self.e.root / 'node-site1' / 'seal.key')
        old_psk = site_key.open(cfg_before['peers'][0]['psk'], edgenet.psk_context(sfnet.pair_key('site1', 'exit1'), 1, 'site1')).decode()
        self.assertIn(f'PresharedKey = {old_psk}', self.ip.confs[-1][1], 'the key in use before is the one put back')

    def test_a_configuration_with_a_peer_without_a_preshared_key_is_refused_whole(self):
        cfg = edgenet.node_config(self.network(), {('exit1', 'site1')}, {}, 'site1')
        self.assertEqual(cfg['peers'], [], 'node_config leaves out a peer whose pair has no key')
        bad = {**self.net_json('site1')}
        bad['peers'] = [{**bad['peers'][0], 'psk': None}]
        ok, why = edgenet.apply(edgenet.config_text(bad), None, self.e.root / 'node-site1', 'site1', self.ip)
        self.assertFalse(ok)
        self.assertIn('every peer has a preshared key', why)
        self.assertEqual(self.ip.calls, [])
        for field, value in (('iface', 'eth0'), ('node', 'site2'), ('address', '1.2.3'), ('port', 0)):
            ok, why = edgenet.apply(edgenet.config_text({**self.net_json('site1'), field: value}), None, self.e.root / 'node-site1', 'site1', self.ip)
            self.assertFalse(ok, field)

    def test_after_a_restart_the_set_in_use_is_brought_up_again(self):
        self.assertTrue(self.pull()['ok'])
        self.ip.links.clear()
        ok, why = edgenode.Node(self.e.root / 'node-site1').restore(self.ip)
        self.assertTrue(ok, why)
        self.assertTrue(all(v['up'] for v in self.ip.links.values()))


def wireguard_namespace() -> bool:
    if not (shutil.which('unshare') and shutil.which('wg') and shutil.which('ip')):
        return False
    return subprocess.run(['unshare', '-rn', 'sh', '-c', 'ip link add wgtest type wireguard && ip link del wgtest'],
                          capture_output=True).returncode == 0


@unittest.skipUnless(wireguard_namespace(), 'needs unshare -rn, ip and wg, and WireGuard in the kernel')
class RealWireGuard(Net):
    """The node's own commands, run by the kernel's WireGuard in a network namespace of the test's own: the interface, its address,
    its peer by key and /32, and the preshared key on it."""

    def test_the_site_interface_as_the_kernel_has_it(self):
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        with self.e.ctl.connect() as conn:
            plans.apply(self.e.ctl, conn, plans.make(self.e.ctl, conn, 'exit-endpoint', {'name': 'exit1', 'endpoint': '203.0.113.7:51999'}, 'test', ALL)['id'],
                        'test', ALL)
        # the pull happens here (the test client is in this process); the apply runs in the namespace, from the set it wrote
        result = self.nodes['site1'].pull_once(self.e.transport, run=lambda argv, cwd, env: (0, ''))
        self.assertTrue(result['ok'], result)
        cfg = self.net_json('site1')
        runner = textwrap.dedent('''
            import json, subprocess, sys
            sys.path.insert(0, sys.argv[1])
            from storageforge_edge import node
            n = node.Node(sys.argv[2])
            ok, why = n.restore()
            show = subprocess.run(['wg', 'show', sys.argv[3], 'dump'], capture_output=True, text=True).stdout
            addr = subprocess.run(['ip', '-j', 'address', 'show', 'dev', sys.argv[3]], capture_output=True, text=True).stdout
            print(json.dumps({'ok': ok, 'why': why, 'show': show, 'addr': json.loads(addr or '[]')}))
        ''')
        env = {**os.environ, 'PYTHONPATH': str(ROOT)}
        out = subprocess.run(['unshare', '-rn', sys.executable, '-c', runner, str(ROOT), str(self.e.root / 'node-site1'), cfg['iface']],
                             capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        got = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertTrue(got['ok'], got['why'])
        lines = [line.split('\t') for line in got['show'].strip().splitlines()]
        self.assertEqual(lines[0][1], keys.wireguard_public(self.e.root / 'node-site1' / 'wg.key'))
        self.assertEqual(lines[0][2], str(cfg['port']))
        peer = lines[1]
        exit_key = edgenet.member(self.network(), 'exit1')['public_key']
        self.assertEqual(peer[0], exit_key)
        self.assertNotEqual(peer[1], '(none)', 'the peer has a preshared key')
        self.assertEqual(peer[2], '203.0.113.7:51999')
        self.assertEqual(peer[3], f'{self.address("exit1")}/32')
        self.assertEqual(peer[7], '25')
        self.assertIn(cfg['address'], json.dumps(got['addr']))


class CommandLine(Net):
    def cli(self, *argv):
        import contextlib
        import io
        from storageforge_edge import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(['--data', str(self.e.ctl.path), *argv])
        return code, out.getvalue() + err.getvalue()

    def test_show_endpoint_publish_and_renew_from_the_host(self):
        add_resource(self.e, 'files', 'exit1', ('site1', '192.168.1.10', 443))
        code, out = self.cli('net', 'endpoint', 'exit1', '203.0.113.7:51999')
        self.assertEqual(code, 0, out)
        self.assertIn('sites call exit exit1 at 203.0.113.7:51999', out)
        self.assertIn('site1 bundle', out)
        code, out = self.cli('net', 'show')
        self.assertEqual(code, 0, out)
        self.assertIn('pair exit1 and site1: preshared key, generation 1', out)
        self.assertIn('exit1', out)
        self.assertEqual(self.cli('net', 'publish')[1].strip(), 'published: no bundle changed')
        code, out = self.cli('net', 'renew-psk', '--node', 'site1')
        self.assertEqual(code, 0, out)
        self.assertIn('pair exit1 and site1: preshared key, generation 2', self.cli('net', 'show')[1])
        code, out = self.cli('net', 'endpoint', 'exit1', 'exit.example.org')
        self.assertEqual(code, 1)
        self.assertIn('never a name', out)
        actors = {a for a, action, _ in self.e.audit() if action == 'plan-apply'}
        self.assertTrue(all(a.startswith('cli') for a in actors), actors)

    def test_a_plan_made_and_applied_from_the_host(self):
        code, out = self.cli('plan', 'new', 'resource-add', '--set', 'name=files', '--set', 'domain=files.example.org')
        self.assertEqual(code, 0, out)
        self.assertIn('plan apply', out)
        plan_id = out.split('plan ')[1].split(':')[0]
        self.assertEqual(self.cli('plan', 'apply', plan_id)[0], 0)
        self.assertIn('applied', self.cli('plan', 'list')[1])
        self.assertEqual(self.cli('plan', 'new', 'resource-add', '--set', 'name=x', '--set', 'domain=files.example.org')[0], 1)


if __name__ == '__main__':
    unittest.main()
