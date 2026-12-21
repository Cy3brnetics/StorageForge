"""Relay paths on the edge network, measured only (edgepath.py; phase 2 of the ring, relay and lockdown design): each node's probe
configuration from its net.json, the node and the controller agreeing on who probes which pair, the controller's matrix and
would-be relays from the nodes' statuses, the probe run as a child process, the firewall lines that let its pings through, and the
images carrying bash and a ping that needs no capability."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import io
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_edge import edgenet, edgepath, link, monitor, store
from storageforge_index import ringpath

import test_edge_mgmt
from test_edge_sites import SiteCase

ROOT = Path(__file__).resolve().parent.parent
T0 = 1_900_000_000
KINDS = {'home': 'site', 'exit1': 'exit', 'exit2': 'exit'}


def peer(state, since, rtt=5):
    return {'state': state, 'since': since, 'misses': 0 if state == 'up' else 9, 'rtt_ms': rtt if state == 'up' else None,
            'tested_at': T0 - 1, 'handshake': T0 - 30, 'rx': 100, 'mode': 'direct', 'via': None}


def probe_state(me, peers, written=T0 - 1):
    return {'format': 1, 'agent': 1, 'self': me, 'iface': 'sfe-0123abcd', 'mode': 'observe', 'conf': '', 'every': 2, 'written': written,
            'peers': peers}


class EdgePaths(SiteCase):
    """Two exits with endpoints, a site whose resource is on both, and its connector enrolled."""

    def setUp(self):
        super().setUp()
        self.add_site()
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        self.plan('resource-exit', name='files', exits=[{'exit': 'exit1', 'role': 'active'}, {'exit': 'exit2', 'role': 'active'}])
        self.publishes('exit1', 'exit2')

    def publishes(self, *exits, ports=16):
        """The exits say they publish relay ports, as an exit's status does (exit.relay_status): only then may they relay."""
        with self.e.ctl.connect() as conn, store.tx(conn):
            for x in exits:
                raw = json.loads(conn.execute('SELECT status_json FROM edge_nodes WHERE name = ?', (x,)).fetchone()[0] or '{}')
                raw['relay'] = {'forwards': 0, 'ports': [], 'note': None, 'published': ports}
                conn.execute('UPDATE edge_nodes SET status_json = ? WHERE name = ?', (json.dumps(raw), x))

    def cfg(self, node):
        f = next(f for f in self.files_of(node)['files'] if f['path'] == edgenet.NET_FILE)
        return edgenet.parse_config(f['content'], node)

    def peers_in(self, conf):
        return [line.split(' ', 4)[4] for line in conf.splitlines() if line.startswith('peer ')]

    def report(self, node, state):
        with self.e.ctl.connect() as conn, store.tx(conn):
            raw = json.loads(conn.execute('SELECT status_json FROM edge_nodes WHERE name = ?', (node,)).fetchone()[0] or '{}')
            raw = {'paths': state, **({'relay': raw['relay']} if isinstance(raw, dict) and raw.get('relay') else {})}
            conn.execute('UPDATE edge_nodes SET status_json = ? WHERE name = ?', (json.dumps(raw), node))

    def paths(self, now=T0):
        with self.e.ctl.connect() as conn:
            return edgepath.paths(conn, now)


class Configuration(EdgePaths):
    def test_each_node_probes_the_peers_it_steers_for_and_the_controller_agrees(self):
        confs = {n: edgepath.conf_for(self.cfg(n), n, k, Path('/run/x/path.json')) for n, k in KINDS.items()}
        self.assertEqual(self.peers_in(confs['home']), ['exit1', 'exit2'], 'a site calls its exits: it steers for both')
        self.assertEqual(self.peers_in(confs['exit1']), ['exit2'], 'of two exits, the first by name')
        self.assertEqual(self.peers_in(confs['exit2']), [])
        for n, conf in confs.items():
            self.assertIn('mode observe', conf, n)
            self.assertIn(f'iface {self.cfg(n)["iface"]}', conf, n)
            self.assertEqual(ringpath.conf_id(conf), ringpath.conf_sha(conf.rsplit('conf ', 1)[0]), n)
        p = self.paths()
        self.assertEqual({n['name']: n['probes'] for n in p['nodes']}, {n: self.peers_in(c) for n, c in confs.items()})
        self.assertTrue(p['observe'])
        self.assertEqual({n['name']: n['relay'] for n in p['nodes']}, {'exit1': True, 'exit2': True, 'home': False},
                         'exits may relay; a site only when given relay')

    def test_a_peer_line_carries_the_key_and_the_edge_address_and_nothing_else(self):
        cfg = self.cfg('home')
        conf = edgepath.conf_for(cfg, 'home', 'site', Path('/run/x/path.json'))
        for p in cfg['peers']:
            addr = p['allowed'][0].split('/')[0]
            self.assertIn(f'peer {p["public_key"]} {addr} icmp {p["name"]}', conf)
        self.assertIn('state /run/x/path.json', conf)
        self.assertNotIn('psk', conf.lower())


class Controller(EdgePaths):
    def test_nothing_measured_is_unknown_and_nothing_would_move(self):
        p = self.paths()
        self.assertEqual(p['matrix'], [])
        self.assertEqual([(c['a'], c['b'], c['caller'], c['mode'], c['why']) for c in p['pairs']],
                         [('exit1', 'exit2', 'exit1', 'direct', 'unknown'), ('exit1', 'home', 'home', 'direct', 'unknown'),
                          ('exit2', 'home', 'home', 'direct', 'unknown')])
        self.assertEqual(p['allocations'], [])
        self.assertEqual(p['ports'], [41000, 41999])

    def test_a_site_that_lost_one_exit_would_go_through_the_other(self):
        self.report('home', probe_state('home', {'exit1': peer('down', T0 - 100), 'exit2': peer('up', T0 - 1000)}))
        self.report('exit1', probe_state('exit1', {'exit2': peer('up', T0 - 1000)}))
        p = self.paths()
        rows = {(r['a'], r['b']): (r['by'], r['state']) for r in p['matrix']}
        self.assertEqual(rows, {('exit1', 'home'): ('home', 'down'), ('exit2', 'home'): ('home', 'up'), ('exit1', 'exit2'): ('exit1', 'up')})
        pair = {(c['a'], c['b']): c for c in p['pairs']}
        self.assertEqual((pair['exit1', 'home']['mode'], pair['exit1', 'home']['primary']), ('relay', 'exit2'))
        self.assertEqual(pair['exit2', 'home']['mode'], 'direct')
        self.assertEqual([(a['relay'], a['port'], a['caller'], a['callee']) for a in p['allocations']], [('exit2', 41000, 'home', 'exit1')])
        self.assertEqual(p['problems'], [])
        with self.e.ctl.connect() as conn:
            self.assertIsNone(store.get_setting(conn, edgepath.KEY), 'looking writes nothing')
        monitor.tick(self.e.ctl, T0, send=lambda *a: None)
        with self.e.ctl.connect() as conn:
            kept = json.loads(store.get_setting(conn, edgepath.KEY))
        self.assertEqual(kept['choice']['exit1\nhome']['mode'], 'relay', 'kept for the hysteresis by the minute loop')
        self.assertEqual(kept['at'], T0)
        with self.e.ctl.connect() as conn:
            self.assertFalse(edgepath.keep(conn, T0 + 2))
            self.assertEqual(json.loads(store.get_setting(conn, edgepath.KEY))['at'], T0, 'written again only when it changed')

    def test_a_short_blip_moves_nothing(self):
        self.report('home', probe_state('home', {'exit1': peer('down', T0 - 30), 'exit2': peer('up', T0 - 1000)}))
        self.report('exit1', probe_state('exit1', {'exit2': peer('up', T0 - 1000)}))
        c = {(c['a'], c['b']): c for c in self.paths()['pairs']}['exit1', 'home']
        self.assertEqual((c['mode'], c['why']), ('direct', 'blip'))

    def test_a_node_clock_that_is_off_moves_nothing(self):
        # home's clock runs 90 s behind: by it, exit1 has been down for 6 s, and the controller got the status at T0
        with self.e.ctl.connect() as conn, store.tx(conn):
            conn.execute('UPDATE edge_nodes SET last_ship = ? WHERE name = ?', (T0, 'home'))
        slow = T0 - 90
        self.report('home', probe_state('home', {'exit1': {**peer('down', slow - 6), 'tested_at': slow, 'handshake': slow - 30},
                                                 'exit2': {**peer('up', slow - 1000), 'tested_at': slow, 'handshake': slow - 30}}, written=slow))
        self.report('exit1', probe_state('exit1', {'exit2': peer('up', T0 - 1000)}))
        c = {(c['a'], c['b']): c for c in self.paths()['pairs']}['exit1', 'home']
        self.assertEqual((c['mode'], c['why']), ('direct', 'blip'))
        # down for 70 s by its clock, in a status the controller got an hour ago: too old to act on, whatever home's clock says now
        self.report('home', probe_state('home', {'exit1': {**peer('down', slow - 70), 'tested_at': slow, 'handshake': slow - 30},
                                                 'exit2': {**peer('up', slow - 1000), 'tested_at': slow, 'handshake': slow - 30}}, written=slow))
        with self.e.ctl.connect() as conn, store.tx(conn):
            conn.execute('UPDATE edge_nodes SET last_ship = ? WHERE name = ?', (T0 - 3600, 'home'))
        c = {(c['a'], c['b']): c for c in self.paths()['pairs']}['exit1', 'home']
        self.assertEqual((c['mode'], c['why']), ('direct', 'stale'))

    def test_a_node_speaks_only_for_the_pairs_it_probes(self):
        # exit2 probes nobody (home steers for its exits, exit1 for the two exits), and reports home's legs up and fast anyway
        self.report('home', probe_state('home', {'exit1': peer('down', T0 - 100), 'exit2': peer('down', T0 - 100)}))
        self.report('exit2', probe_state('exit2', {'home': peer('up', T0 - 1000, rtt=0), 'exit1': peer('up', T0 - 1000, rtt=0)}))
        p = self.paths()
        rows = {(r['a'], r['b']): (r['by'], r['state']) for r in p['matrix']}
        self.assertEqual(rows, {('exit1', 'home'): ('home', 'down'), ('exit2', 'home'): ('home', 'down')})
        pair = {(c['a'], c['b']): c for c in p['pairs']}
        self.assertEqual((pair['exit1', 'home']['mode'], pair['exit1', 'home']['why']), ('direct', 'no-candidate'))

    def test_a_status_that_is_not_the_nodes_own_or_not_a_probes_is_left_out(self):
        self.report('home', probe_state('exit1', {'exit2': peer('down', T0 - 1000)}))
        self.report('exit1', {'format': 1, 'self': 'exit1', 'peers': 'x'})
        self.assertEqual(self.paths()['matrix'], [])
        with self.e.ctl.connect() as conn, store.tx(conn):
            conn.execute("UPDATE edge_nodes SET status_json = 'not json' WHERE name = 'exit2'")
        self.assertEqual(self.paths()['matrix'], [])

    def test_the_page_shows_it_to_a_viewer_and_names_no_product(self):
        self.report('home', probe_state('home', {'exit1': peer('up', T0 - 1000)}))
        viewer = self.e.browser('bob', 'viewer')
        resp = viewer.get('/api/net/paths')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        data = resp.get_json()
        self.assertEqual([n['name'] for n in data['nodes'] if n['probe']['seen']], ['home'])
        self.assertNotRegex(resp.get_data(as_text=True), r'(?i)storageforge|sf ?edge')
        page = viewer.get('/').get_data(as_text=True)
        for table in ('netprobes', 'netmatrix', 'netrelays'):
            self.assertIn(f'id="{table}"', page)
        self.assertEqual(self.e.browser('eve').get('/api/net/paths').status_code, 403)

    def test_no_network_yet_is_said(self):
        with tempfile.TemporaryDirectory() as tmp:
            from storageforge_edge.controller import Controller as Ctl
            ctl, _ = Ctl.init(Path(tmp) / 'c', 'test')
            with ctl.connect() as conn:
                p = edgepath.paths(conn, T0)
        self.assertEqual((p['network'], p['pairs'], p['matrix']), (None, [], []))


class FakeProc:
    def __init__(self, argv, **kw):
        self.argv, self.env, self.returncode, self.terminated = argv, kw.get('env') or {}, None, False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated, self.returncode = True, -15

    def wait(self, timeout=None):
        return self.returncode


class Agent(EdgePaths):
    def test_it_writes_the_program_and_its_configuration_and_keeps_it_running(self):
        started = []

        def popen(argv, **kw):
            started.append(FakeProc(argv, **kw))
            return started[-1]

        with tempfile.TemporaryDirectory() as tmp:
            run, folder = Path(tmp) / 'run', Path(tmp) / 'set'
            run.mkdir()
            agent = edgepath.Agent(run, popen=popen)
            self.assertIsNone(agent.sync(folder, 'home', 'site'), 'no set yet: nothing')
            self.assertIsNone(agent.sync(None, 'home', 'site'))
            (folder / 'sfedge').mkdir(parents=True)
            net = next(f for f in self.files_of('home')['files'] if f['path'] == edgenet.NET_FILE)['content']
            (folder / edgenet.NET_FILE).write_text(net)
            self.assertEqual(agent.sync(folder, 'home', 'site'), 'observing 2 peers')
            self.assertEqual(len(started), 1)
            self.assertEqual(started[0].argv, ['bash', str(run / edgepath.PROGRAM), 'run'])
            self.assertEqual(started[0].env['STORAGEFORGE_PATH_CONF'], str(run / edgepath.CONF))
            self.assertEqual((run / edgepath.PROGRAM).read_text(), ringpath.AGENT)
            self.assertEqual((run / edgepath.PROGRAM).stat().st_mode & 0o777, 0o700)
            self.assertEqual((run / edgepath.CONF).stat().st_mode & 0o777, 0o600)
            self.assertIn(f'state {run / edgepath.STATE}', (run / edgepath.CONF).read_text())
            self.assertIsNone(agent.sync(folder, 'home', 'site'), 'the same set: nothing to do')
            self.assertEqual(len(started), 1)
            started[0].returncode = 1
            self.assertEqual(agent.sync(folder, 'home', 'site'), 'started again (it stopped with 1)')
            self.assertEqual(len(started), 2)
            agent.stop()
            self.assertTrue(started[1].terminated)
            said = io.StringIO()

            def no_bash(argv, **kw):
                raise FileNotFoundError(2, 'No such file or directory', 'bash')

            broken = edgepath.Agent(Path(tmp) / 'run', said, popen=no_bash)
            for _ in range(3):
                self.assertTrue(broken.sync(folder, 'home', 'site').startswith('not started: '), 'the node goes on without it')
            self.assertEqual(said.getvalue().count('path probe: not started'), 1, 'said once, not each round')
            (folder / edgenet.NET_FILE).write_text('{"version": 2}')
            self.assertTrue(agent.sync(folder, 'home', 'site').startswith('not started: '))
            (run / edgepath.STATE).write_text(json.dumps(probe_state('home', {'exit1': peer('up', T0 - 9)})))
            self.assertEqual(edgepath.read_state(run)['peers']['exit1']['state'], 'up')
            (run / edgepath.STATE).write_text('{"format": 1}')
            self.assertIsNone(edgepath.read_state(run))
            self.assertIsNone(edgepath.read_state(Path(tmp) / 'none'))


class Firewall(unittest.TestCase):
    """The probe's pings are let through on the edge interface: in on an exit at a rate per source, out on every node."""
    IFACE = test_edge_mgmt.Firewalls.IFACE

    def setUp(self):
        self.rules = test_edge_mgmt.Firewalls('test_the_rules_bind_the_api_to_the_edge_interface')

    def site_rules(self):
        return self.rules.site_rules()

    def link_rules(self):
        return self.rules.link_rules()

    def test_the_echo_rules(self):
        ex = self.rules.exit_rules()
        self.assertIn(f'set {edgepath.ECHO_SET} {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }}', ex)
        echo_in = f'iifname "{self.IFACE}" icmp type echo-request update @{edgepath.ECHO_SET} {{ ip saddr limit rate 10/second }} counter accept'
        self.assertIn(echo_in, ex)
        self.assertLess(ex.index(echo_in), ex.index('drop comment "the edge network: replies only"'), 'before the drop')
        echo_out = f'oifname "{self.IFACE}" icmp type echo-request counter accept'
        for name, rules in (('exit', ex), ('site', self.site_rules()), ('link', self.link_rules())):
            self.assertIn(echo_out, rules, name)
            self.assertEqual(len(re.findall(r'comment "the path probe', rules)), 2 if name == 'exit' else 1, name)
        self.assertNotIn('echo-request', link.nft_ruleset(None, ('172.18.0.2', 8471)), 'no edge network, no probe')

    def test_no_echo_comes_in_to_a_site_or_the_link(self):
        for rules in (self.site_rules(), self.link_rules()):
            self.assertNotRegex(rules, r'iifname "[^"]+" icmp type echo-request')


class Images(unittest.TestCase):
    def test_the_site_and_exit_images_carry_bash_and_iputils(self):
        text = (ROOT / 'Dockerfile').read_text()
        for stage in ('edgesite', 'edgeexit'):
            body = text.split(f'AS {stage}\n', 1)[1].split('\nFROM ', 1)[0]
            apk = body.split('RUN apk add --no-cache', 1)[1].split('&&', 1)[0].split()
            self.assertTrue({'bash', 'iputils', 'wireguard-tools', 'nftables'} <= set(apk), stage)
            for check in ('RUN ["/bin/bash", "--version"]', 'RUN ["/usr/bin/ping", "-V"]', 'RUN ["/usr/bin/wg", "--version"]'):
                self.assertIn(check, body, stage)

    def test_the_program_is_valid_bash(self):
        with tempfile.NamedTemporaryFile('w', suffix='.sh') as f:
            f.write(ringpath.AGENT)
            f.flush()
            got = subprocess.run(['bash', '-n', f.name], capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)


if __name__ == '__main__':
    unittest.main()
