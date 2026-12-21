"""Management over the edge network (the SF Edge design, "Management over the edge network"): the controller is a member of the
edge network through its link (link.py), calls out to every exit with a keepalive, and every node enrols and pulls at the
controller's edge network address only; a token (sfe2) carries what a node needs to enrol over the network, with no URL; the
management ports are never forwarded; and the nodes' firewalls let the controller's API out on the edge interface alone."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import yaml

from storageforge_edge import (bootstrap, compile_nginx as cn, composefiles, edgenet, edgesites, link, monitor, plans, standalone,
                               store, tokens)
from storageforge_edge import node as edgenode
from storageforge_edge.app import create_app

from edgefake import Edge, client_transport
from test_edge_net import FakeIp, add_resource

ROOT = Path(__file__).resolve().parent.parent
ALL = frozenset({'view', 'audit', 'change', 'settings'})
EXIT1_PUBLIC = '203.0.113.7'
EXIT2_PUBLIC = '198.51.100.20'


class Run(FakeIp):
    """ip and wg kept in a dict (FakeIp); a bundle's check and reload pass, as the node's own programs would."""

    def __call__(self, argv, cwd, env):
        if argv[0] not in ('ip', 'wg'):
            self.calls.append(list(argv))
            return 0, 'stand-in'
        return super().__call__(argv, cwd, env)


class Base(unittest.TestCase):
    """A controller with its link joined (at the nodes' own listener), so it is on the edge network."""

    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.nodes_app = create_app(self.e.ctl, nodes_only=True)
        self.tunnel = client_transport(self.nodes_app.test_client())
        self.runs = {}
        self.link = self.join_link()

    def join_link(self):
        path = self.e.root / 'link-token'
        self.assertEqual(bootstrap.link_token(self.e.ctl, path, int(time.time())), 'made')
        self.assertEqual(oct(path.stat().st_mode & 0o777), '0o640')
        n = edgenode.join(self.e.root / 'node-link', self.tunnel, path.read_text(), self.e.root / 'root-link', 'https://edge:8471')
        self.assertEqual(bootstrap.link_token(self.e.ctl, path, int(time.time())), 'enrolled')
        self.assertFalse(path.exists(), 'the token file goes once the link has joined')
        return n

    def network(self):
        with self.e.ctl.connect() as conn:
            return edgenet.load(conn)

    def ctl_address(self):
        return edgenet.controller_of(self.network())['address']

    def token(self, name, kind, **kw):
        with self.e.ctl.connect() as conn:
            return self.e.ctl.new_token(conn, name, kind, 'test', **kw)

    def join_over(self, name, kind, **kw):
        """A node enrolled with an sfe2 token, over its bootstrap tunnel (the nodes' listener stands for the controller's address)."""
        text = self.token(name, kind, **kw)
        self.assertTrue(text.startswith('sfe2.'), text[:5])
        seen, urls = [], []
        run = self.runs.setdefault(name, Run())

        def factory(url):
            urls.append(url)
            return self.tunnel
        n = edgenode.join_with(self.e.root / f'node-{name}', text, self.e.root / f'root-{name}', '', run=run, prepare=seen.append,
                               factory=factory, sleep=lambda s: None, out=open('/dev/null', 'w'))
        self.assertEqual([i['n'] for i in seen], [name])
        self.assertEqual(set(urls), {f'https://{self.ctl_address()}:8470'})
        return n

    def files(self, name):
        with self.e.ctl.connect() as conn:
            row = conn.execute('SELECT manifest FROM edge_bundles WHERE node = ? ORDER BY serial DESC LIMIT 1', (name,)).fetchone()
        return {f['path']: f['content'] for f in json.loads(row[0])['files']}

    def config(self, name):
        return json.loads(self.files(name)[edgenet.NET_FILE])

    def peer(self, name, other):
        return next(p for p in self.config(name)['peers'] if p['name'] == other)


class ControllerPeer(Base):
    def test_the_controller_calls_every_exit_with_a_keepalive_and_the_exit_never_calls_it(self):
        self.join_over('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        self.join_over('exit2', 'exit', endpoint=f'{EXIT2_PUBLIC}:51999', ctl_endpoint='10.10.10.20')
        port = self.network()['port']
        to1, to2 = self.peer('controller', 'exit1'), self.peer('controller', 'exit2')
        self.assertEqual((to1['endpoint'], to1['keepalive']), (f'{EXIT1_PUBLIC}:{port}', edgenet.KEEPALIVE))
        self.assertEqual((to2['endpoint'], to2['keepalive']), (f'10.10.10.20:{port}', edgenet.KEEPALIVE),
                         'an exit beside the controller is called where the controller\'s host reaches it')
        for name in ('exit1', 'exit2'):
            back = self.peer(name, 'controller')
            self.assertEqual((back['endpoint'], back['keepalive']), (None, None), 'the exit only answers: it needs no way to the controller')
            self.assertEqual(back['allowed'], [f'{self.ctl_address()}/32'])
            self.assertEqual(self.peer('controller', name)['gen'], back['gen'], 'both ends hold the same pair\'s preshared key')
            self.assertTrue(back['psk'] and self.peer('controller', name)['psk'])
        with self.e.ctl.connect() as conn:
            pairs = edgenet.status(conn)['pairs']
        self.assertTrue(all(p['psk'] for p in pairs), pairs)
        self.assertEqual(self.peer('exit2', 'controller')['endpoint'], None)

    def test_an_exit_with_no_resource_still_gets_its_firewall_with_the_controller_on_the_edge_network(self):
        self.join_over('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        fw = json.loads(self.files('exit1')['exit/firewall.json'])
        self.assertEqual(fw['controller_net'], [self.ctl_address(), 8470])
        self.assertEqual(fw['relay'], [])

    def test_a_site_reaches_the_controller_through_its_exit_and_nowhere_else(self):
        self.join_over('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        self.join_over('site1', 'site')
        net = self.network()
        site, ctl = edgenet.member(net, 'site1')['address'], self.ctl_address()
        via = self.peer('site1', 'exit1')
        self.assertEqual(via['endpoint'], f'{EXIT1_PUBLIC}:{net["port"]}')
        self.assertEqual(sorted(via['allowed']), sorted([f'{edgenet.member(net, "exit1")["address"]}/32', f'{ctl}/32']))
        self.assertEqual(sorted(self.peer('controller', 'exit1')['allowed']),
                         sorted([f'{edgenet.member(net, "exit1")["address"]}/32', f'{site}/32']), 'the controller answers the site through the exit')
        self.assertEqual(self.peer('exit1', 'site1')['allowed'], [f'{site}/32'])
        self.assertNotIn('site1', [p['name'] for p in self.config('controller')['peers']], 'the controller never calls a site')
        fw = json.loads(self.files('exit1')['exit/firewall.json'])
        self.assertEqual(fw['relay'], [site])
        rules = cn.nft_ruleset({**fw, 'gate': None, 'controller': [tuple(fw['controller_net'])], 'controller_net': fw['controller_net'],
                                'api_only': 8470})
        self.assertIn(f'ip saddr {{ {site} }} ip daddr {ctl} tcp dport 8470 counter accept', rules)
        self.assertIn(f'ip saddr {ctl} ip daddr {{ {site} }} tcp sport 8470 ct state established counter accept', rules)

    def test_every_node_calls_the_controller_at_its_edge_network_address_once_enrolled(self):
        x = self.join_over('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        s = self.join_over('site1', 'site')
        url = f'https://{self.ctl_address()}:8470'
        for n in (x, s):
            self.assertEqual(n.state['controller_url'], url)
            self.assertNotIn('fallback_url', n.state)
            self.assertEqual(n.state['last_applied'], self.files(n.name) and n.state['last_applied'])
            self.assertGreater(n.state['last_applied'], 0, 'the first bundle came with the enrolment')
            self.assertEqual(edgenet.parse_controller(self.files(n.name)[edgenet.CTL_FILE]), (self.ctl_address(), 8470))
        self.assertEqual(self.link.state['controller_url'], 'https://edge:8471', 'the link reaches the controller beside it')
        self.assertFalse(self.link.follow_controller())


class NodeFirewalls(Base):
    """What each node loads from its set in use: the controller's API out on the edge interface only, and its URL only while the
    node still falls back to it."""

    def test_the_exit_drops_the_api_port_elsewhere_once_it_has_no_url_left(self):
        from storageforge_edge import exit as ex
        x = self.join_over('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        files = ex.current_set(x.path)
        iface = self.network()['iface']
        rules = ex.firewall(files, x.path)
        self.assertIn(f'oifname != "{iface}" tcp dport 8470 counter name "dropped_out" drop', rules)
        x.state['fallback_url'] = 'https://192.0.2.80:8443'
        x.save()
        rules = ex.firewall(files, x.path)
        self.assertNotIn(f'oifname != "{iface}" tcp dport 8470', rules, 'while it may still fall back to the URL, that stays open')

    def test_the_site_lets_the_api_out_on_the_edge_interface_and_its_url_only_while_it_falls_back(self):
        import os
        from unittest import mock
        from storageforge_edge import site as st
        self.enterContext(mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_SITE_RUN': str(self.e.root / 'run')}))
        self.join_over('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        s = self.join_over('site1', 'site')
        folder = Path(s.state['root']) / 'current'
        iface, ctl = self.network()['iface'], self.ctl_address()
        _, rules, _ = st.render((folder / edgesites.TARGETS_FILE).read_text(), s.path, folder)
        self.assertIn(f'oifname "{iface}" ip daddr {ctl} tcp dport 8470 counter accept', rules)
        self.assertEqual(len(re.findall(rf'daddr {re.escape(ctl)} ', rules)), 1)
        self.assertIn(f'ip daddr {EXIT1_PUBLIC} udp dport', rules, 'WireGuard to the exit it reaches the controller through')
        s.state['fallback_url'] = 'https://192.0.2.80:8443'
        s.save()
        _, rules, _ = st.render((folder / edgesites.TARGETS_FILE).read_text(), s.path, folder)
        self.assertIn('ip daddr 192.0.2.80 tcp dport 8443 counter accept comment "the edge controller at its URL, until the edge network works"', rules)


class Schema(unittest.TestCase):
    def test_an_older_database_takes_the_controller_kind_and_keeps_every_row(self):
        import sqlite3
        conn = sqlite3.connect(':memory:')
        for number, sql in enumerate(store.MIGRATIONS[:8], start=1):
            conn.executescript(f'BEGIN;\n{sql}\nPRAGMA user_version = {number};\nCOMMIT;')
        conn.execute("INSERT INTO edge_nodes (name, kind, wg_public, sign_public, enrolled_at, seal_public, ship_seq) "
                     "VALUES ('exit1', 'exit', 'k', '{}', 1, 's', 7)")
        conn.execute("INSERT INTO edge_tokens (token_hash, name, kind, created_at, created_by, expires_at) VALUES ('h', 'site1', 'site', 1, 't', 2)")
        conn.commit()
        store.migrate(conn)
        self.assertEqual(conn.execute("SELECT name, kind, seal_public, ship_seq, url_pull_at FROM edge_nodes").fetchall(), [('exit1', 'exit', 's', 7, None)])
        self.assertEqual(conn.execute("SELECT name, kind FROM edge_tokens").fetchall(), [('site1', 'site')])
        conn.execute("INSERT INTO edge_tokens (token_hash, name, kind, created_at, created_by, expires_at) VALUES ('h2', 'controller', 'controller', 1, 't', 2)")
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO edge_tokens (token_hash, name, kind, created_at, created_by, expires_at) VALUES ('h3', 'x', 'other', 1, 't', 2)")


class Bootstrap(Base):
    def test_the_token_carries_the_way_in_and_is_single_use_24_hours_and_kept_as_a_hash(self):
        text = self.token('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        info = tokens.join_info(text)
        self.assertEqual((info['n'], info['k'], info['c']['a'], info['c']['p']), ('exit1', 'exit', self.ctl_address(), 8470))
        self.assertNotIn('edge.example.net', text, 'the token names no URL')
        secret, _ = tokens.parse(text)
        with self.e.ctl.connect() as conn:
            rows = conn.execute('SELECT token_hash, expires_at - created_at FROM edge_tokens WHERE name = ?', ('exit1',)).fetchall()
            dump = '\n'.join(conn.iterdump())
        self.assertEqual(rows[0][1], 24 * 3600)
        self.assertEqual(rows[0][0], tokens.hash_secret(secret))
        self.assertNotIn(secret, dump)
        priv, pub, psk = tokens.boot_keys(secret)
        self.assertEqual(edgenet.member(self.network(), 'exit1')['public_key'], pub)
        self.assertNotIn(priv, dump)
        self.assertNotIn(psk, dump)
        conf = edgenet.boot_conf(info, priv, psk)
        self.assertIn(f'PublicKey = {info["c"]["k"]}', conf)
        self.assertNotIn('Endpoint', conf, 'the exit waits for the controller to call')
        n = edgenode.join_with(self.e.root / 'node-exit1', text, self.e.root / 'root-exit1', '', run=Run(), factory=lambda u: self.tunnel,
                               sleep=lambda s: None, out=open('/dev/null', 'w'))
        self.assertEqual(n.name, 'exit1')
        self.assertNotEqual(edgenet.member(self.network(), 'exit1')['public_key'], pub, 'its own key replaces the bootstrap one')
        with self.assertRaises(edgenode.NodeError):
            edgenode.join(self.e.root / 'again', self.tunnel, text, self.e.root / 'root-again')

    def test_a_site_needs_an_exit_that_has_joined_and_dials_it(self):
        with self.assertRaises(tokens.TokenError) as cm:
            self.token('site1', 'site')
        self.assertIn('none has joined', str(cm.exception))
        with self.assertRaises(tokens.TokenError):
            self.token('exit1', 'exit')                       # no endpoint: the controller would not know where to call
        self.join_over('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        info = tokens.join_info(self.token('site1', 'site'))
        self.assertEqual((info['x']['n'], info['x']['e']), ('exit1', f'{EXIT1_PUBLIC}:{self.network()["port"]}'))
        self.assertIn(f'{info["c"]["a"]}/32', edgenet.boot_peer(info)['allowed'])

    def test_an_unused_tokens_member_goes_when_the_token_does(self):
        self.token('exit1', 'exit', endpoint=EXIT1_PUBLIC)
        self.assertTrue(edgenet.member(self.network(), 'exit1').get('boot'))
        with self.e.ctl.connect() as conn:
            with store.tx(conn):
                gone = bootstrap.prune(self.e.ctl, conn, int(time.time()) + 25 * 3600)
        self.assertEqual(gone, ['exit1'])
        self.assertEqual(edgenet.member(self.network(), 'exit1')['state'], 'revoked')

    def test_sf_managed_a_main_controllers_plan_makes_the_token_and_the_node_enrols_over_the_tunnel(self):
        with self.e.ctl.connect() as conn:
            plan = plans.make(self.e.ctl, conn, 'token-new', {'name': 'exit1', 'kind': 'exit', 'endpoint': EXIT1_PUBLIC}, 'admin:main', ALL)
            self.assertIn('over the edge network', json.dumps(plan['changes']))
            done = plans.apply(self.e.ctl, conn, plan['id'], 'admin:main', ALL, reconfirm='cli')
        text = done['shown_once']['token']
        self.assertTrue(text.startswith('sfe2.'))
        n = edgenode.join_with(self.e.root / 'node-exit1', text, self.e.root / 'root-exit1', '', run=Run(), factory=lambda u: self.tunnel,
                               sleep=lambda s: None, out=open('/dev/null', 'w'))
        self.assertEqual(n.state['controller_url'], f'https://{self.ctl_address()}:8470')
        with self.e.ctl.connect() as conn:
            plan = plans.make(self.e.ctl, conn, 'site-add', {'name': 'site1', 'allowed': ['192.168.1.10:443']}, 'admin:main', ALL)
            done = plans.apply(self.e.ctl, conn, plan['id'], 'admin:main', ALL, reconfirm='cli')
        self.assertEqual(tokens.join_info(done['shown_once']['token'])['x']['n'], 'exit1')

    def test_standalone_the_kit_names_no_url_and_its_tokens_enrol_over_the_tunnel(self):
        answers = {'url': 'https://edge.example.net:8443', 'exits': [{'name': 'exit1', 'address': EXIT1_PUBLIC}], 'sites': []}
        with self.e.ctl.connect() as conn:
            with self.assertRaises(standalone.KitError):
                standalone.check(conn, {**answers, 'sites': [{'name': 'site1', 'allow': ['192.168.1.10:443']}]})
            plan = plans.make(self.e.ctl, conn, 'deploy-kit', answers, 'test', ALL)
            kit = plans.apply(self.e.ctl, conn, plan['id'], 'test', ALL, reconfirm='cli')['shown_once']['kit']
        files = kit['exit exit1']
        self.assertNotIn('STORAGEFORGE_EDGE_URL', files['compose.yml'])
        self.assertNotIn('edge.example.net', '\n'.join(files.values()))
        compose = yaml.safe_load(files['compose.yml'])
        self.assertEqual(compose['services']['exit']['sysctls']['net.ipv4.ip_forward'], '1')
        text = re.search(r"cat > token <<'END'\n(.*)\nEND", files['setup.sh'])[1]
        n = edgenode.join_with(self.e.root / 'node-exit1', text, self.e.root / 'root-exit1', '', run=Run(), factory=lambda u: self.tunnel,
                               sleep=lambda s: None, out=open('/dev/null', 'w'))
        self.assertEqual(n.name, 'exit1')
        with self.e.ctl.connect() as conn:
            plan = plans.make(self.e.ctl, conn, 'deploy-kit', {'sites': [{'name': 'site1', 'allow': ['192.168.1.10:443']}]}, 'test', ALL)
            kit = plans.apply(self.e.ctl, conn, plan['id'], 'test', ALL, reconfirm='cli')['shown_once']['kit']
        files = kit['site site1']
        self.assertNotIn('STORAGEFORGE_EDGE_URL', files['compose.yml'])
        text = re.search(r"cat > token <<'END'\n(.*)\nEND", files['setup.sh'])[1]
        self.assertEqual(tokens.join_info(text)['x']['n'], 'exit1')
        n = edgenode.join_with(self.e.root / 'node-site1', text, self.e.root / 'root-site1', '', run=Run(), factory=lambda u: self.tunnel,
                               sleep=lambda s: None, out=open('/dev/null', 'w'))
        self.assertEqual(n.state['controller_url'], f'https://{self.ctl_address()}:8470')

    def test_before_the_link_has_joined_tokens_enrol_at_the_url_as_before(self):
        e = Edge()
        self.addCleanup(e.close)
        with e.ctl.connect() as conn:
            text = e.ctl.new_token(conn, 'exit1', 'exit', 'test', endpoint=EXIT1_PUBLIC)
        self.assertTrue(text.startswith('sfe1.'))
        with self.assertRaises(edgenode.NodeError) as cm:
            edgenode.join_with(e.root / 'n', text, e.root / 'r', '', run=Run())
        self.assertIn('STORAGEFORGE_EDGE_URL', str(cm.exception))


class Migration(unittest.TestCase):
    """Nodes enrolled at the URL before the controller had its link move over at their next bundle, and keep the URL only until
    a call over the edge network went through."""

    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.exit = self.e.join('exit1', 'exit')
        self.exit.state['controller_url'] = 'https://edge.example.net:8443'
        self.exit.save()
        with self.e.ctl.connect() as conn:
            net = edgenet.load(conn)
            edgenet.set_endpoint(net, 'exit1', EXIT1_PUBLIC)
            edgenet.save(conn, net)
        self.tunnel = client_transport(create_app(self.e.ctl, nodes_only=True).test_client())
        path = self.e.root / 'lt'
        bootstrap.link_token(self.e.ctl, path, int(time.time()))
        edgenode.join(self.e.root / 'node-link', self.tunnel, path.read_text(), self.e.root / 'root-link', 'https://edge:8471')

    def test_the_next_bundle_moves_it_and_the_url_is_dropped_after_the_first_call_over_the_tunnel(self):
        run = Run()
        got = self.exit.pull_once(self.e.transport, run=run)
        self.assertTrue(got['ok'], got)
        with self.e.ctl.connect() as conn:
            ctl = edgenet.controller_of(edgenet.load(conn))['address']
        self.assertEqual(self.exit.state['controller_url'], f'https://{ctl}:8470')
        self.assertEqual(self.exit.state['fallback_url'], 'https://edge.example.net:8443')
        with self.e.ctl.connect() as conn:
            alerts = [a['kind'] for a in monitor.evaluate(conn)]
        self.assertIn('node-public-url', alerts, 'a pull at the URL with the controller on the network is a finding')
        calls, switched = [], []
        self.exit.on_switched = lambda: switched.append(True)

        def factory(url):
            calls.append(url)
            if url.startswith('https://edge.example.net'):
                return self.e.transport
            if len(calls) < 3:
                def down(path, payload):
                    raise OSError('no route to host')
                return down
            return self.tunnel
        t = self.exit.transport(factory)
        self.assertTrue(self.exit.pull_once(t, run=run)['ok'])
        self.assertEqual(calls, [f'https://{ctl}:8470', 'https://edge.example.net:8443'], 'the URL only while the tunnel is not up')
        self.assertIn('fallback_url', self.exit.state)
        self.assertTrue(self.exit.pull_once(t, run=run)['ok'])
        self.assertNotIn('fallback_url', edgenode.Node(self.exit.path).state, 'dropped for good')
        self.assertEqual(switched, [True])
        status, answer = self.e.transport('/api/v1/bundle', self.exit.signed('bundle'))
        self.assertEqual(status, 403, 'once it has come over the tunnel, its URL is closed to it')
        self.assertIn('edge network only', answer['error'])


    def test_a_report_lost_with_the_tunnel_it_changed_is_told_at_the_next_pull(self):
        run = Run()

        def lossy(path, payload):
            if path == '/api/v1/report':
                raise OSError('the tunnel was re-keyed under it')
            return self.e.transport(path, payload)
        got = self.exit.pull_once(lossy, run=run)
        self.assertTrue(got['ok'] and not got['reported'], got)
        self.assertEqual(edgenode.Node(self.exit.path).state['unreported']['serial'], got['serial'], 'kept to tell later')
        self.assertTrue(self.exit.pull_once(self.e.transport, run=run)['ok'])
        self.assertNotIn('unreported', edgenode.Node(self.exit.path).state)
        with self.e.ctl.connect() as conn:
            applied = conn.execute('SELECT applied_serial FROM edge_nodes WHERE name = ?', ('exit1',)).fetchone()[0]
        self.assertEqual(applied, got['serial'])


class NodesListener(unittest.TestCase):
    def test_it_has_the_nodes_routes_and_nothing_else(self):
        e = Edge()
        self.addCleanup(e.close)
        c = create_app(e.ctl, nodes_only=True).test_client()
        self.assertEqual(c.get('/api/v1/health', base_url='https://localhost').status_code, 200)
        for path in ('/', '/api/sites', '/api/audit'):
            self.assertEqual(c.get(path, base_url='https://localhost').status_code, 404, path)
        self.assertEqual(c.post('/api/v1/admin', json={}, base_url='https://localhost').status_code, 404)


class NeverForwarded(unittest.TestCase):
    """A management port is never forwarded to an exit nor published by a node: 22, 8006, and the edge controller's 8470 and 8471."""

    def test_the_writer_refuses_every_management_port(self):
        self.assertEqual(set(composefiles.NEVER), {22, 8006, 8470, 8471})
        for port in composefiles.NEVER:
            with self.assertRaises(composefiles.DnatError, msg=port):
                composefiles.dnat_ruleset('vmbr0', '10.10.10.20', [port])
        text = composefiles.dnat_ruleset('vmbr0', '10.10.10.20', [53311], '203.0.113.7')
        self.assertNotRegex(text, r'dport (22|8006|8470|8471)\b')

    def test_a_plan_that_asks_for_the_controllers_port_is_refused(self):
        from storageforge_index import steps_edgeexit as se
        p = {'iface': 'vmbr0', 'exit': '10.10.10.20', 'wg_ports': '53311', 'public': '', 'rollback': '10', 'state': 'present', 'api_port': '8470'}
        with self.assertRaises(ValueError) as cm:
            se._validate_dnat(p, 'task 1')
        self.assertIn('never forwarded', str(cm.exception))
        self.assertIn('8470|8471', se.BASH, 'the host\'s own script refuses them too')

    def test_no_node_publishes_the_api_and_no_compose_file_forwards_it(self):
        def ports(text):
            return [str(p) for s in yaml.safe_load(text)['services'].values() for p in s.get('ports') or []]
        for text in (composefiles.exit_compose('', 'r/exit:1', 53311, devices_port=51821), composefiles.site_compose('', 'r/site:1'),
                     composefiles.exit_compose('', 'r/exit:1', 53311, dns=True),
                     (ROOT / 'docker/edge-exit/compose.yml').read_text().replace('${STORAGEFORGE_EDGE_WG_PORT:?set STORAGEFORGE_EDGE_WG_PORT to the edge network\'s port}', '53311'),
                     (ROOT / 'docker/edge-site/compose.yml').read_text()):
            for p in ports(text):
                self.assertNotRegex(p, r'(^|:)(22|8006|8470|8471)(/|:|$)', p)
        ctl = yaml.safe_load(composefiles.controller_compose('edge.example.net', '127.0.0.1', 8470, 'r/e:1', 'r/p:1', '', 'r/s:1'))
        self.assertEqual([p for s in ctl['services'].values() for p in s.get('ports') or []],
                         ['127.0.0.1:8470:8443', '127.0.0.1:53:5300/udp', '127.0.0.1:53:5300/tcp'],
                         'only the page, on the address it is bound to, and the LAN\'s nameserver (53, the hidden primary); the nodes\' '
                         'listener and the primary\'s API (8081, 8082 behind the link) publish nothing')
        for e in (composefiles.exit_compose('https://edge.example.net:8470', 'r/exit:1', 53311), composefiles.exit_compose('', 'r/exit:1', 53311)):
            self.assertEqual(yaml.safe_load(e)['services']['exit']['sysctls']['net.ipv4.ip_forward'], '1')


def _unshare_ok() -> bool:
    if not (shutil.which('unshare') and shutil.which('nft')):
        return False
    return subprocess.run(['unshare', '-rn', 'nft', 'list', 'ruleset'], capture_output=True, timeout=30).returncode == 0


class Firewalls(unittest.TestCase):
    """On every node, the controller's API is let out on the edge interface only, to the controller's address there."""
    CTL = ('10.77.0.1', 8470)
    IFACE = 'sfe-0a1b2c3d'

    def exit_rules(self):
        fw = {'iface': self.IFACE, 'wg_port': 53311, 'gate': None, 'stream': [], 'targets': [], 'banned': [], 'never_ban': [],
              'clients': None, 'controller': [self.CTL], 'controller_net': list(self.CTL), 'relay': ['10.77.0.9'], 'api_only': 8470}
        return cn.nft_ruleset(fw)

    def site_rules(self):
        t = {'site': 'site1', 'iface': self.IFACE, 'address': '10.77.0.9', 'listen': 53311, 'off': False,
             'exits': {'exit1': {'address': '10.77.0.2', 'endpoint': ('203.0.113.7', 53311)}}, 'forwards': []}
        return edgesites.nft_ruleset(t, [], ['192.0.2.53'], self.CTL)

    def link_rules(self):
        s = {'node': 'controller', 'iface': self.IFACE, 'address': self.CTL[0], 'port': 53311, 'peers': [('exit1', '203.0.113.7', 53311)],
             'api': self.CTL}
        return link.nft_ruleset(s, ('172.18.0.2', 8471), ['192.0.2.53'])

    def test_the_rules_bind_the_api_to_the_edge_interface(self):
        ex = self.exit_rules()
        self.assertIn(f'oifname != "{self.IFACE}" tcp dport 8470 counter name "dropped_out" drop', ex)
        site = self.site_rules()
        self.assertIn(f'oifname "{self.IFACE}" ip daddr 10.77.0.1 tcp dport 8470 counter accept', site)
        self.assertEqual(len(re.findall(r'daddr 10\.77\.0\.1 ', site)), 1, 'no other way out to the controller')
        lk = self.link_rules()
        self.assertIn(f'iifname "{self.IFACE}" ip daddr 10.77.0.1 tcp dport 8470 counter accept', lk)
        self.assertNotRegex(lk, r'(?m)^\t\t(?!iifname).*dport 8470 .*accept', 'the API is let in on the edge interface only')
        boot = cn.lockdown_ruleset({'i': self.IFACE, 'l': 53311, 'c': {'a': '10.77.0.1', 'p': 8470}})
        self.assertIn(f'oifname != "{self.IFACE}" tcp dport 8470', boot)
        info = {'n': 'site1', 'k': 'site', 'a': '10.77.0.9/16', 'i': self.IFACE, 'l': 53311, 'c': {'a': '10.77.0.1', 'p': 8470, 'k': 'x'},
                'x': {'n': 'exit1', 'k': 'y', 'e': '203.0.113.7:53311', 'a': '10.77.0.2'}}
        sboot = edgesites.lockdown_ruleset([], [], info)
        self.assertIn(f'oifname "{self.IFACE}" ip daddr 10.77.0.1 tcp dport 8470 counter accept', sboot)
        self.assertIn('ip daddr 203.0.113.7 udp dport 53311 udp sport 53311 counter accept', sboot)

    def test_a_site_reaches_its_relay_exit_even_when_it_serves_none_of_its_resources(self):
        net = edgesites.net_of(json.dumps({'version': 1, 'node': 'site1', 'iface': self.IFACE, 'address': '10.77.0.9', 'prefix': 16, 'port': 53311,
                                           'peers': [{'name': 'exit1', 'endpoint': '203.0.113.7:53311'}]}))
        rules = edgesites.lockdown_ruleset([], [], tunnel=self.CTL, net=net)
        self.assertIn('ip daddr 203.0.113.7 udp dport 53311 udp sport 53311 counter accept comment "WireGuard to exit exit1"', rules)
        self.assertIn(f'oifname "{self.IFACE}" ip daddr 10.77.0.1 tcp dport 8470', rules)

    @unittest.skipUnless(_unshare_ok(), 'needs unshare -rn and nft')
    def test_nft_checks_and_loads_each_in_a_namespace_of_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            sets = {'exit': self.exit_rules(), 'site': self.site_rules(), 'link': self.link_rules(),
                    'link-lockdown': link.nft_ruleset(None, ('172.18.0.2', 8471)),
                    'exit-boot': cn.lockdown_ruleset({'i': self.IFACE, 'l': 53311, 'c': {'a': '10.77.0.1', 'p': 8470}})}
            for name, text in sets.items():
                Path(d, f'{name}.nft').write_text(text)
                for how in ('-c -f', '-f'):
                    p = subprocess.run(['unshare', '-rn', 'nft', *how.split(), f'{d}/{name}.nft'], capture_output=True, text=True, timeout=60)
                    self.assertEqual(p.returncode, 0, f'{name} {how}: {p.stderr}')

    def test_the_link_passes_the_api_on_and_listens_on_the_edge_address_only(self):
        s = {'node': 'controller', 'iface': self.IFACE, 'address': self.CTL[0], 'port': 53311, 'peers': [], 'api': self.CTL}
        conf = link.nginx_conf(s, ('172.18.0.2', 8471), '/run/x')
        self.assertIn('listen 10.77.0.1:8470;', conf)
        self.assertIn('proxy_pass 172.18.0.2:8471;', conf)
        self.assertNotIn('ssl', conf, 'bytes only: TLS stays end to end')


if __name__ == '__main__':
    unittest.main()
