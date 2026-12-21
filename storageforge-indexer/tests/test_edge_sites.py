"""Sites and the site connector (the SF Edge design, phase 3): sites, their allow lists and targets as plans; targets.conf as each
site's bundle has it; the firewall made from it, deny by default both ways, with counters and rate-limited logs, checked by the
kernel's nft where it can be; the connector's check and reload; and the edge-site plan step against a stand-in docker."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from storageforge_edge import edgeexits, edgenet, edgesites, plans
from storageforge_edge import node as edgenode
from storageforge_edge import site as edgesite

from edgefake import Edge

ALL = frozenset({'view', 'audit', 'change', 'settings'})
ROOT = Path(__file__).resolve().parent.parent


def can_nft() -> bool:
    if not (shutil.which('unshare') and shutil.which('nft')):
        return False
    return subprocess.run(['unshare', '-rn', 'nft', 'list', 'ruleset'], capture_output=True).returncode == 0


NFT = can_nft()


def nft_check(text: str) -> subprocess.CompletedProcess:
    with tempfile.NamedTemporaryFile('w', suffix='.nft') as f:
        f.write(text)
        f.flush()
        return subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', f.name], capture_output=True, text=True)


class Targets(unittest.TestCase):
    def test_a_target_is_an_address_and_a_port_never_a_name(self):
        self.assertEqual(edgesites.parse_target('192.168.1.10:443'), ('192.168.1.10', 443, 'tcp'))
        self.assertEqual(edgesites.parse_target('[fd00::5]:53/udp'), ('fd00::5', 53, 'udp'))
        for bad in ('nas.lan:443', '192.168.1.10', '192.168.1.10:0', '192.168.1.10:70000', '127.0.0.1:80', '0.0.0.0:80',
                    '224.0.0.1:5353/udp', '192.168.1.10:443/sctp', 'fd00::5:53', '', '192.168.1.10:443\nforward x'):
            with self.assertRaises(edgesites.SiteError, msg=bad):
                edgesites.parse_target(bad)

    def test_an_allow_list_is_normalised_and_without_repeats(self):
        self.assertEqual(edgesites.parse_allowed('192.168.1.10:443, 192.168.1.10:443/tcp\n[fd00::5]:53/udp'),
                         ['192.168.1.10:443/tcp', '[fd00::5]:53/udp'])
        self.assertEqual(edgesites.parse_allowed(''), [])


class SiteCase(unittest.TestCase):
    """A controller with two exits joined, one of them with an endpoint, and a resource."""

    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.exits = {n: self.e.join(n, 'exit') for n in ('exit1', 'exit2')}
        self.plan('exit-endpoint', name='exit1', endpoint='203.0.113.7')
        self.plan('exit-endpoint', name='exit2', endpoint='198.51.100.9:51900')
        self.plan('resource-add', name='files', domain='files.example.org')

    def plan(self, kind, now=None, **params):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, kind, params, 'authelia:alice', ALL, now)
            return plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ALL, now, reconfirm='authelia-totp')

    def refused(self, kind, why, **params):
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, why):
            plans.make(self.e.ctl, conn, kind, params, 'authelia:alice', ALL)

    def add_site(self, name='home', allowed=('192.168.1.10:443', '192.168.1.53:53/udp')):
        token = self.plan('site-add', name=name, allowed=list(allowed))['shown_once']['token']
        node = edgenode.join(self.e.root / f'node-{name}', self.e.transport, token, self.e.root / f'root-{name}')
        return token, node

    def files_of(self, node):
        with self.e.ctl.connect() as conn:
            row = conn.execute('SELECT manifest FROM edge_bundles WHERE node = ? ORDER BY serial DESC LIMIT 1', (node,)).fetchone()
        return json.loads(row[0]) if row else None

    def targets_conf(self, node):
        m = self.files_of(node)
        f = next((f for f in m['files'] if f['path'] == edgesites.TARGETS_FILE), None) if m else None
        return f['content'] if f else None

    def listing(self, now=None):
        with self.e.ctl.connect() as conn:
            return {s['name']: s for s in edgesites.listing(conn, now)}


class Sites(SiteCase):
    def test_a_site_is_added_with_a_token_shown_once_and_its_connector_enrols_with_it(self):
        done = self.plan('site-add', name='home', host='nas.lan', allowed='192.168.1.10:443')
        token = done['shown_once']['token']
        self.assertTrue(token.startswith('sfe1.'))
        with self.e.ctl.connect() as conn:
            dump = '\n'.join(conn.iterdump())
        self.assertNotIn(token.split('.')[1], dump, 'only its hash is kept')
        self.assertNotIn(token.split('.')[1], json.dumps(done['plan']))
        self.assertEqual(self.listing()['home']['state'], 'pending')
        edgenode.join(self.e.root / 'node-home', self.e.transport, token, self.e.root / 'root-home')
        self.assertEqual(self.listing()['home']['state'], 'offline', 'enrolled, not pulled yet')
        self.assertIn(('authelia:alice', 'site-add', 'ok'), self.e.audit())
        self.refused('site-add', 'already', name='home')
        self.refused('site-add', 'enrolled as an exit', name='exit1')
        self.refused('site-add', 'another site runs on', name='office', host='nas.lan')

    def test_a_target_must_be_on_its_sites_allow_list_and_gets_a_port_of_its_own(self):
        self.add_site()
        self.plan('resource-add', name='dns', domain='dns.example.org', protocol='udp', port=5353)
        self.refused('target-add', 'not on home\'s allow list', resource='files', site='home', address='192.168.1.11', port=443)
        self.refused('target-add', 'not on home\'s allow list', resource='files', site='home', address='192.168.1.53', port=53)
        self.refused('target-add', 'not an IP address', resource='files', site='home', address='nas.lan', port=443)
        self.refused('target-add', 'no site', resource='files', site='office', address='192.168.1.10', port=443)
        a = self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        b = self.plan('target-add', resource='dns', site='home', address='192.168.1.53', port=53)
        self.assertEqual((a['plan']['result']['listen_port'], b['plan']['result']['listen_port']), (20000, 20001))
        self.refused('target-add', 'has that target already', resource='files', site='home', address='192.168.1.10', port=443)
        self.refused('site-allow', 'is a target of a resource', name='home', allowed=['192.168.1.53:53/udp'])
        self.plan('site-allow', name='home', allowed=['192.168.1.10:443', '192.168.1.53:53/udp', '192.168.1.20:22'])
        self.assertIn('192.168.1.20:22/tcp', self.listing()['home']['allowed'])

    def test_targets_conf_names_only_its_exits_and_targets_and_the_bundle_checks_and_reloads_it(self):
        _, node = self.add_site()
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        self.assertNotIn('\nforward ', self.targets_conf('home'), 'no exit yet: nothing may reach it')
        done = self.plan('resource-exit', name='files', exit='exit1', standby='exit2')
        self.assertIn('home', done['published']['made'])
        conf = self.targets_conf('home')
        t = edgesites.parse_targets(conf)
        with self.e.ctl.connect() as conn:
            network = edgenet.load(conn)
        self.assertEqual(t['site'], 'home')
        self.assertEqual(t['address'], edgenet.member(network, 'home')['address'])
        self.assertEqual(set(t['exits']), {'exit1', 'exit2'})
        self.assertEqual(t['exits']['exit1']['endpoint'], ('203.0.113.7', network['port']))
        self.assertEqual(t['exits']['exit2']['endpoint'], ('198.51.100.9', 51900))
        self.assertEqual(t['forwards'], [{'resource': 'files', 'proto': 'tcp', 'port': 20000, 'exits': ['exit1', 'exit2'],
                                          'address': '192.168.1.10', 'target_port': 443}])
        m = self.files_of('home')
        self.assertEqual((m['check'], m['reload']), (list(edgesites.CHECK), list(edgesites.RELOAD)))
        self.assertEqual(self.files_of('exit1')['check'], list(edgeexits.CHECK), 'an exit\'s bundle is not the connector\'s')
        self.assertTrue(any(f['path'] == 'exit/http/files.conf' for f in self.files_of('exit1')['files']))
        net = json.loads(next(f['content'] for f in m['files'] if f['path'] == edgenet.NET_FILE))
        self.assertEqual(sorted(p['name'] for p in net['peers']), ['exit1', 'exit2'])

    def test_the_exit_a_resource_is_served_from(self):
        self.refused('resource-exit', 'not an enrolled exit', name='files', exit='site9')
        self.refused('resource-exit', 'another exit than the exit', name='files', exit='exit1', standby='exit1')
        self.refused('resource-exit', 'goes with an exit', name='files', standby='exit2')
        self.refused('resource-exit', 'no resource', name='wiki', exit='exit1')
        self.plan('resource-exit', name='files', exit='exit1')
        self.refused('resource-exit', 'changes nothing', name='files', exit='exit1')
        self.plan('resource-exit', name='files', exit='')
        with self.e.ctl.connect() as conn:
            self.assertEqual(plans.current(conn, 'route:files')['exits'], '(none: it is not served)')

    def test_retiring_is_refused_while_a_resource_has_its_only_targets_there(self):
        _, home = self.add_site()
        _, office = self.add_site('office', ['10.1.0.10:443'])
        self.plan('resource-exit', name='files', exit='exit1')
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        self.refused('site-retire', 'its only targets on home', name='home')
        self.plan('target-add', resource='files', site='office', address='10.1.0.10', port=443)
        with self.e.ctl.connect() as conn:
            exit_peers = {p['name'] for p in edgenet.node_config(edgenet.load(conn), edgenet.links(conn), edgenet.psk_state(conn)['pairs'], 'exit1')['peers']}
        self.assertEqual(exit_peers, {'home', 'office', 'exit2'}, 'its sites, and the other exit')
        done = self.plan('site-retire', name='home')
        self.assertEqual(done['plan']['result'], {'targets_removed': 1})
        objects = [c['object'] for c in done['plan']['changes']]
        self.assertEqual(objects, ['site:home', 'target:files/home/192.168.1.10:443/tcp', 'node:home'])
        s = self.listing()['home']
        self.assertEqual((s['state'], s['targets'], s['host']), ('retired', [], None))
        with self.e.ctl.connect() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM edge_nodes WHERE name = 'home'").fetchone())
            self.assertEqual(edgenet.member(edgenet.load(conn), 'home')['state'], 'revoked')
        exit_net = json.loads(next(f['content'] for f in self.files_of('exit1')['files'] if f['path'] == edgenet.NET_FILE))
        self.assertEqual([p['name'] for p in exit_net['peers']], ['exit2', 'office'], 'the exit no longer peers with it (the other exit stays)')
        self.assertEqual(home.pull_once(self.e.transport)['ok'], False, 'its connector is no longer known')
        self.refused('site-retire', 'no site', name='home')
        self.plan('site-add', name='home', allowed=['192.168.1.10:443'])          # a retired name can be added again
        self.assertEqual(self.listing()['home']['state'], 'pending')

    def test_a_site_is_online_while_its_connector_pulls(self):
        _, node = self.add_site()
        node.pull_once(self.e.transport, run=lambda argv, cwd, env: (0, 'stand-in'))
        with self.e.ctl.connect() as conn:
            pulled = conn.execute("SELECT last_pull FROM edge_nodes WHERE name = 'home'").fetchone()[0]
        self.assertEqual(self.listing(pulled + 10)['home']['state'], 'online')
        self.assertEqual(self.listing(pulled + edgesites.ONLINE + 1)['home']['state'], 'offline')

    def test_the_page_lists_sites_and_targets_and_plans_them(self):
        b = self.e.browser('alice', 'operator')
        self.add_site()
        resp = b.post('/api/plans', {'kind': 'target-add', 'params': {'resource': 'files', 'site': 'home', 'address': '192.168.1.10', 'port': 443}})
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertEqual(resp.get_json()['changes'][0]['before'], None)
        viewer = self.e.browser('bob', 'viewer')
        data = viewer.get('/api/sites').get_json()
        self.assertEqual([s['name'] for s in data['sites']], ['home'])
        self.assertEqual(viewer.post('/api/plans', {'kind': 'site-add', 'params': {'name': 'x'}}).status_code, 403)
        page = b.get('/').get_data(as_text=True)
        self.assertIn('data-tab="sites"', page)
        self.assertIn('id="targets"', page)


class TargetsConf(unittest.TestCase):
    GOOD = ('site home\niface sfe-0a1b2c3d\naddress 172.22.208.3/20\nlisten 51830\n'
            'exit exit1 172.22.208.2 203.0.113.7:51830\nexit exit2 172.22.208.4 [2001:db8::9]:51831\n'
            'forward files tcp 20000 exit1,exit2 192.168.1.10:443\nforward dns udp 20001 exit1 [fd00::53]:53\n')

    def test_it_is_read_strictly(self):
        t = edgesites.parse_targets(self.GOOD)
        self.assertEqual((t['iface'], t['address'], t['prefix'], t['listen']), ('sfe-0a1b2c3d', '172.22.208.3', 20, 51830))
        self.assertEqual(t['exits']['exit2'], {'address': '172.22.208.4', 'endpoint': ('2001:db8::9', 51831)})
        for bad, why in (('forward wiki tcp 20002 exit9 192.168.1.11:80', 'not declared'),
                         ('forward wiki tcp 20000 exit1 192.168.1.11:80', 'twice'),
                         ('forward wiki tcp 20002 exit1 nas.lan:80', 'never a name'),
                         ('forward wiki tcp 20002 exit1 192.168.1.11:80; flush ruleset', 'not a line'),
                         ('include "/etc/passwd"', 'not a line'),
                         ('iface eth0', 'not a line'),
                         ('exit exit3 172.22.208.9 exit.example.org:51830', 'IP address'),
                         ('exit exit3 172.22.208.9 203.0.113.9', 'has a port')):
            with self.subTest(bad), self.assertRaisesRegex(edgesites.SiteError, why):
                edgesites.parse_targets(self.GOOD + bad + '\n')
        with self.assertRaisesRegex(edgesites.SiteError, 'no listen line'):
            edgesites.parse_targets('site home\niface sfe-0a1b2c3d\naddress 172.22.208.3/20\n')
        self.assertTrue(edgesites.parse_targets(edgesites.off_text('home'))['off'])
        with self.assertRaisesRegex(edgesites.SiteError, 'off goes with'):
            edgesites.parse_targets(edgesites.off_text('home') + 'exit exit1 172.22.208.2 -\n')

    def test_the_firewall_denies_by_default_both_ways_and_counts_and_logs_what_it_drops(self):
        t = edgesites.parse_targets(self.GOOD)
        rules = edgesites.nft_ruleset(t, [('10.0.0.5', 8470)], ['1.1.1.1'])
        for chain in ('input', 'output', 'forward'):
            body = rules.split(f'chain {chain} {{')[1].split('\t}')[0]
            self.assertIn('policy drop;', body, chain)
            self.assertIn(f'counter name "dropped_{"in" if chain == "input" else "out" if chain == "output" else "forward"}" drop', body)
            self.assertIn(f'limit rate {edgesites.LOG_RATE} log prefix', body, 'a drop is logged, at a limited rate')
            self.assertLess(body.index('log prefix'), body.rindex('counter name "dropped_'), 'logged, then counted and dropped')
        inp = rules.split('chain input {')[1].split('\t}')[0]
        out = rules.split('chain output {')[1].split('\t}')[0]
        accepts = [line.strip() for line in inp.splitlines() if line.strip().endswith('accept') or ' accept comment' in line]
        self.assertEqual(sum('iifname "sfe-0a1b2c3d"' in a for a in accepts), 3, 'files from both exits, dns from exit1 only')
        self.assertIn('iifname "sfe-0a1b2c3d" ip saddr 172.22.208.4 ip daddr 172.22.208.3 tcp dport 20000 counter accept', inp)
        self.assertNotIn('ip saddr 172.22.208.4 ip daddr 172.22.208.3 udp dport 20001', inp, 'dns is exit1\'s alone')
        self.assertIn('ip saddr 203.0.113.7 udp sport 51830 udp dport 51830 counter accept', inp)
        self.assertIn('ip daddr 192.168.1.10 tcp dport 443 counter accept', out)
        self.assertIn('ip6 daddr fd00::53 udp dport 53 counter accept', out)
        self.assertIn('ip daddr 10.0.0.5 tcp dport 8470 counter accept', out)
        self.assertNotIn('192.168.1.10', inp, 'a target is reached, never reaches in')
        self.assertNotIn('accept', rules.split('chain forward {')[1].split('\t}')[0], 'it never routes')
        lock = edgesites.lockdown_ruleset([('10.0.0.5', 8470)], [])
        lock_in = lock.split('chain input {')[1].split('\t}')[0]
        self.assertEqual([line.strip() for line in lock_in.splitlines() if 'accept' in line],
                         ['iif "lo" accept', 'ct state established,related accept',
                          'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept'])

    def test_nginx_listens_on_the_edge_address_only_and_lets_in_only_the_exits(self):
        conf = edgesites.nginx_conf(edgesites.parse_targets(self.GOOD), '/run/x', user='nobody nobody')
        self.assertIn('listen 172.22.208.3:20000;', conf)
        self.assertIn('listen 172.22.208.3:20001 udp;', conf)
        self.assertNotIn('listen 0.0.0.0', conf)
        self.assertNotIn('http {', conf)
        files = conf.split('server {')[1]
        self.assertEqual([line.strip() for line in files.splitlines() if line.strip().startswith(('allow', 'deny', 'proxy_pass'))],
                         ['allow 172.22.208.2;', 'allow 172.22.208.4;', 'deny all;', 'proxy_pass 192.168.1.10:443;'])
        self.assertIn('proxy_pass [fd00::53]:53;', conf)


@unittest.skipUnless(NFT, 'needs nft and a network namespace of the test\'s own (unshare -rn)')
class RealNft(unittest.TestCase):
    """The kernel's nft, in a network namespace of the test's own."""

    def test_nft_takes_the_ruleset_and_the_lockdown(self):
        t = edgesites.parse_targets(TargetsConf.GOOD)
        for text in (edgesites.nft_ruleset(t, [('10.0.0.5', 8470), ('fd00::1', 8470)], ['1.1.1.1', '2606:4700::1111']),
                     edgesites.lockdown_ruleset(), edgesites.nft_ruleset({**t, 'forwards': [], 'exits': {}})):
            got = nft_check(text)
            self.assertEqual(got.returncode, 0, got.stdout + got.stderr + text)

    def test_loaded_twice_it_replaces_itself_and_its_counters_are_there(self):
        text = edgesites.nft_ruleset(edgesites.parse_targets(TargetsConf.GOOD))
        with tempfile.NamedTemporaryFile('w', suffix='.nft') as f:
            f.write(text)
            f.flush()
            got = subprocess.run(['unshare', '-rn', 'sh', '-c', f'nft -f {f.name} && nft -f {f.name} && nft -j list counters table inet {edgesites.TABLE}'],
                                 capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)
        names = sorted(c['counter']['name'] for c in json.loads(got.stdout)['nftables'] if 'counter' in c)
        self.assertEqual(names, ['dropped_forward', 'dropped_in', 'dropped_out'])


class Connector(unittest.TestCase):
    """storageforge-edge-site's check and reload, with stand-in nft and nginx that write down what they were given."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        (self.d / 'bin').mkdir()
        (self.d / 'run').mkdir()
        self.stub('nft', f'echo "nft $*" >>{self.d}/calls\nfor a; do f=$a; done\ncp "$f" {self.d}/last.nft\n[ ! -e {self.d}/nft-fails ]')
        self.stub('nginx', f'echo "nginx $*" >>{self.d}/calls\n[ ! -e {self.d}/nginx-fails ]')
        env = {'STORAGEFORGE_EDGE_SITE_RUN': str(self.d / 'run'), 'STORAGEFORGE_EDGE_SITE_NFT': str(self.d / 'bin' / 'nft'),
               'STORAGEFORGE_EDGE_SITE_NGINX': str(self.d / 'bin' / 'nginx')}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stub(self, name, body):
        p = self.d / 'bin' / name
        p.write_text('#!/bin/sh\n' + body + '\n')
        p.chmod(0o755)

    def calls(self):
        p = self.d / 'calls'
        return p.read_text().splitlines() if p.exists() else []

    def test_check_reads_targets_conf_and_has_nft_and_nginx_check_what_it_makes(self):
        staged = self.d / 'staged'
        staged.mkdir()
        (staged / 'targets.conf').write_text(TargetsConf.GOOD)
        ok, said = edgesite.check(staged, self.d / 'state')
        self.assertTrue(ok, said)
        self.assertIn('nft -c passed', said)
        self.assertIn('nginx -t passed', said)
        self.assertEqual([c.split()[:3] for c in self.calls()], [['nft', '-c', '-f'], ['nginx', '-e', 'stderr']])
        self.assertIn('table inet storageforge_edge_site', (self.d / 'last.nft').read_text())
        self.assertEqual([p.name for p in (self.d / 'run').iterdir()], [], 'nothing is left of the check')
        (self.d / 'nft-fails').touch()
        ok, said = edgesite.check(staged, self.d / 'state')
        self.assertFalse(ok)
        self.assertIn('refused by nft -c', said)
        (staged / 'targets.conf').write_text('site home\n')
        self.assertFalse(edgesite.check(staged, self.d / 'state')[0])

    def test_reload_loads_the_firewall_first_then_tells_nginx(self):
        root = self.d / 'root'
        (root / 'current').mkdir(parents=True)
        (root / 'current' / 'targets.conf').write_text(TargetsConf.GOOD)
        ok, said = edgesite.reload(self.d / 'state', root)
        self.assertTrue(ok, said)
        self.assertIn('not running yet', said)
        self.assertIn('listen 172.22.208.3:20000;', (self.d / 'run' / 'nginx.conf').read_text())
        (self.d / 'run' / 'nginx.pid').write_text(f'{os.getpid()}\n')
        ok, said = edgesite.reload(self.d / 'state', root)
        self.assertTrue(ok, said)
        self.assertEqual([c.split()[0] + ' ' + c.split()[-1] for c in self.calls()][-2:], [f'nft {self.d}/run/ruleset.nft', 'nginx reload'])
        (self.d / 'nft-fails').touch()
        os.remove(self.d / 'calls')
        ok, said = edgesite.reload(self.d / 'state', root)
        self.assertFalse(ok)
        self.assertEqual([c.split()[0] for c in self.calls()], ['nft'], 'nginx is not told of targets the firewall does not have')
        (root / 'current' / 'targets.conf').write_text(edgesites.off_text('home'))
        os.remove(self.d / 'nft-fails')
        self.assertTrue(edgesite.reload(self.d / 'state', root)[0])
        self.assertNotIn('dport 20000', (self.d / 'last.nft').read_text(), 'off: the lockdown')
        self.assertNotIn('server {', (self.d / 'run' / 'nginx.conf').read_text())

    def test_the_addresses_it_may_reach_besides_its_targets(self):
        self.assertEqual(edgesite.controller_addresses('https://10.0.0.5:8470'), [('10.0.0.5', 8470)])
        self.assertEqual(edgesite.controller_addresses('https://[fd00::1]'), [('fd00::1', 443)])
        self.assertEqual(edgesite.controller_addresses(''), [])
        conf = self.d / 'resolv.conf'
        conf.write_text('nameserver 127.0.0.11\nnameserver 192.168.1.1\nnameserver 192.168.1.1\noptions ndots:0\nnameserver nope\n')
        self.assertEqual(edgesite.resolvers(str(conf)), ['192.168.1.1'])

    def test_a_site_node_applies_its_bundle_through_the_connectors_check_and_reload(self):
        """End to end: the controller publishes, the site's node pulls, and the bundle's check and reload are the real command
        (its module), with ip and wg and nft and nginx as stand-ins."""
        from test_edge_net import FakeIp
        e = Edge()
        self.addCleanup(e.close)
        e.join('exit1', 'exit')
        with e.ctl.connect() as conn:
            for kind, params in (('exit-endpoint', {'name': 'exit1', 'endpoint': '203.0.113.7'}),
                                 ('resource-add', {'name': 'files', 'domain': 'files.example.org'}),
                                 ('resource-exit', {'name': 'files', 'exit': 'exit1'}),
                                 ('site-add', {'name': 'home', 'allowed': ['192.168.1.10:443']})):
                done = plans.apply(e.ctl, conn, plans.make(e.ctl, conn, kind, params, 't', ALL)['id'], 't', ALL)
        node = edgenode.join(e.root / 'node-home', e.transport, done['shown_once']['token'], e.root / 'root-home')
        with e.ctl.connect() as conn:
            plans.apply(e.ctl, conn, plans.make(e.ctl, conn, 'target-add', {'resource': 'files', 'site': 'home', 'address': '192.168.1.10', 'port': 443},
                                                't', ALL)['id'], 't', ALL)
        ip = FakeIp()

        def run(argv, cwd, env):
            if argv[0] == 'storageforge-edge-site':
                argv = [sys.executable, '-m', 'storageforge_edge.site', '--state', str(e.root / 'node-home'), *argv[1:]]
                return edgenode.run_command(argv, cwd, {**env, 'PYTHONPATH': str(ROOT)})
            return ip(argv, cwd, env)
        result = node.pull_once(e.transport, run=run)
        self.assertTrue(result['ok'], result)
        self.assertIn('dport 20000', (self.d / 'last.nft').read_text())
        self.assertIn('ip daddr 192.168.1.10 tcp dport 443 counter accept', (self.d / 'last.nft').read_text())
        self.assertEqual([c.split()[:2] for c in self.calls()], [['nft', '-c'], ['nginx', '-e'], ['nft', '-f']])
        (self.d / 'nft-fails').touch()
        with e.ctl.connect() as conn:
            plans.apply(e.ctl, conn, plans.make(e.ctl, conn, 'target-remove', {'resource': 'files', 'site': 'home', 'address': '192.168.1.10', 'port': 443},
                                                't', ALL)['id'], 't', ALL)
        before = os.readlink(e.root / 'root-home' / 'current')
        result = node.pull_once(e.transport, run=run)
        self.assertFalse(result['ok'])
        self.assertIn('the old files are kept', result['reason'])
        self.assertEqual(os.readlink(e.root / 'root-home' / 'current'), before)


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class Step(unittest.TestCase):
    """t_edge_site and t_edge_site_purge against a stand-in docker, on a PATH with no real docker or git on it."""

    TOKEN = 'sfe1.' + 'A' * 43 + '.' + 'b' * 64

    def setUp(self):
        from storageforge_index import steps_edge, steps_tunnels      # noqa: F401  (registers the steps)
        self.steps_edge, self.steps_tunnels = steps_edge, steps_tunnels
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ('bin', 'secrets', 'site', 'fake', 'sys'):
            (self.d / name).mkdir()
        for tool in ('cat', 'chmod', 'cp', 'mkdir', 'mv', 'rm', 'tr', 'grep', 'sleep', 'uname', 'env', 'touch', 'ls'):
            src = shutil.which(tool)
            if src:
                (self.d / 'sys' / tool).symlink_to(src)
        fake = self.d / 'fake'
        (self.d / 'bin' / 'docker').write_text(f'''#!/bin/bash
echo "docker $*" >>{fake}/calls
case "$1 $2" in
  "compose version") exit 0 ;;
  "volume inspect") [ -e {fake}/vol-$3 ] ;;
  "volume rm") rm -f {fake}/vol-$3 ;;
  compose*) case " $* " in
      *" ps "*) [ -e {fake}/running ] && echo abc123; exit 0 ;;
      *" up "*) [ -e {fake}/up-fails ] && exit 1; [ -e {fake}/ports-taken ] && grep -q 10053 "$5" && {{ rm -f {fake}/running; exit 1; }}
        [ -e {fake}/falls-over ] || touch {fake}/running; touch {fake}/vol-sf-edge-site_state {fake}/vol-sf-edge-site_root ;;
      *" down "*) rm -f {fake}/running ;;
    esac ;;
esac
''')
        (self.d / 'bin' / 'docker').chmod(0o755)

    def step(self, apply, fn, *args, docker=True):
        from test_tunnel_exposure import HARNESS
        call = fn + ' ' + ' '.join(f"'{a}'" for a in args)
        path = (f'{self.d}/bin:' if docker else '') + f'{self.d}/sys'
        env = {'PATH': path, 'SF_SECRET_DIR': str(self.d / 'secrets'), 'SF_EDGE_SITE_DIR': str(self.d / 'site'), 'SF_TUNNEL_WAIT': '0',
               'HOME': str(self.d)}
        script = HARNESS + f'APPLY={int(apply)}\n' + self.steps_tunnels.BASH + self.steps_edge.BASH + '\n' + call + '\nexit $((PROBLEMS > 0))\n'
        got = subprocess.run([shutil.which('bash'), '-c', script], capture_output=True, text=True, timeout=60, env=env)
        return got.returncode, got.stdout + got.stderr

    def calls(self):
        p = self.d / 'fake' / 'calls'
        return p.read_text() if p.exists() else ''

    def present(self, apply=True):
        return self.step(apply, 't_edge_site', 'edge-token', 'https://edge.example.net:8470', 'registry.example.net/edgesite:1', 'present')

    def test_the_token_is_kept_where_only_root_reads_it_and_is_on_no_command_line(self):
        code, out = self.present()
        self.assertIn('conflict: no site enrolment token at', out)
        (self.d / 'secrets' / 'edge-token').write_text(self.TOKEN + '\n')
        code, out = self.present(apply=False)
        self.assertIn('would: run the site connector', out)
        self.assertEqual(self.calls().count('up'), 0)
        self.assertFalse((self.d / 'site' / 'compose.yml').exists())
        code, out = self.present()
        self.assertEqual(code, 0, out)
        self.assertIn('ok: the site connector runs here', out)
        token = self.d / 'site' / 'token'
        self.assertEqual(token.read_text(), self.TOKEN)
        self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.d / 'site').stat().st_mode), 0o700)
        self.assertFalse((self.d / 'secrets' / 'edge-token').exists(), 'the delivered copy is removed')
        compose = (self.d / 'site' / 'compose.yml').read_text()
        self.assertIn('image: registry.example.net/edgesite:1', compose)
        self.assertIn('cap_drop: [ALL]', compose)
        self.assertIn('cap_add: [NET_ADMIN, SETUID, SETGID]', compose)
        self.assertIn('read_only: true', compose)
        self.assertIn(f'file: {self.d}/site/token', compose)
        self.assertNotIn('ports:', compose)
        for text in (compose, out, self.calls()):
            self.assertNotIn(self.TOKEN, text)
        self.assertIn('compose -p sf-edge-site', self.calls())
        code, out = self.present()
        self.assertEqual(code, 0, out)
        self.assertIn('ok: the site connector runs here (registry.example.net/edgesite:1)', out)
        self.assertEqual(self.calls().count(' up '), 1, 'a rerun with it running changes nothing')

    def test_a_token_that_is_not_one_line_is_refused_and_one_that_falls_over_is_said(self):
        (self.d / 'secrets' / 'edge-token').write_text(self.TOKEN + '\nflush ruleset\n')
        code, out = self.present()
        self.assertIn('does not hold an enrolment token', out)
        self.assertFalse((self.d / 'site' / 'token').exists())
        (self.d / 'secrets' / 'edge-token').write_text(self.TOKEN + '\n')
        (self.d / 'fake' / 'falls-over').touch()
        code, out = self.present()
        self.assertEqual(code, 1)
        self.assertIn('did not stay running', out)
        self.assertTrue((self.d / 'secrets' / 'edge-token').exists(), 'kept for the next run')

    def test_absent_keeps_the_keys_and_purge_removes_them_only_after(self):
        (self.d / 'secrets' / 'edge-token').write_text(self.TOKEN + '\n')
        self.assertEqual(self.present()[0], 0)
        code, out = self.step(True, 't_edge_site_purge', 'sf-edge-site')
        self.assertIn('still set up here', out)
        self.assertNotIn('volume rm', self.calls())
        code, out = self.step(True, 't_edge_site', 'edge-token', 'https://edge.example.net:8470', 'img', 'absent')
        self.assertEqual(code, 0, out)
        self.assertIn('Its keys stay in the volume sf-edge-site_state', out)
        self.assertFalse((self.d / 'site' / 'token').exists())
        self.assertFalse((self.d / 'site' / 'compose.yml').exists())
        self.assertNotIn('volume rm', self.calls())
        self.assertNotIn(' -v', self.calls().split('down')[1].splitlines()[0], 'down keeps the volumes')
        self.assertIn('no site connector started', self.step(True, 't_edge_site', 'edge-token', 'u', 'img', 'absent')[1])
        code, out = self.step(True, 't_edge_site_purge', 'other')
        self.assertIn('only the compose project sf-edge-site', out)
        code, out = self.step(True, 't_edge_site_purge', 'sf-edge-site')
        self.assertEqual(code, 0, out)
        self.assertIn('volume rm sf-edge-site_state', self.calls())
        self.assertIn('no volume of the site connector', self.step(True, 't_edge_site_purge', 'sf-edge-site')[1])

    def test_with_dns_bind_it_says_the_ports_it_opens_and_puts_the_previous_file_back_when_they_are_taken(self):
        (self.d / 'secrets' / 'edge-token').write_text(self.TOKEN + '\n')
        self.assertEqual(self.present()[0], 0)
        before = (self.d / 'site' / 'compose.yml').read_text()
        dns = ('edge-token', 'https://edge.example.net:8470', 'registry.example.net/edgesite:1', 'present', '192.168.1.5', '8853')
        code, out = self.step(False, 't_edge_site', *dns)
        self.assertIn('publishes the LAN DNS on 192.168.1.5: 53 (udp, tcp), 853 and 8853 (tcp)', out)
        self.assertNotIn('opens no port', out)
        (self.d / 'fake' / 'ports-taken').touch()
        code, out = self.step(True, 't_edge_site', *dns)
        self.assertEqual(code, 1)
        self.assertIn('docker compose up failed', out)
        self.assertIn('the previous compose file is back', out)
        self.assertEqual((self.d / 'site' / 'compose.yml').read_text(), before, 'the file that ran is back')
        self.assertFalse((self.d / 'site' / 'compose.yml.prev').exists())
        self.assertTrue((self.d / 'fake' / 'running').exists(), 'and its connector runs again')
        (self.d / 'fake' / 'ports-taken').unlink()
        code, out = self.step(True, 't_edge_site', *dns)
        self.assertEqual(code, 0, out)
        self.assertIn('192.168.1.5:53:10053/udp', (self.d / 'site' / 'compose.yml').read_text())
        self.assertFalse((self.d / 'site' / 'compose.yml.prev').exists(), 'kept only until the new one runs')
        code, out = self.step(True, 't_edge_site', *dns[:4], 'fd00::5', '8853')
        self.assertIn('IPv4', out)

    def test_without_docker_it_says_so(self):
        (self.d / 'secrets' / 'edge-token').write_text(self.TOKEN + '\n')
        code, out = self.step(True, 't_edge_site', 'edge-token', 'https://e.example.net', 'img', 'present', docker=False)
        self.assertEqual(code, 1)
        self.assertIn('Docker is not installed', out)

    def test_registered_with_a_check_that_names_the_secret_and_an_export_without_it(self):
        from storageforge_index import changes
        self.assertIn('edge-site', changes.TYPES)
        self.assertTrue(changes.TYPES['edge-site-purge']['destructive'])
        said = []
        p = {'secret': 'edge-token', 'url': 'http://edge.example.net', 'image': 'img:1', 'state': 'present'}
        changes.EXTRA['edge-site']['check'](None, None, {'name': 'nas'}, p, lambda level, text: said.append((level, text)))
        self.assertIn('crit', [lvl for lvl, _ in said], 'http is not the controller')
        self.assertTrue(any('vault send-secret edge-token --host nas' in t for _, t in said))
        task = {'id': 't1', 'type': 'edge-site', 'host': 'nas', 'params': {**p, 'url': 'https://edge.example.net:8470'}}
        rendered = json.dumps(changes.EXTRA['edge-site']['ansible'](task))
        self.assertIn('t_edge_site', rendered)
        self.assertNotIn("'", self.steps_edge.BASH, 'no apostrophes in the script text')


class Brand(SiteCase):
    def test_the_sites_page_and_its_answers_name_no_product(self):
        from test_edge_brand import hits
        self.add_site()
        self.plan('resource-exit', name='files', exit='exit1')
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        b = self.e.browser('alice', 'admin')
        for path in ('/api/sites', '/api/resources', '/api/plans', '/api/audit', '/'):
            self.assertEqual(hits(b.get(path).get_data(as_text=True)), [], path)
        conf = self.targets_conf('home')
        t = edgesites.parse_targets(conf)
        for text in (conf, edgesites.nft_ruleset(t), edgesites.nginx_conf(t, '/run/x')):
            self.assertEqual(hits(text.replace(edgesites.TABLE, '')), [], 'what the connector logs and shows names no product')


if __name__ == '__main__':
    unittest.main()
