"""The exit, short of a real nginx (test_edge_exit_image.py has that): the controller's plans for rules, rule lists and ACME settings and
the bundle they publish to an exit; the exit's own work on a set (rendering it, the WAF's detect window ending, the certificates,
DB-IP, CrowdSec's bans, 14 days of logs). No test here loads a firewall on this machine: nft is only run as `unshare -rn nft`, in a
network namespace of the test's own."""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_edge import compile_nginx as cn
from storageforge_edge import edgeexits, edgesites, plans, resourceexits
from storageforge_edge import exit as ex

from test_edge_sites import ALL, NFT, SiteCase


class ExitPlans(SiteCase):
    """Rules, lists and ACME settings planned on the controller, and what exit1 gets for them."""

    def setUp(self):
        super().setUp()
        _, self.node = self.add_site()
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443, weight=2)
        self.plan('resource-exit', name='files', exit='exit1', standby='exit2')

    def exit_files(self, node='exit1'):
        m = self.files_of(node)
        return {f['path'][5:]: f['content'] for f in m['files'] if f['path'].startswith('exit/')}, m

    def make(self, kind, **params):
        with self.e.ctl.connect() as conn:
            return plans.make(self.e.ctl, conn, kind, params, 'authelia:alice', ALL)

    def test_a_published_resource_serves_nobody_until_a_rule_allows_and_the_bundle_checks_with_the_exit(self):
        files, m = self.exit_files()
        self.assertEqual((m['check'], m['reload']), (list(edgeexits.CHECK), list(edgeexits.RELOAD)))
        self.assertIn('default deny;', files['http/files.conf'])
        self.assertNotIn(' allow;', files['http/files.conf'])
        self.assertIn('weight=2 max_fails=3', files['http/files.conf'])
        self.assertEqual(json.loads(files['certs.json'])['domains'], [{'domain': 'files.example.org', 'role': 'exit'}])
        self.assertEqual(json.loads(self.exit_files('exit2')[0]['certs.json'])['domains'], [{'domain': 'files.example.org', 'role': 'standby'}])
        fw = json.loads(files['firewall.json'])
        self.assertEqual(fw['gate'], [['198.51.100.9/32'], []],
                         'no rule allows anyone: 443 is closed to everyone in the firewall too, but the other exit, which probes it')

        p = self.make('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}])
        self.assertEqual(p['changes'][0]['after']['then'], 'deny')
        done = self.plan('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}])
        self.assertIn('exit1', done['published']['made'])
        files, _ = self.exit_files()
        self.assertIn('192.0.2.0/24 1;', files['http/files.conf'])
        self.assertIn('"~^1" allow;', files['http/files.conf'])
        self.assertEqual(json.loads(files['firewall.json'])['gate'], [['192.0.2.0/24', '198.51.100.9/32'], []])
        self.assertIn(('authelia:alice', 'rules-set', 'ok'), self.e.audit())

    def test_public_to_everyone_is_marked_in_the_plan(self):
        p = self.make('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['any']}}])
        after = p['changes'][0]['after']
        self.assertIn('public to everyone', after['access'])
        self.assertTrue(any('public to everyone' in f for f in after['findings']))
        wide = self.make('rules-set', resource='files', rules=[{'action': 'allow-no-login', 'match': {'source': ['192.0.2.1']}}])
        self.assertTrue(any('every path' in f or 'path' in f for f in wide['changes'][0]['after']['findings']))

    def test_a_bad_rule_is_refused_and_a_tcp_resource_takes_no_path(self):
        self.refused('rules-set', 'where it comes from', resource='files', rules=[{'action': 'allow', 'match': {}}])
        self.refused('rules-set', 'no list', resource='files', rules=[{'action': 'allow', 'match': {'source': ['@nope']}}])
        self.plan('resource-add', name='ssh', domain='ssh.example.org', protocol='tcp', port=2222)
        self.refused('rules-set', 'path', resource='ssh', rules=[{'action': 'allow', 'match': {'source': ['any'], 'path': '/x'}}])
        self.refused('resource-add', 'port', name='ssh2', domain='ssh2.example.org', protocol='tcp', port=443)
        self.refused('resource-add', 'another resource', name='ssh2', domain='ssh2.example.org', protocol='tcp', port=2222)
        self.refused('resource-add', 'no port of its own', name='web', domain='web.example.org', port=8443)

    def test_a_list_changes_every_resource_that_names_it_and_is_kept_while_named(self):
        self.plan('list-set', name='office', entries=['192.0.2.0/24'], comment='the office')
        self.plan('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['@office']}}])
        done = self.plan('list-set', name='office', entries=['198.51.100.0/24', 'country:DE'])
        self.assertIn('exit1', done['published']['made'])
        files, _ = self.exit_files()
        self.assertIn('198.51.100.0/24 1;', files['http/files.conf'])
        self.assertNotIn('192.0.2.0/24', files['http/files.conf'])
        self.assertIsNone(json.loads(files['firewall.json'])['gate'], 'a country: nftables cannot tell, nginx decides')
        self.refused('list-remove', 'named by the rules of files', name='office')
        self.plan('rules-set', resource='files', rules=[])
        self.plan('list-remove', name='office')
        with self.e.ctl.connect() as conn:
            self.assertEqual(edgeexits.lists_of(conn), {})

    def test_waf_settings_and_balance(self):
        self.plan('resource-change', name='files', paranoia=2, exclusions=[942100], rate_limit='5r/s', balance='least_conn')
        files, _ = self.exit_files()
        self.assertIn('tx.blocking_paranoia_level=2', files['modsec/files.conf'])
        self.assertIn('SecRuleRemoveById 942100', files['modsec/files.conf'])
        self.assertIn('rate=5r/s', files['http/files.conf'])
        self.assertIn('least_conn;', files['http/files.conf'])
        self.refused('resource-change', 'balance', name='files', balance='random')
        self.refused('resource-change', 'paranoia', name='files', paranoia=5)
        self.plan('resource-change', name='files', balance='ip_hash')
        self.plan('site-allow', name='home', allowed=['192.168.1.10:443', '192.168.1.53:53/udp', '192.168.1.11:443'])
        self.refused('target-add', 'ip_hash', resource='files', site='home', address='192.168.1.11', port=443, backup=True)
        self.plan('resource-change', name='files', balance='round_robin')
        self.plan('target-add', resource='files', site='home', address='192.168.1.11', port=443, backup=True)
        self.assertRegex(self.exit_files()[0]['http/files.conf'], r'server [0-9.]+:20001 weight=1 max_fails=3 fail_timeout=30s backup;')

    def test_http_and_https_change_one_for_the_other_keeping_exits_targets_and_rules(self):
        self.plan('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}])
        self.assertIn('proxy_ssl_server_name on;', self.exit_files()[0]['http/files.conf'], 'https: the exit speaks TLS to its targets')
        p = self.make('resource-change', name='files', protocol='http')
        self.assertEqual((p['changes'][0]['before']['protocol'], p['changes'][0]['after']['protocol']), ('https', 'http'))
        self.assertIn('the exit speaks http to its targets', p['summary'])
        with self.e.ctl.connect() as conn:
            done = plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')
            exits = resourceexits.exits_of(conn, 'files')
            targets = edgesites.targets(conn, resource='files')
        self.assertIn('exit1', done['published']['made'])
        self.assertEqual([(x['exit'], x['role']) for x in exits], [('exit1', 'active'), ('exit2', 'standby')])
        self.assertEqual([(t['address'], t['port'], t['weight']) for t in targets], [('192.168.1.10', 443, 2)])
        conf = self.exit_files()[0]['http/files.conf']
        self.assertNotIn('proxy_ssl', conf)
        self.assertIn('192.0.2.0/24 1;', conf, 'its rules are kept')
        self.assertIn('weight=2 max_fails=3', conf, 'its target is kept')
        self.assertIn('listen 443 ssl;', conf, 'visitors still reach it over HTTPS')
        self.plan('resource-change', name='files', protocol='https')
        self.assertIn('proxy_ssl_server_name on;', self.exit_files()[0]['http/files.conf'])
        self.refused('resource-change', 'changes nothing', name='files', protocol='https')
        self.refused('resource-change', 'one of http, https, tcp, udp', name='files', protocol='ftp')
        self.refused('resource-change', 'Remove it and add it again as tcp', name='files', protocol='tcp')

    def test_tcp_and_udp_change_one_for_the_other_when_its_port_and_targets_allow_it(self):
        self.plan('site-allow', name='home', allowed=['192.168.1.10:443', '192.168.1.53:53/udp', '192.168.1.53:53'])
        self.plan('resource-add', name='dns', domain='dns.example.org', protocol='tcp', port=5353)
        self.plan('target-add', resource='dns', site='home', address='192.168.1.53', port=53)
        self.plan('resource-exit', name='dns', exit='exit1')
        self.plan('rules-set', resource='dns', rules=[{'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}])
        self.refused('resource-change', 'Remove it and add it again as https', name='dns', protocol='https')
        self.plan('resource-change', name='dns', protocol='udp')
        self.assertIn('listen 5353 udp;', self.exit_files()[0]['stream/dns.conf'])
        self.assertIn('192.0.2.0/24', self.exit_files()[0]['stream/dns.conf'], 'its rules are kept')
        self.assertRegex(self.targets_conf('home'), r'forward dns udp \d+ .* 192\.168\.1\.53:53')
        self.plan('resource-change', name='dns', protocol='tcp')
        # the target on the allow list as tcp only: udp is refused, and so is a plan made before the allow list changed
        early = self.make('resource-change', name='dns', protocol='udp')
        self.plan('site-allow', name='home', allowed=['192.168.1.10:443', '192.168.1.53:53'])
        self.refused('resource-change', r'192\.168\.1\.53:53/udp is not on home\'s allow list', name='dns', protocol='udp')
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'could not be applied'):
            plans.apply(self.e.ctl, conn, early['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')
        with self.e.ctl.connect() as conn:
            self.assertEqual(conn.execute("SELECT protocol FROM edge_resources WHERE name = 'dns'").fetchone()[0], 'tcp')
        self.plan('site-allow', name='home', allowed=['192.168.1.10:443', '192.168.1.53:53', '192.168.1.53:53/udp'])
        self.plan('resource-add', name='dns2', domain='dns2.example.org', protocol='udp', port=5353)
        self.refused('resource-change', 'udp port 5353 is another resource', name='dns', protocol='udp')

    def test_an_allow_list_or_target_planned_before_a_protocol_switch_is_checked_again_when_applied(self):
        self.plan('site-allow', name='home', allowed=['192.168.1.10:443', '192.168.1.53:53/udp', '192.168.1.53:53', '192.168.1.54:53'])
        self.plan('resource-add', name='dns', domain='dns.example.org', protocol='tcp', port=5353)
        self.plan('target-add', resource='dns', site='home', address='192.168.1.53', port=53)
        self.plan('resource-exit', name='dns', exit='exit1')
        drop_udp = self.make('site-allow', name='home', allowed=['192.168.1.10:443', '192.168.1.53:53', '192.168.1.54:53'])
        add_54 = self.make('target-add', resource='dns', site='home', address='192.168.1.54', port=53)
        self.plan('resource-change', name='dns', protocol='udp')
        for early in (drop_udp, add_54):         # each was fine for tcp; for udp it would forward what the site does not allow
            with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'could not be applied'):
                plans.apply(self.e.ctl, conn, early['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')
        conf = self.targets_conf('home')
        self.assertNotIn('192.168.1.54:53', conf)
        self.assertRegex(conf, r'forward dns udp \d+ .* 192\.168\.1\.53:53')
        with self.e.ctl.connect() as conn:
            self.assertIn('192.168.1.53:53/udp', json.loads(conn.execute(
                "SELECT allowed_targets_json FROM edge_sites WHERE name = 'home'").fetchone()[0]))

    def test_acme_settings_need_the_settings_right_and_reach_the_exit(self):
        with self.e.ctl.connect() as conn, self.assertRaises(plans.PlanError) as cm:
            plans.make(self.e.ctl, conn, 'acme-set', {'email': 'ops@example.org'}, 'authelia:bob', ('view', 'change'))
        self.assertEqual(cm.exception.status, 403)
        self.refused('acme-set', 'https', email='ops@example.org', directory='http://acme.example/dir')
        self.plan('acme-set', email='ops@example.org', directory='https://acme-staging-v02.api.letsencrypt.org/directory')
        certs = json.loads(self.exit_files()[0]['certs.json'])
        self.assertEqual((certs['email'], certs['directory']), ('ops@example.org', 'https://acme-staging-v02.api.letsencrypt.org/directory'))

    def test_the_brand_is_the_only_name_on_error_pages(self):
        files, _ = self.exit_files()
        self.assertNotIn('StorageForge', files['errors/403.html'])
        self.plan('brand-change', display_name='Example Hosting')
        self.assertIn('Example Hosting', self.exit_files()[0]['errors/403.html'])

    def test_an_exit_with_no_resource_gets_no_exit_files(self):
        self.e.join('exit3', 'exit')
        self.assertFalse([f for f in (self.files_of('exit3') or {'files': []})['files'] if f['path'].startswith('exit/')])

    def test_the_page_reads_rules_lists_and_acme_and_plans_them_through_the_api(self):
        from test_edge_brand import hits
        b = self.e.browser('alice', 'admin')
        made = b.post('/api/plans', {'kind': 'list-set', 'params': {'name': 'office', 'entries': ['192.0.2.0/24'], 'comment': 'the office'}})
        self.assertEqual(made.status_code, 200, made.get_data(as_text=True))
        self.plan('list-set', name='office', entries=['192.0.2.0/24'])
        made = b.post('/api/plans', {'kind': 'rules-set', 'params': {'resource': 'files', 'rules': [
            {'action': 'allow', 'match': {'source': ['@office']}}, {'action': 'allow', 'match': {'source': ['any'], 'path_exact': '/health'}}]}})
        self.assertEqual(made.status_code, 200, made.get_data(as_text=True))
        self.assertIn('public to everyone', made.get_json()['changes'][0]['after']['access'])
        self.plan('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['@office']}}])
        got = b.get('/api/rules/files').get_json()
        self.assertEqual((got['kind'], got['rules'], got['lists']), ('http', [{'action': 'allow', 'match': {'source': ['@office']}}], ['office']))
        self.assertEqual(got['access'], '1 rule, then deny')
        self.assertEqual(b.get('/api/rules/nope').status_code, 404)
        self.assertEqual(b.get('/api/lists').get_json()['lists'][0]['used_by'], ['files'])
        self.assertIn('acme', b.get('/api/settings').get_json())
        for path in ('/api/rules/files', '/api/lists', '/api/resources', '/api/settings', '/api/crypto'):
            self.assertEqual(hits(b.get(path).get_data(as_text=True)), [], path)
        viewer = self.e.browser('vic', 'viewer')
        self.assertEqual(viewer.get('/api/rules/files').status_code, 200)
        self.assertEqual(viewer.post('/api/plans', {'kind': 'rules-set', 'params': {'resource': 'files', 'rules': []}}).status_code, 403)

    def test_removing_a_resource_takes_its_rules(self):
        self.plan('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['any']}}])
        self.plan('resource-remove', name='files')
        with self.e.ctl.connect() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM edge_rules').fetchone()[0], 0)
        files, _ = self.exit_files()
        self.assertNotIn('http/files.conf', files)


class Workdirs(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfe-exit-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_EXIT_RUN': str(self.tmp / 'run'), 'STORAGEFORGE_EDGE_EXIT_LOGS': str(self.tmp / 'logs'),
                                           'STORAGEFORGE_EDGE_EXIT_NFT': 'no-nft-in-these-tests'})
        env.start()
        self.addCleanup(env.stop)
        self.state = self.tmp / 'state'
        self.state.mkdir()


class Render(Workdirs):
    def test_every_placeholder_is_filled_and_what_is_not_nginx_is_left_out(self):
        files = ex.sample_set()
        conf = ex.render(files, self.tmp / 'out', self.state)
        out = self.tmp / 'out'
        for p in out.rglob('*'):
            if p.is_file():
                self.assertNotRegex(p.read_text(), r'@[A-Z]+@', p)
        self.assertFalse((out / 'firewall.json').exists())
        self.assertFalse((out / 'authelia').exists())
        self.assertEqual(conf, out / 'nginx.conf')
        self.assertIn('default "";', (out / 'geoip.conf').read_text(), 'no database yet: country and ASN are empty')
        today = dt.date.today()
        self.assertIn(f'{today.isoformat()} {today.strftime("%a").lower()};', (out / 'clock.conf').read_text())

    def test_with_the_databases_no_default_is_written(self):
        """nginx refuses an empty default= and with it the whole set; default="" it takes as two quote characters, which the "" of a
        deny by country does not match."""
        for name in ('country.mmdb', 'asn.mmdb'):
            ex._write(self.state / 'geoip' / name, b'', 0o600)
        ex.render(ex.sample_set(), self.tmp / 'out', self.state)
        for name in ('geoip.conf', 'geoip-stream.conf'):
            lines = [line.strip() for line in (self.tmp / 'out' / name).read_text().splitlines()]
            for want in ('$sfe_country country iso_code;', '$sfe_asn autonomous_system_number;', '$sfe_asn_org autonomous_system_organization;',
                         f'geoip2 "{self.state}/geoip/country.mmdb" {{', f'geoip2 "{self.state}/geoip/asn.mmdb" {{'):
                self.assertIn(want, lines, name)
            self.assertFalse([line for line in lines if 'default' in line], name)

    def test_placeholders_are_self_signed_until_the_authority_issues(self):
        made = ex.ensure_placeholders(ex.sample_set(), self.state)
        self.assertEqual(sorted(made), ['app.example.test', 'dns.edge.internal', 'nas.edge.internal', 'nothing.example.test', 'signin.example.test',
                                       'web.example.test'], 'dns.edge.internal: the devices\' encrypted DNS, from the exit\'s own authority')
        info = ex.cert_info(self.state, 'web.example.test')
        self.assertTrue(info['placeholder'])
        self.assertEqual(ex.ensure_placeholders(ex.sample_set(), self.state), [])

    def test_detect_ends_by_itself(self):
        now = int(time.time())
        text = cn.modsec_conf({'name': 'a', 'protocol': 'http', 'domain': 'a.example', 'waf_mode': 'detect', 'detect_until': now + 60,
                               'rules': [], 'targets': []}, now)
        self.assertIn('DetectionOnly', ex.detect_ended(text, now))
        self.assertNotIn('DetectionOnly', ex.detect_ended(text, now + 61))

    def test_a_set_without_nginx_conf_is_refused(self):
        (self.tmp / 'set' / 'exit').mkdir(parents=True)
        with self.assertRaises(ex.ExitError):
            ex.read_set(self.tmp / 'set')
        ok, why = ex.check(self.tmp / 'set', self.state)
        self.assertFalse(ok)


class Certificates(Workdirs):
    def setUp(self):
        super().setUp()
        root = self.tmp / 'root'
        (root / 'current' / 'exit').mkdir(parents=True)
        files = {'nginx.conf': '', 'certs.json': json.dumps({'email': 'ops@example.org', 'domains': [{'domain': 'web.example.test', 'role': 'exit'},
                                                                                                         {'domain': 'cold.example.test', 'role': 'standby'}]}),
                 'exit.json': json.dumps({'endpoint': '203.0.113.7'})}
        for k, v in files.items():
            (root / 'current' / 'exit' / k).write_text(v)
        patch = mock.patch.object(ex, 'current_set', lambda state, root_=None: ex.read_set(root / 'current'))
        patch.start()
        self.addCleanup(patch.stop)
        self.calls = []

    def fake_acme(self, fail=()):
        def call(argv, timeout=120, env=None):
            self.calls.append(argv)
            d = argv[argv.index('-d') + 1]
            if '--issue' in argv:
                return (1, 'Verify error: timeout') if d in fail else (0, 'Cert success.')
            folder = Path(argv[argv.index('--key-file') + 1]).parent
            from storageforge_edge import tls
            tls.make_self_signed(folder, [d], cert_name='fullchain.pem', key_name='key.pem')
            return 0, 'installed'
        return call

    def test_issued_over_http_01_through_the_exit_and_a_failure_waits(self):
        with mock.patch.object(ex, '_tool', lambda n: '/usr/bin/acme.sh' if n == 'acme.sh' else None), \
                mock.patch.object(ex, '_call', self.fake_acme(fail=('cold.example.test',))), \
                mock.patch.object(ex, 'points_here', lambda d, e, peers=(): (True, 'ok')):
            said = ex.certs_once(self.state, now=1000.0)
            self.assertEqual(len(said), 2, said)
            issue = next(a for a in self.calls if '--issue' in a and 'web.example.test' in a)
            self.assertEqual(issue[issue.index('-w') + 1], str(Path(os.environ['STORAGEFORGE_EDGE_EXIT_RUN']) / 'acme'))
            self.assertIn('--accountemail', issue)
            self.assertEqual(issue[issue.index('--server') + 1], ex.LETSENCRYPT)
            self.assertEqual(issue[issue.index('--keylength') + 1], 'ec-384')
            self.assertEqual(ex.cert_info(self.state, 'web.example.test')['state'], 'issued')
            self.calls.clear()
            ex.certs_once(self.state, now=1000.0 + 3600)
            self.assertFalse(self.calls, 'issued: not due; a failed standby waits six hours')
            ex.certs_once(self.state, now=1000.0 + 6 * 3600 + 1)
            self.assertTrue(any('cold.example.test' in a for a in self.calls))

    def test_a_domain_that_does_not_point_here_is_not_tried(self):
        with mock.patch.object(ex, '_tool', lambda n: '/usr/bin/acme.sh'), mock.patch.object(ex, '_call', self.fake_acme()), \
                mock.patch.object(ex.socket, 'getaddrinfo', lambda *a, **k: [(None, None, None, None, ('198.51.100.1', 80))]):
            said = ex.certs_once(self.state, now=1000.0)
        self.assertFalse(self.calls)
        self.assertIn('not at this exit (203.0.113.7)', said[0])


class Upkeep(Workdirs):
    def test_bouncer_lines_add_bans_with_their_time_and_take_deleted_ones_out(self):
        lines = ex.bouncer_lines({'new': [{'type': 'ban', 'scope': 'Ip', 'value': '198.51.100.9', 'duration': '3h59m50.1s'},
                                          {'type': 'ban', 'scope': 'Ip', 'value': '2001:db8::9', 'duration': '10m'},
                                          {'type': 'captcha', 'scope': 'Ip', 'value': '198.51.100.10', 'duration': '1h'},
                                          {'type': 'ban', 'scope': 'Range', 'value': '198.51.100.0/24', 'duration': '1h'},
                                          {'type': 'ban', 'scope': 'Ip', 'value': '198.51.100.11 } ; flush ruleset', 'duration': '1h'}],
                                  'deleted': [{'type': 'ban', 'scope': 'Ip', 'value': '203.0.113.5'}]})
        self.assertEqual(lines, [f'add element inet {cn.TABLE} crowdsec_v4 {{ 198.51.100.9 timeout 14390s }}',
                                 f'add element inet {cn.TABLE} crowdsec_v6 {{ 2001:db8::9 timeout 600s }}',
                                 f'delete element inet {cn.TABLE} crowdsec_v4 {{ 203.0.113.5 }}'])

    def test_crowdsec_is_asked_with_its_key_and_nothing_happens_without_one(self):
        self.assertIsNone(ex.crowdsec_once(fetch=lambda u: b'{}'))
        key = self.tmp / 'key'
        key.write_text('k\n')
        seen = []
        with mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE': str(key)}):
            self.assertEqual(ex.crowdsec_once(fetch=lambda u: seen.append(u) or b'{"new": null}'), 'CrowdSec: 0 change(s)')
            ex.crowdsec_once(fetch=lambda u: seen.append(u) or b'{}')
        self.assertTrue(seen[0].endswith('startup=true') and seen[1].endswith('startup=false'), seen)

    def test_logs_are_kept_14_days(self):
        logs = Path(os.environ['STORAGEFORGE_EDGE_EXIT_LOGS'])
        logs.mkdir(parents=True)
        today = dt.date(2026, 12, 12)
        (logs / 'access.json').write_text('{"path":"/"}\n')
        (logs / 'error.log').write_text('')
        old = logs / f'access.json.{(today - dt.timedelta(days=15)).isoformat()}'
        kept = logs / f'access.json.{(today - dt.timedelta(days=14)).isoformat()}'
        old.write_text('x')
        kept.write_text('x')
        with mock.patch.object(ex, 'nginx_reload', lambda: (True, 'reloaded')):
            said = ex.rotate_logs(today)
        self.assertTrue((logs / 'access.json.2026-12-11').exists())
        self.assertFalse((logs / 'access.json').exists())
        self.assertTrue((logs / 'error.log').exists(), 'an empty log stays')
        self.assertFalse(old.exists())
        self.assertTrue(kept.exists())
        self.assertIn('reloaded', said)

    def test_db_ip_is_only_swapped_in_when_it_opens(self):
        good = b'\x00' * 64 + ex.MMDB_MARKER + b'\x00' * 64
        with mock.patch.object(ex, '_tool', lambda n: None), mock.patch.object(ex, 'reload', lambda s: (True, 'reloaded')):
            said = ex.geoip_once(self.state, now=time.time(), fetch=lambda u: gzip.compress(b'not a database'))
            self.assertFalse((self.state / 'geoip' / 'country.mmdb').exists())
            self.assertTrue(any('does not open' in s for s in said))
            urls = []
            ex.geoip_once(self.state, now=time.time(), fetch=lambda u: urls.append(u) or gzip.compress(good))
        self.assertTrue((self.state / 'geoip' / 'asn.mmdb').exists())
        self.assertTrue(all(u.startswith('https://download.db-ip.com/free/dbip-') for u in urls), urls)
        self.assertEqual(oct((self.state / 'geoip' / 'country.mmdb').stat().st_mode & 0o777), '0o600')


@unittest.skipUnless(NFT, 'needs unshare -rn and nft')
class NftCheck(unittest.TestCase):
    """The exit's tables as nft reads them, in a network namespace of the test's own: checked, loaded, and CrowdSec's bans added."""

    def run_nft(self, script: str) -> subprocess.CompletedProcess:
        return subprocess.run(['unshare', '-rn', 'bash', '-ec', script], capture_output=True, text=True, timeout=60)

    def test_every_table_the_exit_loads_passes_and_takes_bans(self):
        with tempfile.TemporaryDirectory() as d:
            files = ex.sample_set()
            cfg = json.loads(files['firewall.json'])
            sets = {'sample': cn.nft_ruleset({**cfg, 'gate': None, 'controller': [('10.99.0.1', 8443)]}),
                    'gated': cn.nft_ruleset({**cfg, 'gate': (['192.0.2.0/24'], ['2001:db8::/32']), 'devices_wg': [51821]}),
                    'closed': cn.nft_ruleset({**cfg, 'gate': ([], [])}), 'lockdown': cn.lockdown_ruleset()}
            for name, text in sets.items():
                Path(d, f'{name}.nft').write_text(text)
            bans = ex.bouncer_lines({'new': [{'type': 'ban', 'scope': 'Ip', 'value': '198.51.100.9', 'duration': '4h'},
                                             {'type': 'ban', 'scope': 'Ip', 'value': '2001:db8::9', 'duration': '4h'}]})
            Path(d, 'bans.nft').write_text('\n'.join(bans) + '\n')
            for name in sets:
                p = self.run_nft(f'nft -c -f {d}/{name}.nft')
                self.assertEqual(p.returncode, 0, f'{name}: {p.stderr}')
            p = self.run_nft(f'nft -f {d}/gated.nft; nft -f {d}/bans.nft; nft -f {d}/gated.nft; nft -f {d}/bans.nft; '
                             f'nft list set inet {cn.TABLE} crowdsec_v4')
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn('198.51.100.9', p.stdout)


if __name__ == '__main__':
    unittest.main()
