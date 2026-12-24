"""The sign-in in front of published resources (phase 6): an exit's portal, set by a plan; the resource users, sealed to each exit
that has a portal; nginx asking the exit's Authelia only for rules that need a sign-in; the identity headers, which a visitor can
never set and a target gets only when its resource asks; and Authelia's own check of what the exit makes of it.

The Docker test of all of it (unauthenticated is a redirect to the portal, a signed-in user reaches the target, a user of another
group gets 403, a spoofed Remote-User never arrives) is test_edge_exit_smoke.Smoke."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import io
import json
import os
import re
import shutil
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote_plus

from storageforge_edge import authelia, cli, compile_nginx as cn, edgedns, edgelogin, plans
from storageforge_edge import exit as ex

from test_edge_compile import res
from test_edge_sites import ALL, SiteCase

NOW = 1_800_000_000
PW = 'a long enough password'


def portal_locations(text: str) -> dict[str, str]:
    """{location's match: its body} of the portal's https server, in the order written."""
    server = text.split('server {', 1)[1].split('\nserver {', 1)[0]
    return dict(re.findall(r'\n    location (.+?) \{\n(.*?)\n    \}', server, re.S))


def location_for(blocks: dict[str, str], path: str) -> str:
    """The body of the location nginx picks for path: the first regular expression that matches, else the longest prefix."""
    for match, body in blocks.items():
        if match.startswith('~ ') and re.search(match[2:].strip('"'), path):
            return body
    prefix = max((m for m in blocks if not m.startswith('~') and path.startswith(m)), key=len)
    return blocks[prefix]


class Compile(unittest.TestCase):
    PORTAL = {'portal': 'auth.example.test', 'cookie_domain': 'example.test'}

    def test_only_a_resource_with_a_sign_in_rule_asks_and_only_for_that_verdict(self):
        rules = [{'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}},
                 {'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['staff']}]
        text = cn.http_conf(res(rules, signin=self.PORTAL), {}, NOW)
        self.assertIn('auth_request /.sfe-auth;', text)
        self.assertIn('if ($sfe_verdict = allow) { return 200; }', text)
        self.assertIn('if ($sfe_web_verdict = deny) { return 403; }', text)
        self.assertIn('include @CONF@/common/identity-off.conf;', text)
        plain = cn.http_conf(res([{'action': 'allow', 'match': {'source': ['any']}}], signin=self.PORTAL), {}, NOW)
        self.assertNotIn('auth_request', plain, 'no rule needs a sign-in: Authelia is never asked')
        no_portal = cn.http_conf(res(rules), {}, NOW)
        self.assertNotIn('auth_request', no_portal)
        self.assertIn('if ($sfe_web_verdict = login) { return 403; }', no_portal, 'no portal on the exit: a sign-in rule refuses')

    def test_the_identity_goes_to_targets_only_when_asked_and_only_from_the_sign_in(self):
        rules = [{'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['staff']}]
        on = cn.http_conf(res(rules, signin=self.PORTAL, forward_identity=True), {}, NOW)
        self.assertIn('include @CONF@/common/identity-on.conf;', on)
        self.assertNotIn('identity-off', on)
        common = cn.common_files()
        self.assertIn('auth_request_set $sfe_user $upstream_http_remote_user;', common['common/signin-answer.conf'])
        self.assertIn('error_page 401 =302 $sfe_signin;', common['common/signin-answer.conf'])
        self.assertIn('include @CONF@/common/errors.conf;', common['common/signin-answer.conf'], 'the other error pages stay')
        ask = common['common/signin-ask.conf']
        for h in ('Authorization', 'Proxy-Authorization', 'Remote-User'):
            self.assertIn(f'proxy_set_header {h} "";', ask)
        self.assertIn('proxy_pass_request_body off;', ask)
        self.assertIn(f'proxy_pass https://{cn.SIGNIN}/api/authz/auth-request;', ask)

    def test_the_portal_lets_in_only_whoever_a_sign_in_rule_could(self):
        a = res([{'action': 'require-group', 'match': {'source': ['192.0.2.0/24']}, 'groups': ['staff']},
                 {'action': 'allow', 'match': {'source': ['198.51.100.0/24']}}], signin=self.PORTAL)
        text = cn.portal_conf(self.PORTAL, [a], {})
        self.assertIn('server_name auth.example.test;', text)
        self.assertIn('192.0.2.0/24 1;', text)
        self.assertNotIn('198.51.100.0/24', text, 'an allow that needs no sign-in gives no way to the portal')
        self.assertIn('modsecurity_rules_file @CONF@/modsec/_signin.conf;', text)
        self.assertIn('include @CONF@/common/signin-proxy.conf;', text)
        self.assertIn('!ARGS:json.password', cn.portal_modsec_conf(self.PORTAL, NOW))

    def test_opening_the_portal_gets_nobody_refused_or_banned(self):
        """Issue #24: a page load of Authelia's portal fetches dozens of scripts at once. Each request is matched to the location
        nginx would pick (regular expressions in order, then the longest prefix), and a whole page load must meet no WAF on a file
        and no rate it can exceed: 0 x 403, 0 x 429, and nothing in the logs CrowdSec reads."""
        text = cn.portal_conf(self.PORTAL, [res([{'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['staff']}],
                                               signin=self.PORTAL)], {})
        blocks = portal_locations(text)
        zones = {z: int(n) for z, n in re.findall(r'limit_req zone=(\w+) burst=(\d+) nodelay;', text)}
        page = (['/', '/api/configuration', '/api/state', '/api/health', '/favicon.ico', '/manifest.json', '/logo.png',
                 '/locales/en/portal.json', '/locales/en/settings.json', '/static/css/index.0a1b.css',
                 '/static/media/Roboto.2c3d.woff2', '/static/js/hooks.PasswordVisibility.4e5f.js',
                 '/static/js/components.PasswordVisibility.6a7b.js', '/static/js/views.ResetPassword.8c9d.js']
                + [f'/static/js/chunk-{i}.{i:04x}.js' for i in range(60)])
        hits: dict[str, int] = {}
        for path in page:
            body = location_for(blocks, path)
            if '.' in path:
                self.assertIn('modsecurity off;', body, f'{path}: the WAF stays off the portal\'s own files')
            zone = re.search(r'limit_req zone=(\w+)', body)[1]
            self.assertNotEqual(zone, 'sfp_signin', f'{path}: a page load is not a sign-in attempt')
            hits[zone] = hits.get(zone, 0) + 1
            if zone != 'sfp_signin':
                self.assertIn('limit_req_log_level info;', body, f'{path}: a refusal here is not in the error log CrowdSec reads')
        for zone, n in hits.items():
            self.assertLessEqual(n, zones[zone], f'{zone}: a whole page load at once fits its burst (no 429)')
        self.assertIn('access_log @LOGS@/access.json sfe_json;', location_for(blocks, '/static/js/a.js'),
                      'the portal\'s files are not in CrowdSec\'s access log')
        self.assertIn('limit_except GET { deny all; }', location_for(blocks, '/static/js/a.js'))

        for path in ('/api/firstfactor', '/api/firstfactor/passkey', '/api/secondfactor/totp', '/api/secondfactor/webauthn',
                     '/api/reset-password/identity/start', '/api/reset-password'):
            body = location_for(blocks, path)
            self.assertIn('limit_req zone=sfp_signin burst=20 nodelay;', body, f'{path}: a sign-in attempt has the strict rate')
            self.assertIn('modsecurity on;', body, f'{path}: and the WAF')
            self.assertNotIn('limit_req_log_level', body, f'{path}: its refusals are logged: CrowdSec bans whoever keeps guessing')
        for path in ('/api/firstfactorx', '/api/state', '/api/firstfactor'):
            self.assertEqual('zone=sfp_signin' in location_for(blocks, path), path == '/api/firstfactor', path)
        for body in blocks.values():
            self.assertIn('if ($sfp_signin_verdict != allow) { return 403; }', body, 'every location keeps the portal\'s rules')

    def test_the_sign_in_asks_for_the_people_of_the_rule_nginx_picked(self):
        """Authelia never picks a rule itself: it reads a path in its own way (the query string, dots, a #) and sees no country or
        list, so it could pick an earlier or later rule, for other people. A rule's key is of its people alone."""
        def group(name, **match):
            return {'action': 'require-group', 'match': {'source': ['any'], **match}, 'groups': [name]}
        rules = [group('de-staff', country=['DE']), group('admins', path_regex='^/admin(/|$)'),
                 {**group('staff'), 'match': {'source': ['@eu']}}, {**group('staff'), 'match': {'source': ['@empty']}}, group('admins')]
        lists = {'eu': ['country:DE', 'asn:3320', '192.0.2.0/24'], 'empty': []}
        ac = cn.authelia_access_control([res(rules)])
        key = {g: cn._ask_key([[f'group:{g}']]) for g in ('de-staff', 'admins', 'staff')}
        self.assertEqual({r['resources'][0]: r['subject'] for r in ac['rules']},
                         {rf'\?sfe-rule={k}$': [[f'group:{g}']] for g, k in key.items()})
        self.assertTrue(all(set(r) == {'domain', 'resources', 'policy', 'subject'} for r in ac['rules']), ac)
        text = cn.http_conf(res(rules, signin=self.PORTAL), lists, NOW)
        for i, g in enumerate(('de-staff', 'admins', 'staff', 'staff', 'admins'), 1):
            self.assertIn(f'    {i} {key[g]};', text)
        self.assertIn('    set $sfe_ask $sfe_web_ask;', text)
        self.assertNotIn('signin-blind', [f['code'] for f in cn.findings(res(rules, signin=self.PORTAL), lists)])
        # the key is last, after anything the visitor sent, so a key in the visitor's own query string is not the one that counts
        self.assertIn('proxy_set_header X-Original-URL https://$host$request_uri?sfe-rule=$sfe_ask;', cn.common_files()['common/signin-ask.conf'])
        asked = f'/secret?sfe-rule={key["staff"]}?sfe-rule={key["admins"]}'
        self.assertEqual([r['subject'] for r in ac['rules'] if re.search(r['resources'][0], asked)], [[['group:admins']]])

    def test_the_way_back_from_the_portal_has_no_key_in_it(self):
        rx = re.search(r'"~(\^.*sfe-rule.*)" \$sfe_back\$sfe_rest;', cn.main_conf())[1].replace('(?<', '(?P<')
        for sent in ('/', '/a?b=1&c=2', '/x?sfe-rule=any', '/ü?q=%3F'):
            for rest in ('', '&rm=GET'):
                back = 'https://auth.example.test/?rd=' + quote_plus(f'https://web.example.test{sent}')
                m = re.fullmatch(rx, back + quote_plus('?sfe-rule=0a1b') + rest)
                self.assertEqual(m['sfe_back'] + (m['sfe_rest'] or ''), back + rest)


class Plans(SiteCase):
    def setUp(self):
        super().setUp()
        _, self.site = self.add_site()
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        self.plan('resource-exit', name='files', exit='exit1')
        self.plan('rules-set', resource='files', rules=[{'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['staff']}])

    def exit_files(self, node='exit1'):
        m = self.files_of(node)
        return {f['path'][5:]: f['content'] for f in m['files'] if f['path'].startswith('exit/')}, m['serial']

    def test_a_portal_is_a_settings_plan_and_its_domain_is_checked(self):
        self.refused('login-set', 'domain name', exit='exit1', portal='not a domain')
        self.refused('login-set', 'under the resources', exit='exit1', portal='example.org')
        self.refused('login-set', 'resource files', exit='exit1', portal='files.example.org')
        self.refused('login-set', 'no exit', exit='nope', portal='auth.example.org')
        with self.e.ctl.connect() as conn, self.assertRaises(plans.PlanError) as cm:
            plans.make(self.e.ctl, conn, 'login-set', {'exit': 'exit1', 'portal': 'auth.example.org'}, 'authelia:o', ('view', 'change'))
        self.assertEqual(cm.exception.status, 403)
        files, _ = self.exit_files()
        self.assertNotIn('http/_signin.conf', files)
        self.assertIn('return 403; }   # no sign-in portal', files['http/files.conf'])

        done = self.plan('login-set', exit='exit1', portal='auth.example.org')
        self.assertIn('exit1', done['published']['made'])
        files, serial = self.exit_files()
        self.assertIn('auth_request /.sfe-auth;', files['http/files.conf'])
        self.assertIn('server_name auth.example.org;', files['http/_signin.conf'])
        self.assertIn({'domain': 'auth.example.org', 'role': 'exit'}, json.loads(files['certs.json'])['domains'])
        login = json.loads(files['authelia/login.json'])
        self.assertEqual((login['portal'], login['cookie_domain']), ('auth.example.org', 'example.org'))
        ac = json.loads(files['authelia/access_control.yml'].split('\n', 1)[1])['access_control']
        self.assertEqual(ac['default_policy'], 'deny')
        self.assertEqual(ac['rules'][0]['subject'], [['group:staff']])
        self.assertIn('portal:exit1', [c['object'] for c in done['plan']['changes']])

    def test_the_users_are_sealed_to_the_exit_and_sealed_again_only_when_they_change(self):
        self.plan('login-set', exit='exit1', portal='auth.example.org')
        stdin = io.StringIO(PW + '\n')
        with mock.patch('sys.stdin', stdin), mock.patch('sys.stdout', io.StringIO()):
            self.assertEqual(cli.main(['--data', str(self.e.ctl.path), 'login', 'user', 'add', 'carol', '--group', 'staff', '--password-stdin']), 0)
        files, serial = self.exit_files()
        login = json.loads(files['authelia/login.json'])
        self.assertNotIn('argon2id', files['authelia/login.json'], 'the hashes travel sealed')
        exit_state = self.e.root / 'node-exit1'
        text = ex.signin_users(login, exit_state, 'exit1')
        self.assertIn(b'carol', text)
        self.assertIn(b'$argon2id$', text)
        with self.e.ctl.connect() as conn:
            self.e.ctl.publish(conn, 'test')
        self.assertEqual(self.exit_files()[1], serial, 'nothing changed: no new bundle (the sealed copy is kept)')
        with self.assertRaises(ex.ExitError):
            ex.signin_users(login, self.e.root / 'node-exit2', 'exit2')     # another exit's key does not open it
        self.assertEqual([u['username'] for u in authelia.list_users(edgelogin.users_dir(self.e.ctl))], ['carol'])
        self.assertEqual(authelia.list_users(self.e.ctl.authelia_dir), [], 'the controller\'s own users are apart')

    def test_a_resource_outside_the_portal_s_domain_is_said_and_refuses(self):
        self.plan('login-set', exit='exit1', portal='auth.example.net')
        with self.e.ctl.connect() as conn:
            from storageforge_edge import edgeexits
            self.assertIn('outside-portal', [f['code'] for f in edgeexits.findings(conn, 'files')])
        files, _ = self.exit_files()
        self.assertNotIn('auth_request', files['http/files.conf'])

    def test_forward_identity_is_planned(self):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'resource-change', {'name': 'files', 'forward_identity': True}, 'authelia:a', ALL)
        self.assertIn('identity to targets', p['changes'][0]['after'])
        self.plan('login-set', exit='exit1', portal='auth.example.org')
        self.plan('resource-change', name='files', forward_identity=True)
        files, _ = self.exit_files()
        self.assertIn('identity-on.conf', files['http/files.conf'])


class PortalDns(SiteCase):
    """An exit's sign-in portal gets its DNS record (issue #23): managed in a domain kept here, listed to add by hand otherwise."""

    def domain(self, name, hosting='exits', kind='external'):
        with self.e.ctl.connect() as conn:
            conn.execute('INSERT INTO edge_domains (name, kind, hosting, created_at, created_by) VALUES (?, ?, ?, 0, ?)', (name, kind, hosting, 't'))
            conn.commit()

    def records(self, zone):
        with self.e.ctl.connect() as conn:
            return {(r['name'], r['type']): r for r in edgedns.records(conn, zone)}

    def by_hand(self):
        with self.e.ctl.connect() as conn:
            return edgedns.by_hand(conn)

    def dns_shown(self, done):
        return next(c for c in done['plan']['changes'] if c['object'] == 'portal:exit1')['after'].get('DNS record')

    def test_a_portal_in_a_domain_the_exits_host_gets_a_managed_record_and_loses_it_with_the_portal(self):
        self.domain('example.org')
        done = self.plan('login-set', exit='exit1', portal='auth.example.org')
        self.assertIn('auth.example.org A 203.0.113.7: written in example.org and pushed (labelled portal:exit1)', self.dns_shown(done))
        rec = self.records('example.org')[('auth', 'A')]
        self.assertEqual((rec['values'], rec['managed'], rec['ttl']), (['203.0.113.7'], 'portal:exit1', edgedns.MANAGED_TTL))
        self.assertEqual(self.by_hand(), [])
        self.refused('login-set', 'changes nothing', exit='exit1', portal='auth.example.org')
        # another exit's portal, at its own address (its endpoint's port is not part of it)
        self.plan('login-set', exit='exit2', portal='login.example.org')
        self.assertEqual(self.records('example.org')[('login', 'A')]['values'], ['198.51.100.9'])
        # moved, then gone: the record follows
        self.plan('login-set', exit='exit1', portal='sso.example.org')
        self.assertNotIn(('auth', 'A'), self.records('example.org'))
        self.assertEqual(self.records('example.org')[('sso', 'A')]['managed'], 'portal:exit1')
        done = self.plan('login-set', exit='exit1')
        self.assertNotIn(('sso', 'A'), self.records('example.org'))
        before = next(c for c in done['plan']['changes'] if c['object'] == 'portal:exit1')['before']
        self.assertIn('sso.example.org A 203.0.113.7', before['DNS record'], 'the removal shows the record that goes')

    def test_a_domain_set_up_after_the_portal_takes_its_record(self):
        self.plan('login-set', exit='exit1', portal='auth.example.org')
        self.assertEqual([r['name'] for r in self.by_hand()], ['auth.example.org'])
        self.domain('example.org', 'provider')
        with self.e.ctl.connect() as conn:
            edgedns.settle(self.e.ctl, conn)
        self.assertEqual(self.records('example.org')[('auth', 'A')]['managed'], 'portal:exit1')
        self.assertEqual(self.by_hand(), [])

    def test_a_portal_on_a_domain_not_kept_here_is_listed_to_add_by_hand(self):
        done = self.plan('login-set', exit='exit1', portal='auth.example.net')
        self.assertIn('auth.example.net A 203.0.113.7: to add by hand', self.dns_shown(done))
        self.assertEqual(self.by_hand(), [{'name': 'auth.example.net', 'type': 'A', 'value': '203.0.113.7',
                                           'of': 'exit exit1\'s sign-in portal', 'exit': 'exit1'}])
        with self.e.ctl.connect() as conn:
            from storageforge_edge import admin
            self.assertEqual(admin.status(self.e.ctl, conn)['dns_by_hand'], self.by_hand())
            self.assertEqual(edgedns.listing(conn)['by_hand'], self.by_hand())

    def test_a_domain_kept_by_hand_has_it_in_its_zone_and_listed(self):
        self.domain('example.org', 'manual')
        done = self.plan('login-set', exit='exit1', portal='auth.example.org')
        self.assertIn('kept by hand: add it where its DNS is kept', self.dns_shown(done))
        self.assertEqual(self.records('example.org')[('auth', 'A')]['managed'], 'portal:exit1')
        self.assertEqual([r['name'] for r in self.by_hand()], ['auth.example.org'])
        with self.e.ctl.connect() as conn:
            self.assertIn('auth', edgedns.export(conn, 'example.org'))

    def test_an_internal_domain_does_not_hold_it_the_external_one_above_does(self):
        self.domain('example.org')
        self.domain('home.example.org', 'exits', 'internal')
        self.plan('login-set', exit='exit1', portal='auth.home.example.org')
        self.assertEqual(self.records('example.org')[('auth.home', 'A')]['values'], ['203.0.113.7'])
        self.assertNotIn(('auth', 'A'), self.records('home.example.org'))

    def test_a_persons_record_at_the_name_wins(self):
        self.domain('example.org')
        self.plan('records-set', zone='example.org', set=[{'name': 'auth', 'type': 'A', 'values': ['192.0.2.40']}])
        self.plan('login-set', exit='exit1', portal='auth.example.org')
        rec = self.records('example.org')[('auth', 'A')]
        self.assertEqual((rec['values'], rec['managed']), (['192.0.2.40'], None))
        self.plan('login-set', exit='exit1')
        self.assertEqual(self.records('example.org')[('auth', 'A')]['values'], ['192.0.2.40'], 'a person\'s record is never taken away')

    def test_an_exit_with_no_public_address_yet_says_so(self):
        x = {'exit': 'exit3', 'name': 'auth.example.org', 'type': None, 'address': None, 'zone': 'example.org', 'hosting': 'exits',
             'by_hand': False}
        self.assertIn('exit exit3 has no public address', edgedns.portal_text(x))


@unittest.skipUnless(os.environ.get('STORAGEFORGE_TEST_AUTHELIA_BIN') or shutil.which('authelia'),
                     'needs the authelia binary (STORAGEFORGE_TEST_AUTHELIA_BIN), as the exit image has it')
class AutheliaValidates(unittest.TestCase):
    """What the exit makes of a sign-in, through `authelia validate-config` (the exit's image runs the same in its self-test)."""

    def test_the_sample_set_s_sign_in_validates_and_a_broken_one_does_not(self):
        import tempfile
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        binary = os.environ.get('STORAGEFORGE_TEST_AUTHELIA_BIN') or shutil.which('authelia')
        with mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_EXIT_AUTHELIA': binary, 'STORAGEFORGE_EDGE_EXIT_RUN': str(tmp / 'run')}):
            conf = ex.render_signin(ex.sample_set(NOW), tmp, tmp / 'run' / 'signin', name='selftest')
            self.assertEqual(ex.signin_validate(conf, tmp)[0], True)
            cfg = json.loads(conf.read_text())
            self.assertEqual(cfg['session']['name'], 'auth_session')
            self.assertEqual(cfg['access_control']['default_policy'], 'deny')
            self.assertNotRegex(conf.read_text(), '(?i)storage ?forge|sf ?edge|sfproxy')
            cfg['session']['cookies'][0]['domain'] = 'elsewhere.test'
            conf.write_text(json.dumps(cfg))
            self.assertEqual(ex.signin_validate(conf, tmp)[0], False)


if __name__ == '__main__':
    unittest.main()
