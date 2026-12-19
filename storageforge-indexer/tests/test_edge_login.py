"""The sign-in in front of published resources (phase 6): an exit's portal, set by a plan; the resource users, sealed to each exit
that has a portal; nginx asking the exit's Authelia only for rules that need a sign-in; the identity headers, which a visitor can
never set and a target gets only when its resource asks; and Authelia's own check of what the exit makes of it.

The Docker test of all of it (unauthenticated is a redirect to the portal, a signed-in user reaches the target, a user of another
group gets 403, a spoofed Remote-User never arrives) is test_edge_exit_smoke.Smoke."""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import unittest
from pathlib import Path
from unittest import mock

from storageforge_edge import authelia, cli, compile_nginx as cn, edgelogin, plans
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

    def test_a_sign_in_rule_the_sign_in_cannot_tell_from_a_later_one_is_refused(self):
        rules = [{'action': 'require-group', 'match': {'source': ['any'], 'country': ['DE']}, 'groups': ['de-staff']},
                 {'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['staff']}]
        with self.assertRaisesRegex(cn.CompileError, 'rule 1 needs a sign-in and matches by country'):
            cn.authelia_access_control([res(rules)], {})
        self.assertIn('signin-blind', [f['code'] for f in cn.findings(res(rules), {})])
        same = [rules[0], {**rules[1], 'groups': ['de-staff']}]
        cn.authelia_access_control([res(same)], {})          # the same people either way: nothing to tell apart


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
