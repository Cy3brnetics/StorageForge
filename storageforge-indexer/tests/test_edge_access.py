"""Who may do what on the edge controller's page and API: Authelia's identity through the trusted proxy only, roles from groups,
default deny on every route, the same-site rule, and the fresh second factor a plan's apply needs (owner's decision of
2026-12-12: Authelia is the sign-in for everything)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import unittest

from storageforge_edge import access, store
from storageforge_edge.web import needs_of

from edgefake import Edge

ROLES = ('viewer', 'operator', 'admin')


def urls(app):
    """(endpoint, a URL for it, its methods) of every route the app has."""
    for rule in app.url_map.iter_rules():
        if rule.endpoint == 'static':
            continue
        yield rule.endpoint, re.sub(r'<(?:int:)?\w+>', '1', rule.rule), sorted(m for m in rule.methods if m in ('GET', 'POST'))


class Headers(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)

    def test_identity_headers_from_anywhere_but_the_trusted_proxy_are_refused_on_every_route(self):
        spoofer = self.e.browser('mallory', 'admin', remote='192.0.2.66')
        seen = 0
        for endpoint, url, methods in urls(self.e.app):
            for method in methods:
                resp = spoofer.get(url) if method == 'GET' else spoofer.post(url, {})
                self.assertEqual(resp.status_code, 403, f'{method} {url}')
                self.assertIn('not the trusted proxy', resp.get_json()['error'], f'{method} {url}')
                seen += 1
        self.assertGreater(seen, 20)
        # a single header is enough to be refused, and the node routes are no exception
        for header in access.HEADERS:
            c = self.e.app.test_client()
            resp = c.get('/api/v1/health', headers={header: 'x'}, environ_base={'REMOTE_ADDR': '198.51.100.7'})
            self.assertEqual(resp.status_code, 403, header)

    def test_without_headers_an_untrusted_address_is_not_signed_in_and_nodes_still_work(self):
        anon = self.e.browser(remote='192.0.2.66')
        self.assertEqual(anon.get('/api/overview').status_code, 401)
        self.assertTrue(anon.get('/api/overview').get_json()['signin'])
        self.assertEqual(anon.get('/api/v1/health').status_code, 200)
        self.assertEqual(anon.get('/').status_code, 200)

    def test_the_trusted_proxy_can_be_a_network_or_a_name(self):
        t = access.Trusted('10.9.0.0/16 localhost')
        self.assertIn('10.9.3.4', t)
        self.assertIn('::ffff:10.9.3.4', t)
        self.assertIn('127.0.0.1', t)
        self.assertNotIn('10.10.0.1', t)
        self.assertNotIn('not an address', t)
        self.assertNotIn('10.9.3.4', access.Trusted('no-such-name.invalid'))

    def test_headers_that_are_not_what_authelia_sends_are_refused(self):
        trusted = access.Trusted('127.0.0.1')
        for bad in ({'Remote-Groups': 'edge-admins'}, {'Remote-User': 'a b', 'Remote-Groups': 'edge-admins'},
                    {'Remote-User': 'alice', 'Remote-Groups': 'edge admins;x'}):
            with self.assertRaises(access.AccessError, msg=bad):
                access.identity('127.0.0.1', bad, trusted, access.DEFAULT_GROUPS)
        self.assertIsNone(access.identity('127.0.0.1', {}, trusted, access.DEFAULT_GROUPS))


class Roles(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)

    def test_every_route_is_registered_with_what_it_needs(self):
        needs = needs_of(self.e.app)
        for endpoint, url, _ in urls(self.e.app):
            self.assertIn(needs.get(endpoint), ('public', 'node', 'key', *sorted(set().union(*access.PERMISSIONS.values()))), f'{endpoint} {url}')

    def test_a_route_nobody_registered_is_refused(self):
        self.e.app.add_url_rule('/api/forgotten', 'forgotten', lambda: 'should never be seen')
        resp = self.e.browser('alice', 'admin').get('/api/forgotten')
        self.assertEqual(resp.status_code, 403)
        self.assertIn('nothing is allowed here', resp.get_json()['error'])

    def test_the_group_to_role_mapping_is_enforced_on_every_route(self):
        needs = needs_of(self.e.app)
        checked = 0
        for role in (*ROLES, None):
            b = self.e.browser(f'user-{role}', role) if role else self.e.browser('nobody', groups=['some-other-group'])
            allowed = access.PERMISSIONS[role] if role else frozenset()
            for endpoint, url, methods in urls(self.e.app):
                need = needs[endpoint]
                if need in ('public', 'node', 'key'):
                    continue
                for method in methods:
                    resp = b.get(url) if method == 'GET' else b.post(url, {})
                    if need in allowed:
                        self.assertNotEqual(resp.status_code, 403, f'{role} {method} {url}: {resp.get_json()}')
                        self.assertNotEqual(resp.status_code, 401, f'{role} {method} {url}')
                    else:
                        self.assertEqual(resp.status_code, 403, f'{role} {method} {url}')
                    checked += 1
        self.assertGreater(checked, 40)

    def test_the_highest_mapped_role_wins_and_the_mapping_is_a_setting(self):
        self.assertEqual(access.role_of(['edge-viewers', 'edge-admins'], access.DEFAULT_GROUPS), 'admin')
        self.assertIsNone(access.role_of(['admins'], access.DEFAULT_GROUPS))
        with self.e.ctl.connect() as conn:
            store.set_setting(conn, 'role_groups', json.dumps(access.parse_mapping('ops=operator, people=viewer')))
        self.assertEqual(self.e.browser('a', groups=['ops']).get('/api/audit').status_code, 200)
        self.assertEqual(self.e.browser('b', groups=['people']).get('/api/audit').status_code, 403)
        self.assertEqual(self.e.browser('c', groups=['edge-admins']).get('/api/overview').status_code, 403, 'the defaults are gone')
        for bad in ('', 'ops', 'ops=root', 'a b=admin'):
            with self.assertRaises(access.AccessError, msg=bad):
                access.parse_mapping(bad)

    def test_whoami_says_who_authelia_says(self):
        me = self.e.browser('alice', 'operator').get('/api/whoami').get_json()
        self.assertEqual((me['username'], me['role'], me['groups']), ('alice', 'operator', ['edge-operators']))
        self.assertEqual(me['permissions'], ['audit', 'change', 'view'])


class SameSite(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.b = self.e.browser('alice', 'admin')

    def plan(self, headers=None, **kw):
        return self.b.post('/api/plans', {'kind': 'token-new', 'params': {'name': 'exit1', 'kind': 'exit'}}, headers=headers, **kw)

    def test_a_change_from_another_site_or_not_as_json_is_refused(self):
        self.assertEqual(self.plan({'Sec-Fetch-Site': 'cross-site'}).status_code, 403)
        self.assertEqual(self.plan({'Sec-Fetch-Site': 'same-site'}).status_code, 403, 'another host of the same site is another origin')
        resp = self.b.client.post('/api/plans', data='kind=token-new', base_url='https://localhost',
                                  headers={**self.b.identity, 'Content-Type': 'application/x-www-form-urlencoded'})
        self.assertEqual(resp.status_code, 415)
        resp = self.b.client.post('/api/plans', json={}, base_url='https://localhost', headers={**self.b.identity, 'Origin': 'https://evil.example'})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self.plan().status_code, 200)
        with self.e.ctl.connect() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM edge_plans').fetchone()[0], 1)


class Reconfirm(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.b = self.e.browser('alice', 'operator')
        self.plan = self.b.post('/api/plans', {'kind': 'token-new', 'params': {'name': 'exit1', 'kind': 'exit'}}).get_json()

    def apply(self, body, browser=None):
        return (browser or self.b).post(f'/api/plans/{self.plan["id"]}/apply', body)

    def state(self):
        with self.e.ctl.connect() as conn:
            return conn.execute('SELECT state FROM edge_plans WHERE plan_id = ?', (self.plan['id'],)).fetchone()[0]

    def test_apply_needs_a_second_factor_that_authelia_takes(self):
        self.assertEqual(self.apply({}).status_code, 400)
        self.assertEqual(self.apply({'password': 'anything'}).status_code, 400, 'a password is not a re-confirm here')
        resp = self.apply({'method': 'totp', 'code': '000000'})
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(resp.get_json()['reconfirm_failed'])
        self.assertEqual(self.state(), 'planned')
        resp = self.apply({'method': 'totp', 'code': '123456'})
        self.assertEqual(resp.status_code, 200, resp.get_json())
        done = resp.get_json()
        self.assertTrue(done['shown_once']['token'].startswith('sfe1.'))
        self.assertEqual(self.state(), 'applied')
        audit = self.e.audit()
        self.assertIn(('authelia:alice', 'plan-apply', 'denied'), audit)
        self.assertIn(('authelia:alice', 'plan-apply', 'ok'), audit)
        self.assertIn(('authelia:alice', 'token-new', 'ok'), audit)
        with self.e.ctl.connect() as conn:
            details = [json.loads(r[0]) for r in conn.execute("SELECT detail_json FROM edge_audit WHERE action = 'plan-apply' ORDER BY audit_id")]
        self.assertEqual([d['reconfirm'] for d in details], ['authelia-totp', 'authelia-totp'])

    def test_the_code_goes_to_authelia_with_the_users_session_and_this_controllers_address(self):
        self.apply({'method': 'totp', 'code': '123456'})
        method, url, headers, body = self.e.authelia.calls[-1]
        self.assertEqual((method, url, body), ('POST', 'https://authelia:9091/authelia/api/secondfactor/totp', {'token': '123456'}))
        self.assertEqual(headers['Cookie'], 'edge_session=good-session')
        self.assertEqual((headers['X-Forwarded-Host'], headers['X-Forwarded-Proto']), ('edge.example.net:8443', 'https'))

    def test_the_new_session_authelia_gives_reaches_the_browser(self):
        resp = self.apply({'method': 'totp', 'code': '123456'})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.getlist('Set-Cookie'), ['edge_session=renewed-session; Path=/; Secure; HttpOnly'],
                         'Authelia renews the session id on a second factor; only its own cookie is handed on')

    def test_a_used_code_and_a_missing_session_are_refused(self):
        self.assertEqual(self.apply({'method': 'totp', 'code': '123456'}).status_code, 200)
        self.plan = self.b.post('/api/plans', {'kind': 'resource-add', 'params': {'name': 'files', 'domain': 'files.example.org'}}).get_json()
        self.assertEqual(self.apply({'method': 'totp', 'code': '123456'}).status_code, 403, 'Authelia takes a code once')
        self.b.client.delete_cookie('edge_session', domain='localhost')
        self.assertEqual(self.apply({'method': 'totp', 'code': '654321'}).status_code, 403)
        self.assertEqual(self.state(), 'planned')

    def test_a_security_key_works_through_authelia_too(self):
        options = self.b.post('/api/reconfirm/webauthn', {}).get_json()
        self.assertIn('publicKey', options)
        self.assertEqual(self.apply({'method': 'webauthn', 'credential': {'ok': False}}).status_code, 403)
        self.assertEqual(self.apply({'method': 'webauthn', 'credential': {'ok': True}}).status_code, 200)
        self.assertEqual(self.e.authelia.calls[-1][3], {'response': {'ok': True}})

    def test_a_viewer_cannot_apply_and_failures_are_limited(self):
        self.assertEqual(self.apply({'method': 'totp', 'code': '123456'}, self.e.browser('vic', 'viewer')).status_code, 403)
        codes = [self.apply({'method': 'totp', 'code': '999999'}).status_code for _ in range(6)]
        self.assertEqual(codes[:5], [403] * 5)
        self.assertEqual(codes[5], 429)
        self.assertEqual(self.state(), 'planned')


if __name__ == '__main__':
    unittest.main()
