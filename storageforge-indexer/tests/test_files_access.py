"""SF Files: who may do what. Authelia's identity only through the trusted proxy (as the edge controller), roles from groups, a
route with nothing registered refused, and deny by default: no rule, nothing; the first matching rule decides; the role before any rule."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import ipaddress
import os
import re
import unittest
from unittest import mock

from storageforge_files import authn, paths, rules, store
from storageforge_files.web import needs_of

from filesfake import PROOF, Files, allow, deny

T = 1_700_000_000


def urls(app):
    for rule in app.url_map.iter_rules():
        if rule.endpoint == 'static':
            continue
        yield rule.endpoint, re.sub(r'<(?:int:)?\w+>', '1', rule.rule), sorted(m for m in rule.methods if m in ('GET', 'POST'))


class Identity(unittest.TestCase):
    def setUp(self):
        self.f = Files(index_folders={'nas': {'/': [{'name': 'srv', 'type': 'dir'}]}}, hosts={'nas': {'/srv': ('dir', 0, T, None)}},
                       rules=[allow()])
        self.addCleanup(self.f.close)

    def test_identity_headers_from_an_untrusted_peer_are_refused_on_every_route(self):
        spoofer = self.f.browser('mallory', 'admin', remote='192.0.2.66')
        seen = 0
        for _endpoint, url, methods in urls(self.f.app):
            for method in methods:
                resp = spoofer.get(url) if method == 'GET' else spoofer.post(url, {})
                self.assertEqual(resp.status_code, 403, f'{method} {url}')
                self.assertIn('not the trusted proxy', resp.get_json()['error'], f'{method} {url}')
                seen += 1
        self.assertGreater(seen, 15)
        for header in authn.HEADERS:          # one header is enough
            c = self.f.browser(None, remote='192.0.2.66')
            self.assertEqual(c.get('/api/hosts', headers={header: 'x'}).status_code, 403, header)

    def test_loopback_needs_an_explicit_peer_and_a_files_secret(self):
        env = {'STORAGEFORGE_AUTH_TRUSTED': '127.0.0.1', 'STORAGEFORGE_AUTH_PROXY_SECRET_FILE': str(self.f.tmp / 'proxy_auth')}
        with mock.patch.dict(os.environ, env, clear=True):
            t = authn.trusted()
            self.assertIsNone(t.secret)
            for peer in ('127.0.0.1', '::1', '::ffff:127.0.0.1'):
                self.assertNotIn(peer, t)
            for spec in ('127.0.0.1', '::1', '0.0.0.0/0'):
                with self.assertRaisesRegex(authn.AccessError, authn.SECRET_ENV):
                    authn.trusted(spec)
            os.environ[authn.HOST_ENV] = 'proxy'
            with mock.patch('storageforge_index.vault.resolve_ips') as lookup:
                lookup.return_value = set()
                t = authn.trusted()
                lookup.return_value = {ipaddress.ip_address('127.0.0.1')}
                t._refresh()
                self.assertNotIn('127.0.0.1', t)
                with self.assertRaisesRegex(authn.AccessError, authn.SECRET_ENV):
                    authn.trusted()

    def test_proof_is_required_and_removed_before_flask(self):
        from flask import request
        seen = []
        self.f.app.before_request_funcs[None].insert(0, lambda: seen.append(request.headers.get('X-SF-Proxy-Auth')))
        client = self.f.app.test_client()
        identity = {'Remote-User': 'alice', 'Remote-Groups': 'files-admins'}
        for extra in ({}, {'X-SF-Proxy-Auth': 'wrong'}, PROOF):
            response = client.get('/api/whoami', headers={**identity, **extra})
            self.assertEqual(response.status_code, 200 if extra == PROOF else 403)
            self.assertNotIn(PROOF['X-SF-Proxy-Auth'].encode(), response.data)
        self.assertEqual(seen, [None] * 3)

    def test_named_proxy_needs_proof_too(self):
        env = {authn.HOST_ENV: 'proxy', authn.SECRET_ENV: str(self.f.tmp / 'proxy_auth')}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch('storageforge_index.vault.resolve_ips') as lookup:
            lookup.return_value = {ipaddress.ip_address('198.51.100.9')}
            t = authn.trusted()
        from storageforge_files.web import create_app
        client = create_app(self.f.data, self.f.library, t).test_client()
        client.environ_base['REMOTE_ADDR'] = '198.51.100.9'
        headers = {'Remote-User': 'alice', 'Remote-Groups': 'files-viewers'}
        self.assertEqual(client.get('/api/whoami', headers=headers).status_code, 403)
        self.assertEqual(client.get('/api/whoami', headers={**headers, **PROOF}).status_code, 200)

    def test_the_trusted_proxy_variable_is_sf_files_own(self):
        with mock.patch.dict(os.environ, {'STORAGEFORGE_FILES_TRUSTED_PROXIES': '198.51.100.7', 'STORAGEFORGE_EDGE_TRUSTED_PROXIES': '192.0.2.66'}):
            t = authn.trusted()
        self.assertIn('198.51.100.7', t)
        self.assertNotIn('192.0.2.66', t)

    def test_named_proxy_uses_no_implicit_loopback_or_controller_peers(self):
        env = {'STORAGEFORGE_FILES_PROXY_HOST': 'proxy', 'STORAGEFORGE_AUTH_TRUSTED': '192.0.2.0/24'}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch('storageforge_index.vault.resolve_ips') as lookup:
            lookup.return_value = {ipaddress.ip_address('198.51.100.9')}
            t = authn.trusted()
            self.assertIn('198.51.100.9', t)
            for peer in ('127.0.0.1', '::1', '192.0.2.12'):
                self.assertNotIn(peer, t)
            lookup.assert_called_once_with('proxy', timeout=t.LOOKUP_SECS)
            lookup.return_value = set()
            t._refresh()
            self.assertNotIn('198.51.100.9', t)
        with self.assertRaisesRegex(authn.AccessError, 'STORAGEFORGE_FILES_TRUSTED_PROXIES'):
            authn.trusted('proxy')
        self.assertNotIn('127.0.0.1', authn.trusted(''))

    def test_loopback_is_trusted_only_with_the_proxys_secret(self):
        """The 0.6.13 fix (main's identity.py): any program on the machine reaches loopback, so headers from it count only with the
        secret, and trusting loopback without one refuses to start."""
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(authn.AccessError, 'refusing to trust loopback'):
                authn.trusted('127.0.0.1 ::1')
            self.assertEqual(len(authn.trusted().nets), 0)              # nothing is trusted by default
        b = self.f.browser('alice', 'admin')
        self.assertEqual(b.get('/api/whoami').status_code, 200)
        for wrong in ({'X-SF-Proxy-Auth': 'not-the-secret'}, {'X-SF-Proxy-Auth': ''}):
            self.assertEqual(b.get('/api/hosts', headers=wrong).status_code, 403, wrong)

    def test_main_identity_validation_but_only_files_roles(self):
        for user in ('alice@example.net', 'a' * 65):
            self.assertEqual(self.f.browser(user, 'admin').get('/api/hosts').status_code, 403)
        b = self.f.browser('Alice', groups=['admins', 'files-viewers', 'files-editors'])
        self.assertEqual(b.get('/api/whoami').get_json()['role'], 'editor')
        self.assertEqual(b.get('/api/settings').status_code, 403)
        self.assertEqual(self.f.browser('a', groups=['admins']).get('/api/hosts').status_code, 403)
        with self.assertRaises(authn.AccessError):
            authn.parse_mapping('operators=operator')
        with self.assertRaises(authn.SecondFactorPending):
            authn.require_fresh_second_factor({'role': 'admin'}, 'overwrite', proof={'confirmed': True})

    def test_a_broken_or_empty_saved_mapping_never_restores_the_default_admin(self):
        with self.f.conn() as conn:
            for raw in ('broken', '{}', '[]', '{"files-admins":"operator"}'):
                store.set_setting(conn, 'role_groups', raw)
                self.assertEqual(self.f.browser('a', 'admin').get('/api/settings').status_code, 403)

    def test_every_route_is_registered_with_what_it_needs_and_an_unregistered_one_is_refused(self):
        needs = needs_of(self.f.app)
        for endpoint, _url, _m in urls(self.f.app):
            self.assertIn(endpoint, needs, endpoint)
            self.assertIn(needs[endpoint], ('public', 'view', 'edit', 'audit', 'settings'), endpoint)
        self.f.app.add_url_rule('/api/sneaky', 'sneaky', lambda: 'yes')
        self.assertEqual(self.f.browser('alice', 'admin').get('/api/sneaky').status_code, 403)

    def test_no_identity_is_sign_in_and_no_mapped_group_is_nothing(self):
        self.assertEqual(self.f.browser(None).get('/api/hosts').status_code, 401)
        self.assertEqual(self.f.browser('bob', None, groups=['edge-admins']).get('/api/hosts').status_code, 403)
        self.assertEqual(self.f.browser(None).get('/').status_code, 200)            # the page's own files are public

    def test_roles_hold_their_permissions(self):
        self.assertEqual(self.f.browser('v', 'viewer').get('/api/audit').status_code, 403)
        self.assertEqual(self.f.browser('e', 'editor').get('/api/settings').status_code, 403)
        self.assertEqual(self.f.browser('a', 'admin').get('/api/audit').status_code, 200)
        self.assertEqual(self.f.browser('a', 'admin').get('/api/whoami').get_json()['role'], 'admin')

    def test_nothing_changes_in_phase_one(self):
        self.assertEqual(self.f.browser('a', 'admin').post('/api/hosts').status_code, 405)


class DenyByDefault(unittest.TestCase):
    def setUp(self):
        idx = {'nas': {'/': [{'name': 'srv', 'type': 'dir'}, {'name': 'etc', 'type': 'dir'}],
                       '/srv': [{'name': 'media', 'type': 'dir'}, {'name': 'media-old', 'type': 'dir'}, {'name': 'private', 'type': 'dir'}],
                       '/srv/media': [{'name': 'a.jpg', 'type': 'file', 'size': 3, 'mtime': T}]},
               'web': {'/': [{'name': 'var', 'type': 'dir'}]}}
        self.f = Files(index_folders=idx, hosts={'nas': {'/srv/media/a.jpg': ('file', None, T, b'abc')}, 'web': {}})
        self.addCleanup(self.f.close)

    def test_a_new_install_allows_nothing(self):
        b = self.f.browser('alice', 'admin')
        self.assertEqual(b.get('/api/hosts').get_json()['hosts'], [])
        self.assertEqual(b.get(f'/api/folder?host=nas&p={paths.b64(b"/srv/media")}').status_code, 403)
        self.assertEqual(b.get(f'/api/bytes?host=nas&p={paths.b64(b"/srv/media/a.jpg")}').status_code, 403)

    def test_a_rule_opens_its_hosts_and_paths_only_and_the_folders_above_are_a_way_down(self):
        self.f.set_rules([allow('group:files-viewers', 'nas', '/srv/media')])
        b = self.f.browser('alice', 'viewer')
        self.assertEqual([h['name'] for h in b.get('/api/hosts').get_json()['hosts']], ['nas'])
        top = b.get(f'/api/folder?host=nas&p={paths.b64(b"/")}').get_json()
        self.assertEqual(top['access'], 'way')
        self.assertEqual([e['name'] for e in top['entries']], ['srv'])
        self.assertTrue(top['entries'][0]['way'])
        srv = b.get(f'/api/folder?host=nas&p={paths.b64(b"/srv")}').get_json()
        self.assertEqual([e['name'] for e in srv['entries']], ['media'])       # not media-old: whole components
        self.assertNotIn('hidden', srv)                                        # a way down says nothing of what else is there
        media = b.get(f'/api/folder?host=nas&p={paths.b64(b"/srv/media")}').get_json()
        self.assertEqual(media['access'], 'read')
        self.assertEqual(b.get(f'/api/folder?host=web&p={paths.b64(b"/")}').status_code, 403)

    def test_a_folder_that_is_only_a_way_down_says_nothing_of_what_else_it_holds(self):
        self.f.set_rules([allow('group:files-viewers', 'nas', '/srv/media')])
        b = self.f.browser('alice', 'viewer')
        for route in ('folder', 'verify'):
            got = b.get(f'/api/{route}?host=nas&p={paths.b64(b"/srv")}').get_json()
            self.assertEqual(got['access'], 'way', route)
            for key in ('hidden', 'counts'):
                self.assertNotIn(key, got, (route, key))
            self.assertNotIn('more', got.get('index', {}), route)

    def test_the_first_matching_rule_decides(self):
        self.f.set_rules([deny('user:alice', 'nas', '/srv/media'), allow('*', '*', '/')])
        self.assertEqual(self.f.browser('alice').get(f'/api/folder?host=nas&p={paths.b64(b"/srv/media")}').status_code, 403)
        self.assertEqual(self.f.browser('bob').get(f'/api/folder?host=nas&p={paths.b64(b"/srv/media")}').status_code, 200)

    def test_the_role_is_checked_before_any_rule(self):
        rs = [rules.validate(allow('*', '*', '/', ('read', 'write')))]
        self.assertFalse(rules.decide(rs, {'username': 'v', 'groups': [], 'role': 'viewer'}, 'nas', b'/x', 'write'))
        self.assertTrue(rules.decide(rs, {'username': 'e', 'groups': [], 'role': 'editor'}, 'nas', b'/x', 'write'))
        self.assertFalse(rules.decide(rs, {'username': 'n', 'groups': [], 'role': None}, 'nas', b'/x', 'read'))


class Trash(unittest.TestCase):
    """The security review of phase 2, M4: the trash holds old versions of files under other paths' rules, so no rule reaches into it."""

    def test_no_rule_opens_the_trash(self):
        rs = [rules.validate(allow(ops=('read', 'write')))]
        u = {'username': 'e', 'groups': [], 'role': 'admin'}
        for p in (b'/srv/.storageforge-trash', b'/srv/.storageforge-trash/2026-12-12/srv/secret.txt', b'/.storageforge-trash/x'):
            for op in ('read', 'write'):
                self.assertFalse(rules.decide(rs, u, 'nas', p, op), (p, op))
            self.assertIsNone(rules.visibility(rs, u, 'nas', p))
        self.assertTrue(rules.decide(rs, u, 'nas', b'/srv/.storageforge-trashcan', 'read'))


class Rules(unittest.TestCase):
    def test_a_rule_is_checked_before_it_is_kept(self):
        for bad in ({}, {'action': 'maybe', 'who': ['*'], 'hosts': ['*'], 'paths': ['/'], 'ops': ['read']},
                    allow('alice'), allow(hosts='nas;rm'), allow(paths='srv'), allow(paths='/srv/../etc'), allow(ops=('read', 'chmod')),
                    allow() | {'extra': 1}):
            with self.assertRaises(rules.RuleError, msg=bad):
                rules.validate(bad)
        self.assertEqual(rules.validate(allow(paths='/srv//media/'))['paths'], ['/srv/media'])

    def test_host_patterns_and_groups(self):
        rs = [rules.validate(allow('group:media', 'media-*', '/srv'))]
        u = {'username': 'x', 'groups': ['media'], 'role': 'viewer'}
        self.assertTrue(rules.decide(rs, u, 'media-2', b'/srv/a', 'read'))
        self.assertFalse(rules.decide(rs, u, 'nas', b'/srv/a', 'read'))
        self.assertFalse(rules.decide(rs, u | {'groups': []}, 'media-2', b'/srv/a', 'read'))
        self.assertEqual(rules.hosts_for(rs, u, ['nas', 'media-1', 'media-2']), ['media-1', 'media-2'])


if __name__ == '__main__':
    unittest.main()
