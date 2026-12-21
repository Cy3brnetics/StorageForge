"""Admin clients of the edge controller (the SF Edge design, phase 7): a main controller trusted by its hybrid public key, pinned by
the deploy or adopted with a one-time admin token; signed requests refused when the key, the controller, the time or the nonce is
wrong; what a client may ask (status, an encrypted backup, a plan of a few kinds) and nothing else; all of it in the audit chain."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import io
import json
import time
import unittest

from storageforge_edge import admin, backup, keys

from edgefake import Edge


class AdminCase(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.key = keys.generate(self.e.root / 'main')

    def tearDown(self):
        self.e.close()

    def trust(self, name='main'):
        with self.e.ctl.connect() as c:
            return admin.trust(self.e.ctl, c, name, self.key.public, 'cli')

    def send(self, purpose, args=None, client='main', key=None, controller=None, now=None, envelope=None):
        env = envelope or admin.sign_request(key or self.key, client, controller or self.e.ctl.fingerprint, purpose, args, now)
        r = self.e.client.post('/api/v1/admin', json=env)
        return r.status_code, r.get_json(silent=True) or {}


class Trust(AdminCase):
    def test_the_same_key_twice_changes_nothing_and_another_key_is_refused(self):
        self.assertTrue(self.trust()['changed'])
        self.assertFalse(self.trust()['changed'])
        other = keys.generate(self.e.root / 'other')
        with self.e.ctl.connect() as c, self.assertRaises(admin.AdminError) as cm:
            admin.trust(self.e.ctl, c, 'main', other.public, 'cli')
        self.assertEqual(cm.exception.status, 409)
        with self.e.ctl.connect() as c:
            self.assertEqual([r['how'] for r in admin.listing(c)], ['deployed'])
        self.assertIn(('cli', 'admin-trust', 'ok'), self.e.audit())

    def test_a_key_without_both_halves_is_refused(self):
        half = {k: v for k, v in self.key.public.items() if k != sorted(self.key.public)[0]}
        with self.e.ctl.connect() as c, self.assertRaises(admin.AdminError):
            admin.trust(self.e.ctl, c, 'main', half, 'cli')

    def test_removing_a_client_ends_its_requests(self):
        self.trust()
        self.assertEqual(self.send('status')[0], 200)
        with self.e.ctl.connect() as c:
            self.assertTrue(admin.remove(self.e.ctl, c, 'main', 'cli'))
        self.assertEqual(self.send('status')[0], 403)


class Signed(AdminCase):
    def setUp(self):
        super().setUp()
        self.trust()

    def test_status_names_the_nodes_resources_and_crypto(self):
        self.e.join('exit1')
        code, body = self.send('status')
        self.assertEqual(code, 200, body)
        self.assertEqual(body['fingerprint'], self.e.ctl.fingerprint)
        self.assertEqual([n['name'] for n in body['nodes']], ['exit1'])
        for k in ('alerts', 'resources', 'sites', 'devices', 'crypto', 'version'):
            self.assertIn(k, body)
        self.assertIn(('admin:main', 'admin-status', 'ok'), self.e.audit())

    def test_a_replay_another_key_another_controller_and_an_old_time_are_refused(self):
        env = admin.sign_request(self.key, 'main', self.e.ctl.fingerprint, 'status')
        self.assertEqual(self.send(None, envelope=env)[0], 200)
        code, body = self.send(None, envelope=env)
        self.assertEqual(code, 403)
        self.assertIn('replay', body['error'])
        other = keys.generate(self.e.root / 'other')
        self.assertEqual(self.send('status', key=other)[0], 403)
        self.assertEqual(self.send('status', controller='0' * 64)[0], 403)
        self.assertEqual(self.send('status', now=int(time.time()) - 3600)[0], 403)
        self.assertEqual(self.send('status', client='stranger')[0], 403)
        env = admin.sign_request(self.key, 'main', self.e.ctl.fingerprint, 'status')
        env['request']['args'] = {'more': 1}
        self.assertEqual(self.send(None, envelope=env)[0], 403)

    def test_a_purpose_outside_the_list_is_refused(self):
        env = admin.sign_request(self.key, 'main', self.e.ctl.fingerprint, 'status')
        env['request']['purpose'] = 'shell'
        env['signature'] = self.key.sign(admin.NS_ADMIN, keys.canonical(env['request']))
        self.assertEqual(self.send(None, envelope=env)[0], 400)

    def test_a_backup_comes_back_whole_and_opens_with_the_passphrase(self):
        pw = 'p' * 40
        code, body = self.send('backup', {'passphrase': pw})
        self.assertEqual(code, 200, body)
        data = base64.b64decode(body['file'])
        self.assertEqual(len(data), body['size'])
        self.assertTrue(data.startswith(b'age-encryption.org/v1'))
        out = io.BytesIO()
        backup.age_decrypt_passphrase(io.BytesIO(data), out, pw.encode())
        self.assertGreater(len(out.getvalue()), 0)
        self.assertEqual(list(self.e.ctl.path.glob('.admin-backup-*')), [])
        self.assertNotIn(pw, json.dumps(self.e.audit()))
        self.assertEqual(self.send('backup', {'passphrase': 'short'})[0], 400)

    def test_a_plan_of_an_allowed_kind_is_made_and_applied_and_shows_its_token_once(self):
        code, body = self.send('plan', {'kind': 'token-new', 'params': {'name': 'exit2', 'kind': 'exit'}})
        self.assertEqual(code, 200, body)
        self.assertEqual(body['plan']['state'], 'applied')
        self.assertTrue(body['shown_once']['token'].startswith('sfe1.'))
        code, body = self.send('plan', {'kind': 'site-add', 'params': {'name': 'home', 'allowed': ['192.168.1.10:443']}})
        self.assertEqual(code, 200, body)
        self.assertTrue(body['shown_once']['token'].startswith('sfe1.'))
        self.assertIn(('admin:main', 'plan-apply', 'ok'), self.e.audit())

    def test_kinds_outside_the_list_are_refused(self):
        for kind in ('brand-change', 'login-set', 'deploy-kit', 'device-add'):
            self.assertEqual(self.send('plan', {'kind': kind, 'params': {}})[0], 400, kind)


class Adopt(AdminCase):
    def adopt(self, token, key=None):
        key = key or self.key
        secret, fp = admin.parse_token(token)
        proof = key.sign(admin.NS_ADMIN, admin.adopt_proof(key.public, fp))
        r = self.e.client.post('/api/v1/admin/adopt', json={'token': secret, 'sign_public': key.public, 'proof': proof})
        return r.status_code, r.get_json(silent=True) or {}

    def test_a_token_is_redeemed_once_and_pins_the_key(self):
        with self.e.ctl.connect() as c:
            token = admin.new_token(self.e.ctl, c, 'main', 'cli')
        self.assertEqual(admin.parse_token(token)[1], self.e.ctl.fingerprint)
        code, body = self.adopt(token)
        self.assertEqual(code, 200, body)
        self.assertEqual(body['controller'], self.e.ctl.fingerprint)
        self.assertEqual(keys.fingerprint(body['controller_public']), self.e.ctl.fingerprint)
        self.assertEqual(self.send('status')[0], 200)
        self.assertEqual(self.adopt(token)[0], 403)
        with self.e.ctl.connect() as c:
            self.assertEqual([r['how'] for r in admin.listing(c)], ['adopted'])
        log = self.e.audit()
        self.assertIn(('admin:main', 'admin-adopt', 'ok'), log)
        self.assertIn(('anonymous', 'admin-adopt', 'refused'), log)
        self.assertNotIn(admin.parse_token(token)[0], json.dumps(log))

    def test_a_proof_by_another_key_and_an_unknown_or_expired_token_are_refused(self):
        with self.e.ctl.connect() as c:
            token = admin.new_token(self.e.ctl, c, 'main', 'cli')
        secret, fp = admin.parse_token(token)
        other = keys.generate(self.e.root / 'other')
        r = self.e.client.post('/api/v1/admin/adopt', json={'token': secret, 'sign_public': self.key.public,
                                                            'proof': other.sign(admin.NS_ADMIN, admin.adopt_proof(self.key.public, fp))})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.adopt('sfa1.' + 'A' * 43 + '.' + fp)[0], 403)
        with self.e.ctl.connect() as c:
            c.execute('UPDATE edge_admin_tokens SET expires_at = 1')
            c.commit()
        self.assertEqual(self.adopt(token)[0], 403)

    def test_no_token_for_a_client_trusted_already(self):
        self.trust()
        with self.e.ctl.connect() as c, self.assertRaises(admin.AdminError):
            admin.new_token(self.e.ctl, c, 'main', 'cli')


if __name__ == '__main__':
    unittest.main()
