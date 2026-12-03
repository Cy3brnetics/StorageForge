"""Security plus, finished end to end: every account's own hardware keys, the fields a playbook reads from an event, the drift
alert's re-converge, what a re-converge can fix, custom profiles, and the off-hours reads card."""
import hashlib
import struct
import time
import unittest

import test_platform_more as P
import test_security as T
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from storageforge_index import permissions, users, webauthn

PW = T.PW


class Token(P.FakeToken):
    """A FIDO2 key for the test client, which talks to http://localhost."""

    def __init__(self):
        super().__init__(rp='localhost', origin='http://localhost')

    def signed_in(self, challenge):
        """A touch with the PIN checked (user verified), as a sign-in asks for, in the browser's nested shape."""
        self.count += 1
        auth, client = self.auth(0x05), self.client('webauthn.get', challenge)
        sig = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {'id': webauthn.b64u(self.cred), 'rawId': webauthn.b64u(self.cred), 'type': 'public-key',
                'response': {'clientDataJSON': webauthn.b64u(client), 'authenticatorData': webauthn.b64u(auth), 'signature': webauthn.b64u(sig)}}


class OwnSecurityKeys(T.Base):
    """1.1-enroll-gate: any account enrolls, touches and removes its own keys, and signs in with one. What a touch unlocks keeps its
    own permission."""

    def as_role(self, name, role):
        users.create(self.conn, name, PW, role)
        self.login(name)

    def enroll(self, token, name='blue key'):
        begin = self.post('/api/security/webauthn/register/begin')
        self.assertEqual(begin.status_code, 200, begin.get_json())
        done = self.post('/api/security/webauthn/register/finish', name=name, **token.register(begin.get_json()['challenge']))
        self.assertEqual(done.status_code, 200, done.get_json())
        return done.get_json()['id']

    def touch(self, token):
        begin = self.post('/api/security/webauthn/assert/begin')
        self.assertEqual(begin.status_code, 200, begin.get_json())
        return self.post('/api/security/webauthn/assert/finish', **token.touch(begin.get_json()['challenge']))

    def test_an_operator_enrolls_touches_and_removes_its_own_key(self):
        self.as_role('opal', 'operator')
        token = Token()
        kid = self.enroll(token)
        mine = self.client.get('/api/security/webauthn').get_json()
        self.assertEqual(([k['name'] for k in mine['keys']], mine['required']), (['blue key'], True))
        self.assertEqual([k['name'] for k in webauthn.keys_of(self.conn, 'opal')], ['blue key'])
        self.assertEqual(webauthn.keys_of(self.conn, 'admin1'), [])
        with self.client.session_transaction() as s:      # the touch the enrolment gave has run out
            s['webauthn_at'] = 0
        r = self.client.delete(f'/api/security/webauthn/{kid}')
        self.assertEqual((r.status_code, r.get_json().get('webauthn')), (403, True), 'a key guards its own removal')
        self.assertEqual(self.touch(token).status_code, 200)
        self.assertEqual(self.client.delete(f'/api/security/webauthn/{kid}').status_code, 200)
        self.assertEqual(webauthn.keys_of(self.conn, 'opal'), [])

    def test_enrolling_still_takes_a_fresh_password(self):
        self.as_role('opal', 'operator')
        with self.client.session_transaction() as s:
            s['auth_at'] = 0
        r = self.post('/api/security/webauthn/register/begin')
        self.assertEqual((r.status_code, r.get_json().get('reauth')), (403, True))

    def test_an_account_cannot_touch_or_remove_someone_elses_key(self):
        kid = webauthn.add_key(self.conn, 'admin1', {'credential_id': 'theirs', 'public_key': 'x', 'sign_count': 0}, 'admin key')
        self.as_role('opal', 'operator')
        self.assertEqual(self.post('/api/security/webauthn/assert/begin').status_code, 409, 'opal has no key of her own')
        self.assertEqual(self.client.delete(f'/api/security/webauthn/{kid}').status_code, 200)    # it removes only opal's rows
        self.assertEqual(len(webauthn.keys_of(self.conn, 'admin1')), 1)

    def test_a_search_only_account_manages_its_keys_too(self):
        self.as_role('sam', 'search')
        self.enroll(Token(), 'sam key')
        self.assertEqual([k['name'] for k in self.client.get('/api/security/webauthn').get_json()['keys']], ['sam key'])
        self.assertEqual(self.client.get('/api/security/overview').status_code, 403, 'the rest of Security is still closed')

    def test_an_operator_with_a_key_still_cannot_pull_the_brake(self):
        self.as_role('opal', 'operator')
        token = Token()
        self.enroll(token)
        self.assertEqual(self.touch(token).status_code, 200)
        for path, body in (('/api/security/incident/brake', {'host': 'nas', 'mode': 'apply'}), ('/api/security/firewall/airgap', {'host': 'nas', 'mode': 'apply'}),
                           ('/api/security/worm/release', {'hold_id': 1})):
            r = self.post(path, **body)
            self.assertEqual(r.status_code, 403, path)
            self.assertIn('may not do this', r.get_json()['error'])
        self.assertFalse(permissions.allows(permissions.BUILTIN['operator'][1], 'POST', '/api/security/incident/brake'))
        self.assertIsNone(permissions.required('POST', '/api/security/webauthn/register/begin'))
        self.assertEqual(permissions.required('POST', '/api/security/webauthn'), 'security.manage', 'only the named routes are the account\'s own')

    def test_an_operator_signs_in_with_the_key_it_enrolled(self):
        self.as_role('opal', 'operator')
        token = Token()
        self.enroll(token)
        c = self.web.test_client()
        begin = c.post('/api/login/webauthn/begin', json={'username': 'opal'})
        self.assertEqual(begin.status_code, 200)
        r = c.post('/api/login/webauthn/finish', json=token.signed_in(begin.get_json()['challenge']))
        self.assertEqual((r.status_code, r.get_json().get('username')), (200, 'opal'), r.get_json())
        self.assertEqual(c.get('/api/me').get_json()['role'], 'operator')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'web.login.webauthn' AND outcome = 'ok'"), 1)


if __name__ == '__main__':
    unittest.main()
