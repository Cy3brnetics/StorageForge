"""Security plus, finished end to end: every account's own hardware keys, the fields a playbook reads from an event, the drift
alert's re-converge, what a re-converge can fix, custom profiles, and the off-hours reads card."""
import hashlib
import json
import time
import unittest

import test_platform_more as P
import test_security as T
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from storageforge_index import permissions, secplus, security, users, webauthn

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


class EventFields(unittest.TestCase):
    """1.11-falco-fields, 1.11-entropy-fields, 1.11-aide-fields: what a playbook may read from an event's detail."""

    def test_falco_gives_its_path_whole_and_nothing_else(self):
        a = {'rule': 'Rename to .locked', 'priority': 'critical', 'time': 't', 'proc': 'pid=4242', 'path': '/srv/x;client=10.0.0.2;pid=812;.locked', 'user': 'client=10.0.0.3'}
        self.assertEqual(secplus.event_fields(json.dumps(a), 'falco_crit'), {'path': a['path'], 'paths': [a['path']]})
        self.assertEqual(secplus.event_fields(json.dumps({**a, 'path': ''}), 'falco_warn'), {})
        self.assertEqual(secplus.event_fields(json.dumps({**a, 'path': 'relative/x'}), 'falco_warn'), {})
        self.assertEqual(secplus.event_fields('{not json', 'falco_crit'), {})

    def test_aide_entries_cannot_add_a_pid_client_or_path(self):
        b64 = webauthn.b64u(b'/etc/shadow')
        for entries in (['added: /srv/a;pid=4242;client=10.9.9.9'], ['added: /srv/a;pid=4242;client=10.9.9.9;path_b64=' + b64]):
            f = secplus.event_fields(secplus.aide_detail(entries), 'aide_changed')
            self.assertEqual(set(f), {'path', 'paths'})
            self.assertEqual(f['paths'], [entries[0][len('added: '):]])
        legacy = '; '.join(['added: /srv/a;pid=4242;client=10.9.9.9'])      # stored before 0.6.11
        self.assertNotIn('pid', secplus.event_fields(legacy, 'aide_changed'))
        self.assertNotIn('client', secplus.event_fields(legacy, 'aide_changed'))

    def test_aide_paths_keep_their_spaces_and_every_entry_counts(self):
        entries = ['changed: /srv/My Docs/report.docx', 'added: /srv/share/x /srv/share/victim.db', 'f   +  : /srv/data/x', 'Changed entries: 3']
        f = secplus.event_fields(secplus.aide_detail(entries), 'aide_changed')
        self.assertEqual(f['paths'], ['/srv/My Docs/report.docx', '/srv/share/x /srv/share/victim.db', '/srv/data/x'])
        self.assertEqual(f['path'], '/srv/My Docs/report.docx')
        legacy = secplus.event_fields('changed: /srv/My Docs/report.docx; changed: /etc/passwd', 'aide_changed')
        self.assertEqual(legacy['paths'], ['/srv/My Docs/report.docx', '/etc/passwd'])

    def test_a_long_aide_report_stays_valid_json(self):
        entries = [f'changed: /srv/data/{"x" * 280}{i}' for i in range(100)]
        detail = secplus.aide_detail(entries)
        self.assertLessEqual(len(detail), 4000)
        kept = json.loads(detail)
        self.assertEqual(kept, entries[:len(kept)])
        self.assertGreater(len(kept), 5)

    def test_entropy_gives_every_flagged_path(self):
        f = secplus.event_fields(json.dumps(['/srv/a/x.enc', '/srv/finance/y.enc', 7, 'rel']), 'entropy_flagged')
        self.assertEqual(f, {'path': '/srv/a/x.enc', 'paths': ['/srv/a/x.enc', '/srv/finance/y.enc']})

    def test_the_k_v_details_storageforge_writes_still_parse(self):
        f = secplus.event_fields('path_b64=L3Nydi94;pid=40;comm=x;pid=1;client=10.0.0.9', 'rootkit_suspect')
        self.assertEqual((f['path'], f['pid'], f['client']), ('/srv/x', '40', '10.0.0.9'))


class PlaybooksActOnTheRightPath(T.Base):
    """The same fields, end to end: an event recorded the way the controller records it, a playbook that fires on it, and what the
    run really did."""

    def setUp(self):
        super().setUp()
        self.outage = 'the host is down'        # what was asked of the host is recorded; nothing runs
        secplus.process_events(self.db, self.conn)      # the first look only marks the place

    def playbook(self, trigger, actions, path=''):
        r = self.post('/api/security/playbooks', name=f'On {trigger}', trigger=trigger, actions=actions, mode='live', conditions={'path': path})
        self.assertEqual(r.status_code, 200, r.get_json())

    def runs(self):
        secplus.process_events(self.db, self.conn)
        return secplus.playbook_runs(self.conn)

    def step(self, run, name):
        return next((s for s in run['detail']['steps'] if s['step'] == name), None)

    def asked(self):
        return ' '.join(c['script'] + ' '.join(c['args']) + (c['ref'] or '') for c in self.calls)

    def detections(self):
        return [r[0] for r in self.conn.all("SELECT path FROM clamav_detections WHERE host = 'nas' ORDER BY detection_id")]

    def test_a_falco_alert_under_the_path_fires_and_quarantines_that_file(self):
        self.playbook('falco_crit', ['quarantine_file', 'kill_proc'], '/srv/finance')
        alert = {'rule': 'Rename to .locked', 'priority': 'critical', 'proc': 'python3', 'user': 'www-data'}
        secplus.ingest_falco(self.conn, 'nas', [{**alert, 'time': '1', 'path': '/srv/home/notes.txt.locked'}])
        self.assertEqual(self.runs(), [], 'outside the path: it does not fire')
        secplus.ingest_falco(self.conn, 'nas', [{**alert, 'time': '2', 'path': '/srv/finance/q4.xlsx.locked'}])
        run = self.runs()[0]
        self.assertIn('/srv/finance/q4.xlsx.locked', self.step(run, 'quarantine_file')['detail'])
        self.assertEqual(self.detections(), ['/srv/finance/q4.xlsx.locked'])

    def test_an_encrypted_file_under_the_path_is_the_one_acted_on(self):
        self.playbook('entropy_flagged', ['quarantine_file'], '/srv/finance')
        security.record_event(self.conn, 'nas', 'entropy_flagged', '2 changed file(s) look encrypted', json.dumps(['/srv/a/x.enc', '/srv/finance/y.enc']), 'sample')
        run = self.runs()[0]
        self.assertIn('/srv/finance/y.enc', self.step(run, 'quarantine_file')['detail'])
        self.assertEqual(self.detections(), ['/srv/finance/y.enc'])

    def test_an_aide_report_cannot_choose_who_is_banned_or_what_is_killed(self):
        self.playbook('aide_changed', ['drop_client', 'kill_proc'])
        secplus._evaluate_threats(self.conn, 'nas', {'aide': {'last_action': 'check', 'exit_code': 4, 'last_at': int(time.time()),
                                                               'entries': ['added: /srv/a;pid=4242;client=10.9.9.9']}}, int(time.time()))
        stored = self.conn.scalar("SELECT detail FROM security_events WHERE kind = 'aide_changed'")
        self.assertEqual(json.loads(stored), ['added: /srv/a;pid=4242;client=10.9.9.9'])
        run = self.runs()[0]
        self.assertEqual(self.step(run, 'kill_proc'), {'step': 'kill_proc', 'status': 'skipped', 'detail': 'the event names no process'})
        self.assertNotIn('10.9.9.9', self.asked())
        self.assertNotIn('4242', self.asked())

    def test_an_aide_path_with_spaces_is_matched_and_acted_on_whole(self):
        self.playbook('aide_changed', ['quarantine_file'], '/srv/My Docs')
        secplus._evaluate_threats(self.conn, 'nas', {'aide': {'last_action': 'check', 'exit_code': 4, 'last_at': int(time.time()),
                                                               'entries': ['changed: /etc/passwd', 'changed: /srv/My Docs/report.docx']}}, int(time.time()))
        run = self.runs()[0]
        self.assertIn('/srv/My Docs/report.docx', self.step(run, 'quarantine_file')['detail'])
        self.assertEqual(self.detections(), ['/srv/My Docs/report.docx'])

    def test_a_preload_line_cannot_pose_as_a_pid_or_client(self):
        self.playbook('rootkit_suspect', ['drop_client', 'kill_proc'])
        secplus._evaluate_threats(self.conn, 'nas', {'threats': {'ld_preload': ['/lib/x.so;pid=4242;client=10.9.9.9'], 'uid0_users': ['a=b']}}, int(time.time()))
        detail = self.conn.scalar("SELECT detail FROM security_events WHERE kind = 'rootkit_suspect'")
        self.assertEqual(secplus.event_fields(detail, 'rootkit_suspect'), {})
        run = self.runs()[0]
        self.assertEqual(self.step(run, 'kill_proc')['status'], 'skipped')
        self.assertNotIn('10.9.9.9', self.asked())


if __name__ == '__main__':
    unittest.main()
