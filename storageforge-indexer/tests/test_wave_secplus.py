"""Security plus, finished end to end: every account's own hardware keys, the fields a playbook reads from an event, the drift
alert's re-converge, what a re-converge can fix, custom profiles, and the off-hours reads card."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import test_platform_more as P
import test_security as T
import test_steps_dockerd as D
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from storageforge_index import alerts, changes, permissions, secplus, security, users, webauthn
from storageforge_index.runtimes import docker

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

    def test_a_key_here_is_for_step_ups_and_signing_in_is_the_sign_in_services(self):
        """Signing in with a key moved to the sign-in service (its portal registers keys of its own); a key enrolled here confirms
        what it always did (the vault, the brake), and cannot open a session."""
        self.as_role('opal', 'operator')
        token = Token()
        self.enroll(token)
        self.assertEqual(self.touch(token).status_code, 200)
        anon = self.web.test_client()
        self.assertEqual(anon.post('/api/login/webauthn/begin', json={'username': 'opal'}).status_code, 404)
        self.assertEqual(anon.get('/api/me').status_code, 401)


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


class DriftReconverge(T.Base):
    """2.6-drift-auto-reconverge: the drift alert says what to do, and a host that opted in has its re-converge plan staged, never
    applied."""

    def drifted(self):
        """A measurement, then the baseline emptied: every failing check now reads as one that passed before."""
        self.measure()
        self.measured_calls = len(self.calls)
        m = security.measurement(self.conn, 'nas')
        secplus.after_measure(self.conn, 'nas', m, int(time.time()))
        was = alerts.get_setting(self.conn, secplus.DRIFT + 'nas')
        self.assertTrue(was['baseline'], 'the stand-in host fails some checks')
        alerts.set_setting(self.conn, secplus.DRIFT + 'nas', {**was, 'baseline': []}, 'test')
        secplus.after_measure(self.conn, 'nas', m, int(time.time()))
        return m, was['baseline']

    def plans(self):
        return [r[0] for r in self.conn.all('SELECT plan_id FROM change_plans ORDER BY plan_id')]

    def test_without_the_opt_in_it_says_where_to_stage_one(self):
        before = self.plans()
        self.drifted()
        message = secplus.problems(self.conn)['security-drift:nas'][3]
        self.assertIn('Stage a re-converge plan from Security > Compliance.', message)
        self.assertNotIn('if you asked for one', message)
        self.assertEqual(self.plans(), before)
        self.assertNotIn('plan_id', secplus.drift_of(self.conn, 'nas'))

    def test_with_the_opt_in_a_drift_stages_one_plan_for_what_drifted(self):
        r = self.post('/api/security/compliance/reconverge/auto', host='nas', enabled=True)
        self.assertEqual((r.status_code, r.get_json()['enabled']), (200, True), r.get_json())
        m, failing = self.drifted()
        drift = secplus.drift_of(self.conn, 'nas')
        plan = changes.get_plan(self.conn, drift['plan_id'])
        self.assertEqual(plan['name'], 'Re-converge drift: nas')
        changes.normalize(plan)
        self.assertTrue(all(t['note'].split(': ')[-1] in drift['new'] for t in plan['tasks']), plan['tasks'])
        self.assertIn(f'Re-converge plan {drift["plan_id"]} is staged in Changes', secplus.problems(self.conn)['security-drift:nas'][3])
        self.assertEqual(len(self.calls), self.measured_calls, 'staged, never run on the host')
        n = len(self.plans())
        secplus.after_measure(self.conn, 'nas', m, int(time.time()))     # the same drift at the next measurement: the same plan
        self.assertEqual((len(self.plans()), secplus.drift_of(self.conn, 'nas')['plan_id']), (n, drift['plan_id']))
        self.assertEqual(self.client.get('/api/security/compliance/reconverge/auto?host=nas').get_json()['plan_id'], drift['plan_id'])

    def test_the_opt_in_takes_plans_edit_and_a_fresh_password(self):
        users.create(self.conn, 'vic', PW, 'viewer')
        self.login('vic')
        self.assertEqual(self.post('/api/security/compliance/reconverge/auto', host='nas', enabled=True).status_code, 403)
        users.save_role(self.conn, 'secman', 'test', ['hosts.view', 'security.view', 'security.manage'], 'admin1', True)
        users.create(self.conn, 'sec', PW, 'secman')
        self.login('sec')
        r = self.post('/api/security/compliance/reconverge/auto', host='nas', enabled=True)
        self.assertEqual(r.status_code, 403, 'it stages plans, so security.manage alone is not enough')
        self.login('admin1')
        with self.client.session_transaction() as s:
            s['auth_at'] = 0
        self.assertEqual(self.post('/api/security/compliance/reconverge/auto', host='nas', enabled=True).get_json().get('reauth'), True)
        self.assertFalse(secplus.reconverge_auto(self.conn, 'nas')['enabled'])
        self.login('admin1')
        self.assertEqual(self.post('/api/security/compliance/reconverge/auto', host='nas', enabled='yes').status_code, 400)


class ReconvergeCoverage(T.Base):
    """2.6-reconverge-coverage: what a step can fix is staged, and each line left for a person says why."""

    def reading(self, **over):
        m = {'tools': ['chronyc'], 'sysctl': {}, 'umask': secplus.sx.UMASK, 'chrony': {'source': 'pool', 'stratum': 3, 'offset_ms': 900.0, 'leap': 'Not synchronised', 'synced': False},
             'nts_sources': 0, 'auditd': {'active': False}, 'fence': False, **over}
        security._save_measurement(self.conn, 'nas', 'host', int(time.time()), 'test', m)

    def docker_scan(self, daemon='{}'):
        c = json.dumps({'id': 'a' * 12, 'name': '/web', 'image': 'nginx', 'state': 'running', 'started': '', 'labels': {}, 'restart': 'always',
                        'mounts': [{'Destination': '/var/run/docker.sock', 'RW': True}]})
        text = '\n'.join(['@@engine\tdocker\tdirect', '@@root', '/var/lib/docker', '@@settings', json.dumps(D.SETTINGS), '@@daemonjson', daemon, '@@containers', c, '@@end']) + '\n'
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas'")
        with mock.patch.object(docker, '_stream', return_value=text), mock.patch.object(docker, 'compose_candidates', return_value=[]):
            docker.survey(self.db, self.conn, None, hid, 1)

    def staged(self, profile):
        r = self.post('/api/security/compliance/reconverge', host='nas', profile=profile)
        self.assertEqual(r.status_code, 200, r.get_json())
        got = r.get_json()
        plan = changes.get_plan(self.conn, got['plan_id']) if got['plan_id'] else {'tasks': []}
        if got['plan_id']:
            changes.normalize(plan)
            text = changes.script(self.conn, plan)
            self.assertEqual(D.subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        return plan['tasks'], got['by_hand']

    def test_a_clock_out_of_sync_gets_nts_sources_once_for_both_checks(self):
        self.reading()
        tasks, by_hand = self.staged('nist-800-53')
        self.assertEqual([t['type'] for t in tasks if t['type'] == 'chrony-nts'], ['chrony-nts'])
        self.assertFalse(any(line.startswith(security.CHECKS['time']) for line in by_hand))

    def test_without_chrony_or_with_the_clock_guard_tripped_time_is_for_a_person_and_says_why(self):
        self.reading(tools=[], chrony=None, ntp_synced=False)
        tasks, by_hand = self.staged('nist-800-53')
        self.assertNotIn('chrony-nts', [t['type'] for t in tasks])
        self.assertTrue(any(line.startswith(security.CHECKS['time']) and 'installs chrony' in line for line in by_hand), by_hand)
        self.reading()
        alerts.set_setting(self.conn, security.clock_key('nas'), {'frozen': True}, 'test')
        tasks, by_hand = self.staged('cis-l1')
        self.assertNotIn('chrony-nts', [t['type'] for t in tasks])
        self.assertTrue(any(line.startswith(security.CHECKS['time']) and 'clock guard' in line for line in by_hand), by_hand)

    def test_every_line_for_a_person_says_why(self):
        self.reading()
        _, by_hand = self.staged('nist-800-53')
        self.assertTrue(by_hand)
        for line in by_hand:
            check = next(k for k, v in security.CHECKS.items() if line.startswith(v))
            self.assertIn(secplus.BY_HAND[check], line)
        worm = next(line for line in by_hand if line.startswith(security.CHECKS['worm']))
        self.assertIn('security.emergency', worm)

    def test_runtime_cis_stages_the_docker_daemon_settings_and_lists_the_container(self):
        self.reading(runtime_cis={'docker_tcp_unauth': True})
        self.docker_scan(daemon=json.dumps({'log-driver': 'json-file', 'icc': False}))
        tasks, by_hand = self.staged('cis-runtime')
        dd = [t for t in tasks if t['type'] == 'docker-daemon']
        self.assertEqual(len(dd), 1)
        self.assertEqual((dd[0]['params']['no_new_privileges'], dd[0]['params']['icc']), ('on', ''), 'icc is off already: only what is missing')
        line = next(line for line in by_hand if line.startswith(security.CHECKS['runtime_cis']))
        self.assertIn('unauthenticated Docker TCP socket', line)
        self.assertIn(secplus.BY_HAND['runtime_cis'], line)

    def test_a_daemon_json_that_has_them_or_cannot_be_read_stages_nothing_for_docker(self):
        self.reading(runtime_cis={'docker_tcp_unauth': True})
        self.docker_scan(daemon=json.dumps({'no-new-privileges': True, 'icc': False}))
        self.assertNotIn('docker-daemon', [t['type'] for t in self.staged('cis-runtime')[0]])
        self.docker_scan(daemon='{not json')
        self.assertNotIn('docker-daemon', [t['type'] for t in self.staged('cis-runtime')[0]])


class DockerDaemonHardening(D.Script):
    """The docker-daemon step's no-new-privileges and icc, run through the Ansible export against the stand-in docker of
    test_steps_dockerd.Script (whose own tests are not run again here)."""

    def test_both_settings_are_merged_and_the_other_keys_kept(self):
        self.assertRegex(self.report(log_max_size='', no_new_privileges='on', icc='off'), r'no-new-privileges: \(not set\) \u2192 true[\s\S]*icc: \(not set\) \u2192 false')
        self.assertEqual(self.daemon(), self.OLD_DAEMON, 'a report changes nothing')
        r = self.export(log_max_size='', no_new_privileges='on', icc='off')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.daemon(), {**self.OLD_DAEMON, 'no-new-privileges': True, 'icc': False})
        self.assertTrue(self.calls('systemctl restart docker'))

    def test_jq_merges_them_too_when_python3_is_not_there(self):
        import shutil
        if not shutil.which('jq'):
            self.skipTest('jq is not installed here')
        r = self.export(self.tools_only('jq'), log_max_size='', no_new_privileges='off', icc='on')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.daemon(), {**self.OLD_DAEMON, 'no-new-privileges': False, 'icc': True})

    def test_settings_already_there_restart_nothing(self):
        (self.etc / 'daemon.json').write_text(json.dumps({**self.OLD_DAEMON, 'no-new-privileges': True, 'icc': False}))
        r = self.export(log_max_size='', no_new_privileges='on', icc='off')
        self.assertIn('already holds these values', r.stdout + r.stderr)
        self.assertEqual(self.calls('systemctl'), [])


# Only the tests above: those DockerDaemonHardening inherits from test_steps_dockerd.Script run in their own module.
for _name in dir(D.Script):
    if _name.startswith('test_') and _name not in DockerDaemonHardening.__dict__:
        setattr(DockerDaemonHardening, _name, None)


# The Security page's own scripts, run in node against a small stand-in DOM: el() and button() come from ui.js, sfNode and sfOnClick
# from kernel.js, as the page loads them, then the page's own files (input.files) and a scenario that drives them (input.scenario). getJSON
# answers with what the real routes answered (input.routes); every write is recorded, and the scenario prints what it saw as JSON.
UI_HARNESS = r"""
const fs = require('fs'), vm = require('vm');
const [, , dir, inputPath] = process.argv;
const input = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
class T { constructor(s) { this.s = String(s); } get textContent() { return this.s; } }
class N {
  constructor(tag) { Object.assign(this, { tagName: tag.toUpperCase(), kids: [], attrs: {}, on: {}, own: '', value: '', checked: false, disabled: false, className: '', type: '', href: '', placeholder: '', id: '', rows: '' }); }
  append(...k) { for (const x of k) this.kids.push(x instanceof N || x instanceof T ? x : new T(x)); }
  prepend(...k) { this.kids.unshift(...k.map((x) => (x instanceof N || x instanceof T ? x : new T(x)))); }
  replaceChildren(...k) { this.kids = []; this.own = ''; this.append(...k); }
  addEventListener(ev, fn) { (this.on[ev] = this.on[ev] || []).push(fn); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  get firstChild() { return this.kids[0] || null; }
  get childNodes() { return this.kids; }
  get children() { return this.kids.filter((k) => k instanceof N); }
  get textContent() { return this.own + this.kids.map((k) => k.textContent).join(''); }
  set textContent(v) { this.own = String(v); this.kids = []; }
  fire(ev) { return Promise.all((this.on[ev] || []).map((fn) => fn({ target: this, preventDefault() {} }))); }
  all(pred, out = []) { if (pred(this)) out.push(this); for (const k of this.kids) if (k instanceof N) k.all(pred, out); return out; }
}
const calls = [], missing = [];
const reply = (body) => ({ ok: true, json: async () => body });
const ctx = {
  console, setTimeout, clearTimeout, Promise, encodeURIComponent, btoa, atob, process, input, calls, missing, Node: N,
  document: { createElement: (t) => new N(t), getElementById: () => null, querySelector: () => null, body: new N('body') },
  Option: function Option(label, value) { const o = new N('option'); o.own = label; o.value = value; return o; },
  ME: { permissions: input.permissions },
  getJSON: async (path) => { if (path in input.routes) return JSON.parse(JSON.stringify(input.routes[path])); missing.push(path); return new Promise(() => {}); },
  postJSON: async (path, body) => { calls.push({ method: 'POST', path, body }); return reply((input.posts || {})[path] || { ok: true }); },
  api: async (path, opts = {}) => { calls.push({ method: opts.method || 'GET', path }); return reply({ ok: true }); },
  fmtTime: (t) => `at ${t}`, fmtDate: (t) => `on ${t}`, fmtAgo: (t) => `${t} ago`, busy: () => {}, sfMoreList: () => new N('div'),
};
vm.createContext(ctx);
const kernel = fs.readFileSync(`${dir}/kernel.js`, 'utf8');
const pick = (name) => kernel.match(new RegExp(`function ${name}\\([\\s\\S]*?\\n}\\n`))[0];
const src = [pick('sfNode'), pick('sfOnClick'), ...input.files.map((f) => fs.readFileSync(`${dir}/${f}`, 'utf8'))].join('\n');
vm.runInContext(src + '\n' + input.scenario, ctx);
"""

UI_COMMON = r"""
const tick = () => new Promise((ok) => setTimeout(ok, 0));
const rows = (root) => root.all((n) => n.className === 'sec-row').map((r) => r.all((n) => n.className === 'sec-v' || n.className === 'sec-row-head').map((c) => c.textContent));
"""

SECURITY_SCENARIO = r"""
secRender = () => { calls.push({ method: 'RENDER' }); };
ME = { permissions: input.permissions };
(async () => {
  const got = {};
  S.host = 'nas';
  const c = input.routes['/api/security/compliance/standards'];
  const sel = el('select', {}, ...c.standards.map((s) => new Option(s.name, s.id)));
  sel.value = c.standards[0].id;
  const extra = SEC_MORE.complianceExtra('nas', sel, c.standards, c.custom);
  await tick();
  const card = extra.all((n) => n.tagName === 'SECTION' && n.kids[0] && n.kids[0].textContent === 'Your own profile')[0];
  got.profiles = rows(card);
  for (const b of card.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Remove')) await b.fire('click');
  const auto = extra.all((n) => n.tagName === 'INPUT' && n.type === 'checkbox')[0];
  got.auto = { checked: auto.checked, disabled: auto.disabled };
  if (!auto.disabled) { auto.checked = !auto.checked; await auto.fire('change'); }
  const idv = await SEC_MORE.identity();
  const off = idv.all((n) => n.tagName === 'SECTION' && n.kids[0] && n.kids[0].textContent.startsWith('Off-hours'))[0];
  got.offhours = off ? rows(off) : null;
  const keys = await SEC_MORE.seckeys();
  got.keys = { buttons: keys.all((n) => n.tagName === 'BUTTON').map((b) => b.textContent), text: keys.textContent };
  await tick();
  got.calls = calls;
  got.missing = missing;
  console.log(JSON.stringify(got));
})().catch((e) => { console.error(e.stack); process.exit(1); });

"""

ACCOUNT_SCENARIO = r"""
ME = { permissions: input.permissions };
const section = new Node('section');
document.querySelector = (q) => (q === '#ad-sec-account' ? section : section.all((n) => '#' + n.id === q)[0] || null);
(async () => {
  await loadAccountKeys();
  const card = section.all((n) => n.id === 'ad-keys')[0];
  const got = { text: card.textContent, buttons: card.all((n) => n.tagName === 'BUTTON').map((b) => b.textContent) };
  const remove = card.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Remove')[0];
  if (remove) await remove.fire('click');
  await tick();
  got.calls = calls;
  got.missing = missing;
  console.log(JSON.stringify(got));
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""


class SecurityPageUi(T.Base):
    """2.6-hf24-custom-profile-delete, 4.6-profile-delete, 4.6-offhours-reads and the hardware-key panel, as the Security page's own
    scripts draw them from what the routes really answer."""

    def run_ui(self, permissions, routes, files=('ui.js', 'securityview.js', 'securitymore.js'), scenario=SECURITY_SCENARIO):
        if not shutil.which('node'):
            self.skipTest('needs node')
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        (d / 'harness.js').write_text(UI_HARNESS)
        (d / 'input.json').write_text(json.dumps({'permissions': permissions, 'routes': {p: self.client.get(p).get_json() for p in routes},
                                                  'files': list(files), 'scenario': UI_COMMON + scenario}))
        static = Path(security.__file__).parent / 'static'
        r = subprocess.run(['node', str(d / 'harness.js'), str(static), str(d / 'input.json')], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(got['missing'], [])
        return got

    ROUTES = ('/api/security/compliance/standards', '/api/security/waivers?host=nas', '/api/security/compliance/reconverge/auto?host=nas',
              '/api/security/mac/identity-anomalies?host=nas', '/api/security/webauthn')

    def seed_reads(self):
        alerts.set_setting(self.conn, secplus.IDENTITY + 'nas', {'enabled': True, 'max_shares': 10, 'off_from': 20, 'off_to': 6}, 'test')
        day = time.localtime(time.time() - 86400)[:3]
        at = lambda h: int(time.mktime(day + (h, 0, 0, 0, 0, -1)))       # noqa: E731
        for minute, user, reads in ((at(23) // 60, 'alice', 40), (at(2) // 60, 'alice', 2), (at(11) // 60, 'alice', 500), (at(14) // 60, 'bob', 300),
                                    ((int(time.time()) - 30 * 86400) // 60, 'carol', 900)):
            self.conn.execute("INSERT INTO agent_file_reads (host, minute, uid, user_name, reads, folders_json) VALUES ('nas', :m, 1000, :u, :r, '{}')", {'m': minute, 'u': user, 'r': reads})
        return at

    def test_a_custom_profile_is_listed_with_its_numbers_and_removed_by_its_row_id(self):
        r = self.post('/api/security/profiles', name='Lab', base='cis-l1', overrides={'target_lynis': 70})
        self.assertEqual(r.status_code, 200, r.get_json())
        pk = self.client.get('/api/security/compliance/standards').get_json()['custom'][0]['pk']
        got = self.run_ui(sorted(permissions.ALL), self.ROUTES)
        self.assertEqual(got['profiles'], [['Lab', 'Linux hardening baseline, level 1', '70', 'as the base', 'Remove']])
        deletes = [c for c in got['calls'] if c['method'] == 'DELETE']
        self.assertEqual(deletes, [{'method': 'DELETE', 'path': f'/api/security/profiles/{pk}'}])
        self.assertEqual(self.client.delete(deletes[0]['path']).status_code, 200)       # the request the page made, against the real route
        self.assertEqual(self.client.get('/api/security/compliance/standards').get_json()['custom'], [])

    def test_without_security_manage_the_list_shows_and_offers_no_remove(self):
        self.post('/api/security/profiles', name='Lab', base='cis-l1', overrides={})
        got = self.run_ui(sorted(permissions.BUILTIN['viewer'][1]), self.ROUTES)
        self.assertEqual([row[0] for row in got['profiles']], ['Lab'])
        self.assertNotIn('Remove', sum(got['profiles'], []))
        self.assertEqual([c for c in got['calls'] if c['method'] == 'DELETE'], [])
        self.assertTrue(got['auto']['disabled'])

    def test_the_drift_box_shows_and_sets_the_opt_in(self):
        got = self.run_ui(sorted(permissions.ALL), self.ROUTES)
        self.assertEqual(got['auto'], {'checked': False, 'disabled': False})
        self.assertIn({'method': 'POST', 'path': '/api/security/compliance/reconverge/auto', 'body': {'host': 'nas', 'enabled': True}}, got['calls'])

    def test_the_off_hours_card_shows_user_reads_and_source(self):
        at = self.seed_reads()
        got = self.run_ui(sorted(permissions.ALL), self.ROUTES)
        self.assertEqual(got['offhours'], [['alice', '42', f'at {at(23)}', 'the agent']])

    def test_the_account_section_lists_enrolls_and_removes_this_accounts_keys(self):
        users.create(self.conn, 'sam', PW, 'search')
        webauthn.add_key(self.conn, 'sam', {'credential_id': 'c1', 'public_key': 'x', 'sign_count': 0}, 'desk key')
        kid = webauthn.keys_of(self.conn, 'sam')[0]['id']
        self.login('sam')
        got = self.run_ui(['search.files'], ('/api/security/webauthn',), files=('ui.js', 'adminview.js'), scenario=ACCOUNT_SCENARIO)
        self.assertIn('desk key', got['text'])
        self.assertEqual(got['buttons'], ['Remove', 'Enroll a key', 'Touch it now'])
        self.assertEqual([c for c in got['calls'] if c['method'] == 'DELETE'], [{'method': 'DELETE', 'path': f'/api/security/webauthn/{kid}'}])
        with self.client.session_transaction() as sess:
            sess['webauthn_at'] = time.time()
        self.assertEqual(self.client.delete(f'/api/security/webauthn/{kid}').status_code, 200)    # the page's request, as sam
        self.assertEqual(webauthn.keys_of(self.conn, 'sam'), [])

    def test_an_operator_sees_the_key_controls(self):
        users.create(self.conn, 'opal', PW, 'operator')
        self.login('opal')
        got = self.run_ui(sorted(permissions.BUILTIN['operator'][1]), self.ROUTES)
        self.assertIn('Enroll a key', got['keys']['buttons'])
        self.assertNotIn('security.emergency', got['keys']['text'])


class OffHoursReads(T.Base):
    """4.6-offhours-reads: only reads out of hours, and only recent ones, count."""

    def seed(self, rows, cfg=None):
        if cfg is not None:
            alerts.set_setting(self.conn, secplus.IDENTITY + 'nas', {'enabled': True, 'max_shares': 10, **cfg}, 'test')
        for minute, user, reads in rows:
            self.conn.execute("INSERT INTO agent_file_reads (host, minute, uid, user_name, reads, folders_json) VALUES ('nas', :m, 1000, :u, :r, '{}')", {'m': minute, 'u': user, 'r': reads})

    def at(self, hour, days_ago=1):
        return int(time.mktime(time.localtime(time.time() - days_ago * 86400)[:3] + (hour, 0, 0, 0, 0, -1)))

    def test_the_identity_hours_decide_and_old_reads_are_left_out(self):
        self.seed([(self.at(23) // 60, 'alice', 40), (self.at(23) // 60 + 5, 'alice', 1), (self.at(3) // 60, 'alice', 2), (self.at(12) // 60, 'alice', 500),
                   (self.at(13) // 60, 'bob', 300), (self.at(23, days_ago=9) // 60, 'carol', 900)], {'off_from': 20, 'off_to': 6})
        got = self.client.get('/api/security/mac/identity-anomalies?host=nas').get_json()['offhours_reads']
        self.assertEqual(got, [{'user': 'alice', 'reads': 43, 'last': max(self.at(23), self.at(3)) // 3600 * 3600, 'source': 'agent'}])

    def test_hours_within_a_day_work_too(self):
        self.seed([(self.at(12) // 60, 'alice', 5), (self.at(23) // 60, 'alice', 7)], {'off_from': 11, 'off_to': 14})
        self.assertEqual([(r['user'], r['reads']) for r in secplus._offhours_reads(self.conn, 'nas')], [('alice', 5)])

    def test_without_identity_hours_the_agents_working_hours_decide(self):
        from storageforge_index import agentfiles
        workday = next(d for d in range(1, 5) if time.localtime(time.time() - d * 86400).tm_wday < 5)
        self.seed([(self.at(3, days_ago=workday) // 60, 'alice', 4), (self.at(12, days_ago=workday) // 60, 'alice', 500)])
        work = agentfiles.settings(self.conn)
        want = sum(n for when, n in ((self.at(3, days_ago=workday), 4), (self.at(12, days_ago=workday), 500)) if agentfiles.offhours(when, work))
        got = secplus._offhours_reads(self.conn, 'nas')
        self.assertEqual(sum(r['reads'] for r in got), want)
        self.assertTrue(want < 504, 'a working hour of a working day, or a weekend, but never all of them')

    def test_samba_audit_lines_count_out_of_hours_and_recent_only(self):
        alerts.set_setting(self.conn, secplus.IDENTITY + 'nas', {'enabled': True, 'max_shares': 10, 'off_from': 20, 'off_to': 6}, 'test')
        for key, at, line in (('k1', self.at(23), 'smbd_audit: alice|10.0.0.9|nas|pread|ok|/tank/data/f'),          # %u|%I|%m
                              ('k4', self.at(1), 'smbd_audit: alice|10.0.0.9|pc1|finance|openat|ok|r|/tank/data/g'),  # %u|%I|%m|%S
                              ('k5', self.at(22), 'smbd_audit: bob|10.0.0.7|pwrite|ok|/tank/data/h'),               # a write is not a read
                              ('k2', self.at(12), 'smbd_audit: alice|10.0.0.9|nas|pread|ok|/tank/data/f'),
                              ('k3', self.at(23, days_ago=9), 'smbd_audit: alice|10.0.0.9|nas|pread|ok|/tank/data/f')):
            self.conn.execute("""INSERT INTO host_log_lines (host, line_key, at_us, priority, message, collected_at)
                                 VALUES ('nas', :k, :u, 6, :m, :c)""", {'k': key, 'u': at * 1_000_000, 'c': at, 'm': line})
        self.assertEqual(secplus._offhours_reads(self.conn, 'nas'), [{'user': 'alice', 'reads': 2, 'last': max(self.at(23), self.at(1)), 'source': 'vfs_full_audit'}])


class CustomProfiles(T.Base):
    """The DELETE route the Your own profile card calls."""

    def test_a_profile_in_use_is_kept_and_says_where(self):
        self.post('/api/security/profiles', name='Lab', base='cis-l1', overrides={})
        pk = self.client.get('/api/security/compliance/standards').get_json()['custom'][0]['pk']
        alerts.set_setting(self.conn, security.profile_key('nas'), 'custom:Lab', 'test')
        r = self.client.delete(f'/api/security/profiles/{pk}')
        self.assertEqual(r.status_code, 400)
        self.assertIn('nas', r.get_json()['error'])
        self.assertEqual(len(secplus.list_profiles(self.conn)), 1)
        alerts.set_setting(self.conn, security.profile_key('nas'), 'cis-l1', 'test')
        self.assertEqual(self.client.delete(f'/api/security/profiles/{pk}').status_code, 200)
        self.assertEqual(self.client.delete(f'/api/security/profiles/{pk}').status_code, 404)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'security.profile.delete'"), 1)

    def test_an_operator_may_remove_one_and_a_viewer_may_not(self):
        self.post('/api/security/profiles', name='Lab', base='cis-l1', overrides={})
        pk = secplus.list_profiles(self.conn)[0]['id']
        users.create(self.conn, 'vic', PW, 'viewer')
        self.login('vic')
        self.assertEqual(self.client.delete(f'/api/security/profiles/{pk}').status_code, 403)
        users.create(self.conn, 'opal', PW, 'operator')
        self.login('opal')
        self.assertEqual(self.client.delete(f'/api/security/profiles/{pk}').status_code, 200)


if __name__ == '__main__':
    unittest.main()
