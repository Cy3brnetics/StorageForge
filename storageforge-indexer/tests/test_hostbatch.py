"""Servers in bulk (hostbatch.py, the Setup page's routes in routes_setup.py): pasted hosts read and their ranges held to a /24, host keys
fetched in parallel and matched against what the servers print, nothing connected that a person did not confirm (and nothing a pasted list
contradicts, whatever the page sends), each key compared again at connect time, one slow host never holding the others, passwords in no
table, audit row, log line or batch, and one audit row per host. The SSH side is stood in for where test_platform stands it in for the
single install: hostkeys.offered (what a server presents), keyinstall.install_public_key (ssh-copy-id) and keyinstall.key_login_works; the
rest (the routes, the vault, known_hosts, the bindings, the audit log, the batch thread) is the app's own."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import hashlib
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import changes, errlog, hostbatch, hostkeys, keyinstall, server, sshcerts, users, vault
from storageforge_index.db import Database
from signin import sign_in

PW = 'a long enough password'
SECRET = b'correct horse battery staple, but longer than 32'
HOST_PW = 'S3cret,host-pw"with$(odd)'      # a comma and a quote: the CSV form puts it in quotes


def key_for(host: str, n: int = 0) -> dict:
    blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + hashlib.sha256(f'{host}:{n}'.encode()).digest()
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    return {'type': 'ssh-ed25519', 'fingerprint': fp, 'line': f'{host} ssh-ed25519 ' + base64.b64encode(blob).decode()}


class FakeHosts:
    """What the servers do: present a key (changed=True: another one from the second look on), take a password, then log in by key."""

    def __init__(self):
        self.changed, self.slow, self.installed, self.passwords = set(), {}, set(), []
        self.looks: dict[str, int] = {}
        self.lock = threading.Lock()

    def offered(self, host, port=22):
        with self.lock:
            self.looks[host] = self.looks.get(host, 0) + 1
            n = 1 if host in self.changed and self.looks[host] > 1 else 0
        if self.slow.get(('offered', host)):
            time.sleep(self.slow[('offered', host)])
        if host.startswith('down'):
            raise ValueError(f'no SSH server answered at {host}:{port}')
        return [key_for(host, n)]

    def install(self, public, host, user, password, port=22, subject=None):
        if self.slow.get(('install', host)):
            time.sleep(self.slow[('install', host)])
        with self.lock:
            self.passwords.append(password)
            self.installed.add(host)
        return {'host': host, 'user': user, 'port': port, 'keys_added': 1}

    def works(self, db, conn, name, host, user, port=22):
        return host in self.installed


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfbatch-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_DATA_DIR': str(self.tmp / 'data'), 'STORAGEFORGE_VAULT_SECRET': SECRET.decode()})
        env.start()
        self.addCleanup(env.stop)
        self.said = []
        for name in ('say', 'trace'):
            p = mock.patch.object(errlog, name, side_effect=lambda *a, **k: self.said.append(' '.join(map(str, a))))
            p.start()
            self.addCleanup(p.stop)
        self.db = Database(f'sqlite:///{self.tmp}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(lambda: self.conn.close())       # the connection open at the end: a test may open another
        self.db.migrate(self.conn)
        vault.Vault(self.db, self.conn, SECRET).init()
        users.create(self.conn, 'root', PW, 'admin')
        self.core = server.App(self.db)
        self.queued = []
        enq = mock.patch.object(self.core, 'enqueue', side_effect=lambda h, a: self.queued.append(h) or len(self.queued))
        enq.start()
        self.addCleanup(enq.stop)
        self.web = server.create_app(self.core, 's' * 48)
        self.fake = FakeHosts()
        for target, fn in ((hostkeys, 'offered'), (keyinstall, 'install_public_key'), (keyinstall, 'key_login_works')):
            p = mock.patch.object(target, fn, {'offered': self.fake.offered, 'install_public_key': self.fake.install,
                                               'key_login_works': self.fake.works}[fn])
            p.start()
            self.addCleanup(p.stop)
        hostbatch._fetched.clear()
        self.c = self.web.test_client()
        self.assertEqual(sign_in(self.c, 'root').status_code, 200)

    def fetch(self, text, fingerprints=''):
        r = self.c.post('/api/setup/servers/keys', json={'text': text, 'fingerprints': fingerprints})
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()

    def rows(self, fetched):
        return [{'host': h['host'], 'port': h['port'], 'user': h['user'], 'fingerprint': h['keys'][0]['fingerprint']}
                for h in fetched['hosts'] if h['keys']]

    def wait(self, bid, timeout=30):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            got = self.c.get(f'/api/setup/servers/{bid}').get_json()
            if got['state'] == 'done':
                return got
            time.sleep(0.05)
        self.fail('the batch did not end')

    def audit(self, limit=500):
        return vault.AuditLog(self.db, self.conn, None).tail(limit)

    def known_hosts(self) -> str:
        p = self.tmp / 'data' / 'ssh' / 'known_hosts'
        return p.read_text() if p.exists() else ''


class Parsing(unittest.TestCase):
    def test_targets_parse_and_limits(self):
        got, errors = hostbatch.parse_targets('nas-01\nadmin@10.0.0.5:2222, nas-01 # again\n10.0.1.0/30\n[2001:db8::7]:2200 2001:db8::8')
        self.assertEqual(got, [{'host': 'nas-01', 'user': 'root', 'port': 22}, {'host': '10.0.0.5', 'user': 'admin', 'port': 2222},
                               {'host': '10.0.1.1', 'user': 'root', 'port': 22}, {'host': '10.0.1.2', 'user': 'root', 'port': 22},
                               {'host': '2001:db8::7', 'user': 'root', 'port': 2200}, {'host': '2001:db8::8', 'user': 'root', 'port': 22}])
        self.assertEqual(errors, [])
        got, _ = hostbatch.parse_targets('10.9.0.0/24')
        self.assertEqual((len(got), got[0]['host'], got[-1]['host']), (254, '10.9.0.1', '10.9.0.254'), 'no network or broadcast address')
        self.assertEqual([t['host'] for t in hostbatch.parse_targets('10.9.0.4/31 10.9.0.9/32')[0]], ['10.9.0.4', '10.9.0.5', '10.9.0.9'])
        for text, why in (('10.9.0.0/23', 'at most a /24'), ('2001:db8::/120', 'IPv6 ranges'), ('bad!user@x', 'plain login name'),
                          ('-oProxyCommand=id', 'host must be'), ('nas:http', 'port is a number'), ('nas:70000', 'port must be')):
            got, errors = hostbatch.parse_targets(text)
            self.assertEqual(got, [], text)
            self.assertIn(why, errors[0]['reason'], text)
        got, errors = hostbatch.parse_targets('10.8.0.0/24 10.8.1.0/24')
        self.assertEqual(len(got), hostbatch.MAX_TARGETS)
        self.assertIn('more than 256', errors[0]['reason'])
        self.assertEqual(hostbatch.parse_targets('nas', default_user='scan')[0][0]['user'], 'scan')

    def test_fingerprint_lines(self):
        a, b = key_for('a')['fingerprint'], key_for('b')['fingerprint']
        got = hostbatch.parse_fingerprints(f'256 {a} root@a (ED25519)\nnas-02: {b}\nNAS-03 256 {b} root@x (ED25519)\nno fingerprint here\n')
        self.assertEqual(got, {'*': {a}, '@a': {a}, 'nas-02': {b}, 'nas-03': {b}}, 'a comment is a hint only on a line no host starts')

    def test_password_csv_is_strict(self):
        got, errors = hostbatch.parse_passwords(f'nas-01,plain\n"nas-02","{HOST_PW.replace(chr(34), chr(34) * 2)}"\n\n')
        self.assertEqual((got, errors), ({'nas-01': 'plain', 'nas-02': HOST_PW}, []))
        got, errors = hostbatch.parse_passwords('nas-01,pa,ss\nnas-02\nnas-03,x\nnas-03,y\n')
        self.assertEqual(got, {'nas-03': 'x'})
        self.assertEqual([e['line'] for e in errors], [1, 2, 4])
        self.assertNotIn('pa,ss', json.dumps(errors), 'an error never quotes a password')


class Batches(Base):
    def test_mismatched_fingerprint_is_never_confirmed(self):
        other = key_for('nas-01', 9)['fingerprint']
        got = self.fetch('nas-01 nas-02', f'nas-01 256 {other} root@nas-01 (ED25519)')
        by = {h['host']: h for h in got['hosts']}
        self.assertEqual((by['nas-01']['match'], by['nas-02']['match']), ('no', 'unlisted'), 'nas-02 is in none of what was pasted')
        rows = self.rows(got)
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {'scan': True}})
        self.assertEqual(r.status_code, 400)
        self.assertEqual([x['host'] for x in r.get_json()['refused']], ['nas-01', 'nas-02'])
        self.assertIn('not in the fingerprints you pasted', r.get_json()['refused'][1]['reason'])
        # nor the fingerprint the pasted list named: the host does not present it
        r = self.c.post('/api/setup/servers/connect', json={'rows': [rows[0] | {'fingerprint': other}], 'password': HOST_PW, 'options': {}})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.known_hosts(), '', 'nothing pinned')
        self.assertEqual(self.fake.passwords, [], 'no password went anywhere')
        # pasted for the right host, it matches and goes through
        good = key_for('nas-01')['fingerprint']
        got = self.fetch('nas-01', f'nas-01: {good}')
        self.assertEqual(got['hosts'][0]['match'], 'yes')

    def test_plain_ssh_keygen_lines_catch_the_one_host_whose_key_differs(self):
        """What ssh-keygen -lf prints, as is: no host before it, the machine's own root@name after. One of three hosts presents a key the
        servers did not print (a machine in the middle): that host alone is refused."""
        printed = '\n'.join(f'256 {key_for(h)["fingerprint"]} root@{h} (ED25519)' for h in ('nas-01', 'nas-02'))
        printed += f'\n256 {key_for("nas-03", 7)["fingerprint"]} root@backup-box (ED25519)'      # what nas-03 really prints
        got = {h['host']: h['match'] for h in self.fetch('nas-01 nas-02 nas-03', printed)['hosts']}
        self.assertEqual(got, {'nas-01': 'yes', 'nas-02': 'yes', 'nas-03': 'unlisted'})
        r = self.c.post('/api/setup/servers/connect', json={'rows': self.rows(self.fetch('nas-01 nas-02 nas-03', printed)), 'password': HOST_PW,
                                                            'options': {}})
        self.assertEqual((r.status_code, [x['host'] for x in r.get_json()['refused']]), (400, ['nas-03']))
        # the comment names the host (or its short name): its line is that host's, and another key is a mismatch
        printed = f'256 {key_for("nas-03", 7)["fingerprint"]} root@nas-03 (ED25519)\n256 {key_for("nas-01.lab")["fingerprint"]} root@nas-01 (ED25519)'
        got = {h['host']: h['match'] for h in self.fetch('nas-03 nas-01.lab', printed)['hosts']}
        self.assertEqual(got, {'nas-03': 'no', 'nas-01.lab': 'yes'})
        # nothing pasted: the person compares by eye, and may confirm
        got = self.fetch('nas-03')
        self.assertEqual(got['hosts'][0]['match'], 'unknown')
        r = self.c.post('/api/setup/servers/connect', json={'rows': self.rows(got), 'password': HOST_PW, 'options': {}})
        self.assertEqual(r.status_code, 202)
        self.wait(r.get_json()['batch_id'])
        self.assertEqual(self.fake.installed, {'nas-03'})

    def test_unconfirmed_rows_are_refused(self):
        rows = self.rows(self.fetch('nas-01 nas-02'))
        for bad in ({'fingerprint': ''}, {'fingerprint': key_for('nas-01', 5)['fingerprint']}, {'host': 'nas-09'}, {'port': 2222}):
            r = self.c.post('/api/setup/servers/connect', json={'rows': [rows[0] | bad, rows[1]], 'password': 'x', 'options': {}})
            self.assertEqual(r.status_code, 400, bad)
            self.assertEqual(len(r.get_json()['refused']), 1, bad)
        self.assertEqual(self.fake.passwords, [])
        # another person's fetch is not this one's
        hostbatch._fetched['web:someone-else'] = hostbatch._fetched.pop('web:root')
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': 'x', 'options': {}})
        self.assertEqual(r.status_code, 400)

    def test_a_key_changed_after_the_fetch_fails_that_host_only(self):
        rows = self.rows(self.fetch('nas-01 nas-02'))
        self.fake.changed.add('nas-02')
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {'scan': True}})
        self.assertEqual(r.status_code, 202)
        got = {x['host']: x for x in self.wait(r.get_json()['batch_id'])['rows']}
        self.assertEqual((got['nas-01']['state'], got['nas-01']['key_installed'], got['nas-01']['hostkey_confirmed']), ('done', True, True))
        self.assertEqual((got['nas-02']['state'], got['nas-02']['key_installed']), ('failed', False))
        self.assertIn('another key than the one you confirmed', got['nas-02']['error'])
        self.assertNotIn('nas-02', self.known_hosts())
        self.assertEqual(self.fake.installed, {'nas-01'})
        self.assertEqual(self.queued, ['nas-01'])

    def test_one_slow_host_does_not_block_the_batch(self):
        hosts = [f'srv-{i:02}' for i in range(30)]
        self.fake.slow[('offered', 'srv-07')] = 3
        got = hostbatch.fetch_keys([{'host': h, 'user': 'root', 'port': 22} for h in hosts], timeout=1)
        self.assertEqual(sum(1 for g in got if g['keys']), 29)
        self.assertIn('no answer within 1 s', got[7]['error'])
        self.fake.slow.clear()
        rows = self.rows(self.fetch(' '.join(hosts)))
        self.fake.slow[('install', 'srv-13')] = 4
        batch = {'batch_id': 'b' * 32, 'actor': 'web:root', 'key': hostbatch.DEFAULT_KEY, 'options': {o: False for o in hostbatch.OPTIONS},
                 'rows': [hostbatch._row(r) for r in rows], 'plan_ids': []}
        hostbatch.ensure_key(self.db, self.conn, hostbatch.DEFAULT_KEY)
        began = time.monotonic()
        hostbatch.connect(self.db, self.core, batch, batch['rows'], HOST_PW, 'web:root', row_timeout=1)
        took = time.monotonic() - began
        self.assertLess(took, 3.5, 'the batch did not wait for the slow host')
        done = [r for r in batch['rows'] if r['state'] == 'done']
        self.assertEqual(len(done), 29)
        slow = next(r for r in batch['rows'] if r['host'] == 'srv-13')
        self.assertEqual(slow['state'], 'failed')
        self.assertIn('no answer within 1 s', slow['error'])
        time.sleep(3.2)                     # the slow install ends late: what the page shows stays as it was
        self.assertEqual(slow['state'], 'failed')

    def test_passwords_never_stored(self):
        rows = self.rows(self.fetch('nas-01 nas-02 down-03'))
        self.assertEqual(len(rows), 2)
        csv_text = f'nas-01,"{HOST_PW.replace(chr(34), chr(34) * 2)}"\nnas-02,"{HOST_PW.replace(chr(34), chr(34) * 2)}"\n'
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'passwords_csv': csv_text, 'options': {'scan': True}})
        self.assertEqual(r.status_code, 202, r.get_json())
        bid = r.get_json()['batch_id']
        view = self.wait(bid)
        self.assertEqual([x['state'] for x in view['rows']], ['done', 'done'])
        self.assertEqual(self.fake.passwords, [HOST_PW, HOST_PW], 'the password reached the host as typed')
        r = self.c.post(f'/api/setup/servers/{bid}/retry', json={'hosts': ['nas-02'], 'password': HOST_PW})
        self.assertEqual(r.status_code, 202)
        self.wait(bid)
        self.conn.close()
        raw = b''.join(p.read_bytes() for p in self.tmp.rglob('*') if p.is_file())
        self.conn = self.db.connect()
        for form in (HOST_PW, HOST_PW.replace('"', '""'), json.dumps(HOST_PW)[1:-1]):
            self.assertNotIn(form.encode(), raw, 'not in the database, its journal or any file')
            self.assertNotIn(form, json.dumps(self.c.get(f'/api/setup/servers/{bid}').get_json()))
            self.assertNotIn(form, json.dumps(self.audit()))
            self.assertNotIn(form, '\n'.join(self.said))
        self.assertNotIn(HOST_PW, json.dumps(hostbatch._batches, default=str))

    def test_per_host_audit_entries(self):
        rows = self.rows(self.fetch('nas-01 nas-02 down-03'))
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {'scan': True}})
        self.wait(r.get_json()['batch_id'])
        log = self.audit()
        fetched = sorted((e['host'], e['outcome']) for e in log if e['action'] == 'host.batch.fetch')
        self.assertEqual(fetched, [('down-03', 'failed'), ('nas-01', 'ok'), ('nas-02', 'ok')])
        connected = sorted((e['host'], e['outcome'], e['detail']['scan_job'] is not None) for e in log if e['action'] == 'host.batch.connect')
        self.assertEqual(connected, [('nas-01', 'ok', True), ('nas-02', 'ok', True)])
        self.assertEqual(sorted(e['host'] for e in log if e['action'] == 'ssh.copy-id'), ['nas-01', 'nas-02'])
        self.assertEqual(sorted(e['host'] for e in log if e['action'] == 'vault.bind'), ['nas-01', 'nas-02'])
        self.assertEqual(len([e for e in log if e['action'] == 'host.batch.start' and e['outcome'] == 'ok']), 1)

    def test_a_bulk_install_leaves_a_host_as_a_single_install_does(self):
        rows = self.rows(self.fetch('nas-01'))
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {}})
        self.wait(r.get_json()['batch_id'])
        keys = self.c.get('/api/keys').get_json()
        self.assertEqual([(b['key'], b['pattern'], b['user'], b['actions']) for b in keys['bindings']],
                         [(hostbatch.DEFAULT_KEY, 'nas-01', 'root', 'scan')])
        self.assertIn(key_for('nas-01')['line'], self.known_hosts())
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM host_key_confirmations WHERE address = :a', {'a': 'nas-01'}), 1)
        # the single route on the same host: the key already logs in, so no second line, and the binding gains console only when asked
        r = self.c.post('/api/keys/install', json={'key': hostbatch.DEFAULT_KEY, 'host': 'nas-01', 'user': 'root', 'password': 'x',
                                                   'bind': True, 'checksum': True})
        self.assertEqual((r.status_code, r.get_json()['keys_added'], r.get_json()['actions']), (200, 0, 'scan,checksum'))

    def test_options_agent_and_join_are_not_available_yet(self):
        rows = self.rows(self.fetch('nas-01'))
        for opt in ('agent', 'join'):
            r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': 'x', 'options': {opt: True}})
            self.assertEqual(r.status_code, 400)
            self.assertIn('not available yet', r.get_json()['error'])
        self.assertEqual(self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': 'x', 'options': {'bogus': True}}).status_code, 400)
        self.assertEqual(self.c.post('/api/setup/servers/connect', json={'rows': rows, 'options': {}}).status_code, 400, 'a password is needed')
        self.assertEqual(self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': 'x', 'passwords_csv': 'nas-01,x',
                                                                         'options': {}}).status_code, 400, 'one or the other')
        self.assertEqual(self.fake.passwords, [])

    def scans_that_end_later(self):
        """enqueue as the app's: a scan_jobs row, queued; each ends 0.3 s later, naming its host (as a first scan does)."""
        def enqueue(host, who):
            c = self.db.connect()
            try:
                jid = c.scalar("INSERT INTO scan_jobs (host, requested_by, queued_at) VALUES (:h, :a, 1) RETURNING job_id", {'h': host, 'a': who})
            finally:
                c.close()

            def end():
                time.sleep(0.3)
                c = self.db.connect()
                try:
                    c.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES (:h, :h, 'root', '{}')", {'h': host})
                    c.execute("UPDATE scan_jobs SET status = 'ok' WHERE job_id = :j", {'j': jid})
                finally:
                    c.close()
            t = threading.Thread(target=end, daemon=True)
            t.start()
            self.addCleanup(t.join)          # before the folder goes
            return jid
        return mock.patch.object(self.core, 'enqueue', side_effect=enqueue)

    def test_trust_the_ssh_authority_waits_for_the_scans_and_saves_a_plan(self):
        rows = self.rows(self.fetch('nas-01 nas-02'))
        with self.scans_that_end_later(), mock.patch.object(hostbatch, 'SCAN_POLL', 0.05), mock.patch.object(hostbatch, 'CA_WAIT', 10):
            r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {'trust_ca': True, 'scan': True}})
            view = self.wait(r.get_json()['batch_id'])
        got = {x['host']: x for x in view['rows']}
        self.assertTrue(sshcerts.ca_public(self.conn), 'the authority was made')
        self.assertEqual([(got[h]['ca_trusted'], got[h]['scanned'], got[h]['error']) for h in ('nas-01', 'nas-02')], [('planned', 'ok', None)] * 2)
        self.assertEqual(view['plan_ids'], [got['nas-01']['plan_id']])
        plan = changes.get_plan(self.conn, view['plan_ids'][0])
        self.assertEqual(sorted((t['type'], t['host'], t['params']['users']) for t in plan['tasks']),
                         [('ssh-ca-trust', 'nas-01', 'root'), ('ssh-ca-trust', 'nas-02', 'root')])
        self.assertEqual(sorted(e['host'] for e in self.audit() if e['action'] == 'host.batch.trust'), ['nas-01', 'nas-02'])

    def test_a_host_whose_scan_has_not_ended_is_not_planned(self):
        rows = self.rows(self.fetch('nas-01'))
        with self.scans_that_end_later(), mock.patch.object(hostbatch, 'CA_WAIT', 0):     # read when the batch runs: no wait at all
            r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {'trust_ca': True, 'scan': True}})
            row = self.wait(r.get_json()['batch_id'])['rows'][0]
        self.assertEqual((row['ca_trusted'], row['state']), (False, 'done'))
        self.assertIn('once the host is scanned', row['error'])

    def test_trusting_the_authority_needs_the_scan(self):
        rows = self.rows(self.fetch('nas-01'))
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {'trust_ca': True}})
        self.assertEqual(r.status_code, 400)
        self.assertIn('needs the scan', r.get_json()['error'])
        self.assertEqual(self.fake.passwords, [])

    def test_two_first_batches_make_one_key(self):
        barrier, got, errors = threading.Barrier(2), [], []

        def first():
            c = self.db.connect()
            try:
                barrier.wait()
                got.append(hostbatch.ensure_key(self.db, c, hostbatch.DEFAULT_KEY))
            except Exception as exc:
                errors.append(exc)
            finally:
                c.close()
        threads = [threading.Thread(target=first) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(g is None for g in got), [False, True], 'one made it, the other used it')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM ssh_keys WHERE name = :n', {'n': hostbatch.DEFAULT_KEY}), 1)
        self.assertIsNone(hostbatch.ensure_key(self.db, self.conn, hostbatch.DEFAULT_KEY))
        with self.assertRaises(vault.VaultError):
            hostbatch.ensure_key(self.db, self.conn, 'no-such-key')

    def test_retry_tells_two_ports_of_one_host_apart(self):
        rows = self.rows(self.fetch('nas-01 nas-01:2222'))
        self.assertEqual([(r['host'], r['port']) for r in rows], [('nas-01', 22), ('nas-01', 2222)])
        r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {}})
        bid = r.get_json()['batch_id']
        self.wait(bid)
        def connects():
            return sorted(e['detail']['port'] for e in self.audit() if e['action'] == 'host.batch.connect')
        for hosts, ports in ((['nas-01:2222'], [2222]), ([{'host': 'nas-01', 'port': 22}], [22]), (['nas-01'], [22, 2222])):
            before = connects()
            r = self.c.post(f'/api/setup/servers/{bid}/retry', json={'hosts': hosts, 'password': HOST_PW})
            self.assertEqual(r.status_code, 202, (hosts, r.get_json()))
            self.wait(bid)
            after = connects()
            for p in before:
                after.remove(p)
            self.assertEqual(after, ports, hosts)

    def test_retry_takes_only_hosts_of_the_batch(self):
        rows = self.rows(self.fetch('nas-01 nas-01:2222'))
        bid = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {}}).get_json()['batch_id']
        self.wait(bid)
        for bad in (['nas-01:2200'], ['nas-09'], [{'host': 'nas-01'}], [7]):
            self.assertEqual(self.c.post(f'/api/setup/servers/{bid}/retry', json={'hosts': bad, 'password': HOST_PW}).status_code, 400, bad)

    def test_the_batch_limit_counts_calls_not_hosts(self):
        rows = self.rows(self.fetch(' '.join(f'srv-{i}' for i in range(30))))
        codes = []
        for _ in range(7):
            r = self.c.post('/api/setup/servers/connect', json={'rows': rows, 'password': HOST_PW, 'options': {}})
            codes.append(r.status_code)
            if r.status_code == 202:
                self.wait(r.get_json()['batch_id'])
        self.assertEqual(codes, [202] * 6 + [429])

    def test_who_may(self):
        users.create(self.conn, 'vera', PW, 'viewer')
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'vera').status_code, 200)
        self.assertEqual(c.post('/api/setup/servers/keys', json={'text': 'nas-01'}).status_code, 403)
        self.assertEqual(c.get('/api/setup/servers/' + 'a' * 32).status_code, 403)
        self.assertEqual(self.c.get('/api/setup/servers/' + 'a' * 32).status_code, 404)


if __name__ == '__main__':
    unittest.main()
