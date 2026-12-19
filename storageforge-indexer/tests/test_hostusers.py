"""Host accounts in bulk (hostusers.py, routes_hostusers.py): the list, the CSV, where a password may go and where it may not, and the
sync script itself, in bash, against stand-in account tools (fixtures/fake_accounts.py)."""
import base64
import csv
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from signin import sign_in

from storageforge_index import deploy, hostusers, server, users

PW = 'a long enough password'
FAKE = Path(__file__).with_name('fixtures') / 'fake_accounts.py'
TOOLS = ('id', 'getent', 'useradd', 'usermod', 'userdel', 'groupadd', 'gpasswd', 'chpasswd', 'passwd', 'smbpasswd', 'pdbedit', 'pkill')


def enroll(conn, db, *hosts):
    for h in hosts:
        conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at)
                         VALUES (:h, :h, 'scan', '{{}}', {db.ts(':t')})""", {'h': h, 't': 1600000000})
        deploy.set_access(conn, h, 'ready', '', 'test')


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='sfhu-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        enroll(self.conn, self.db, 'nas', 'pc', 'web')


class List(Base):
    def test_a_new_account_gets_the_next_free_uid_from_3000(self):
        a = hostusers.create(self.conn, {'username': 'alice'}, 't')
        b = hostusers.create(self.conn, {'username': 'bob', 'groups': 'sfshare, media'}, 't')
        self.assertEqual((a['uid'], b['uid'], b['groups']), (3000, 3001, ['sfshare', 'media']))

    def test_names_that_are_the_systems_or_unsafe_are_refused(self):
        for name in ('root', 'sfshare', 'Alice', '1abc', 'a;b', 'x' * 40, ''):
            with self.assertRaises(hostusers.HostUserError, msg=name):
                hostusers.create(self.conn, {'username': name}, 't')
        for bad in ({'shell': '/bin/evil'}, {'full_name': 'a\nb'}, {'full_name': 'x:y'}, {'groups': ['ok', 'Bad!']},
                    {'uid': 500}, {'hosts': ['not-enrolled']}):
            with self.assertRaises(hostusers.HostUserError, msg=bad):
                hostusers.create(self.conn, {'username': 'carol', **bad}, 't')

    def test_a_uid_belongs_to_one_account(self):
        hostusers.create(self.conn, {'username': 'alice', 'uid': 4000}, 't')
        with self.assertRaisesRegex(hostusers.HostUserError, 'alice'):
            hostusers.create(self.conn, {'username': 'bob', 'uid': 4000}, 't')

    def test_a_removed_account_is_still_taken_off_hosts_until_forgotten(self):
        hostusers.create(self.conn, {'username': 'alice'}, 't')
        hostusers.remove(self.conn, 'alice', True, 't')
        self.assertEqual(hostusers.listing(self.conn), [])
        script = hostusers.sync_script(self.conn, 'nas')
        self.assertIn("U_NAME=(alice)", script)
        self.assertIn("U_STATE=(absent)", script)
        self.assertIn("U_RMHOME=(1)", script)
        hostusers.forget(self.conn, 'alice')
        self.assertNotIn('alice', hostusers.sync_script(self.conn, 'nas'))

    def test_an_account_is_absent_on_the_hosts_it_does_not_name(self):
        hostusers.create(self.conn, {'username': 'alice', 'hosts': ['nas']}, 't')
        self.assertEqual(hostusers.targets(self.conn), {'alice': ['nas']})
        self.assertIn('U_STATE=(present)', hostusers.sync_script(self.conn, 'nas'))
        self.assertIn('U_STATE=(absent)', hostusers.sync_script(self.conn, 'pc'))

    def test_generated_passwords_are_long_mixed_and_unambiguous(self):
        for _ in range(50):
            pw = hostusers.generate_password()
            self.assertEqual(len(pw), 20)
            self.assertTrue(any(c.isupper() for c in pw) and any(c.islower() for c in pw) and any(c.isdigit() for c in pw))
            self.assertFalse(set(pw) & set('Il1O0o'))

    def test_the_csv_cannot_start_a_formula(self):
        rows = [{'username': 'alice', 'full_name': '=HYPERLINK("x")', 'uid': 3000, 'samba': True}]
        got = list(csv.reader(io.StringIO(hostusers.csv_text(rows, {'alice': 'Secret123abc'}, {'alice': ['nas', 'pc']}, 0))))
        self.assertEqual(got[0], ['username', 'password', 'full_name', 'uid', 'samba', 'hosts', 'changed_at'])
        self.assertEqual(got[1], ['alice', 'Secret123abc', "'=HYPERLINK(\"x\")", '3000', 'yes', 'nas pc', '1970-01-01T00:00:00Z'])

    def test_passwords_go_on_stdin_to_the_hosts_the_account_is_on_and_never_in_the_script(self):
        hostusers.create(self.conn, {'username': 'alice', 'hosts': ['nas', 'pc']}, 't')
        hostusers.create(self.conn, {'username': 'bob'}, 't')
        items = {it['host']: it for it in hostusers.deploy_items(self.conn, 'apply', {'alice': 'AlicePassword9', 'bob': 'BobPassword99'})}
        self.assertEqual(sorted(items), ['nas', 'pc', 'web'])
        for h, it in items.items():
            self.assertNotIn('AlicePassword9', it['script'])
            self.assertNotIn('BobPassword99', it['script'])
            self.assertEqual(it['args'], ['--apply'])
        web = items['web']['data'].decode()
        self.assertIn('PW bob ' + base64.b64encode(b'BobPassword99').decode(), web)
        self.assertNotIn('PW alice', web)
        self.assertIn('PW alice', items['nas']['data'].decode())
        report = hostusers.deploy_items(self.conn, 'report', {'alice': 'AlicePassword9'})
        self.assertFalse(any('data' in it for it in report), 'a dry run is sent no password')

    def test_the_script_is_valid_bash(self):
        hostusers.create(self.conn, {'username': 'alice', 'full_name': "Alice O'Neil", 'groups': ['sfshare'], 'samba': True}, 't')
        text = hostusers.sync_script(self.conn, 'nas')
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)


class Routes(Base):
    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)
        self.started = []

        def start_group(db, items, actor, **kw):
            self.started.append((items, kw))
            return 'a' * 32
        patch = mock.patch.object(deploy, 'start_group', start_group)
        patch.start()
        self.addCleanup(patch.stop)

    def client(self, name='root', role=None):
        if role:
            users.create(self.conn, name, PW, role)
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def audit_text(self):
        return json.dumps(self.conn.all('SELECT * FROM audit_log'), default=str)

    def test_create_applies_and_gives_the_generated_password_once_as_a_csv(self):
        c = self.client()
        r = c.post('/api/hostusers', json={'username': 'alice', 'groups': ['sfshare'], 'samba': True})
        self.assertEqual(r.status_code, 200, r.get_json())
        body = r.get_json()
        rows = list(csv.DictReader(io.StringIO(body['csv'])))
        self.assertEqual([(x['username'], x['hosts']) for x in rows], [('alice', 'nas pc web')])
        pw = rows[0]['password']
        items, kw = self.started[0]
        self.assertEqual((kw['kind'], kw['mode']), ('hostusers', 'apply'))
        self.assertTrue(all(base64.b64encode(pw.encode()).decode() in it['data'].decode() for it in items))
        self.assertNotIn(pw, self.audit_text())
        self.assertNotIn(pw, json.dumps(c.get('/api/hostusers').get_json()))
        self.assertIsNotNone(hostusers.get(self.conn, 'alice')['password_changed_at'])

    def test_one_button_gives_everyone_a_new_password(self):
        c = self.client()
        for n in ('alice', 'bob', 'carol'):
            c.post('/api/hostusers', json={'username': n, 'password': 'given password ok'})
        self.started.clear()
        body = c.post('/api/hostusers/passwords', json={}).get_json()
        rows = list(csv.DictReader(io.StringIO(body['csv'])))
        self.assertEqual(sorted(x['username'] for x in rows), ['alice', 'bob', 'carol'])
        self.assertEqual(len({x['password'] for x in rows}), 3)
        self.assertTrue(body['filename'].endswith('.csv'))
        items, kw = self.started[0]
        self.assertEqual(kw['options'], {'passwords': True})
        for x in rows:
            self.assertNotIn(x['password'], self.audit_text())

    def test_a_typed_password_is_for_one_account_and_not_echoed(self):
        c = self.client()
        c.post('/api/hostusers', json={'username': 'alice'})
        c.post('/api/hostusers', json={'username': 'bob'})
        self.assertEqual(c.post('/api/hostusers/passwords', json={'password': 'typed password 1'}).status_code, 400)
        body = c.post('/api/hostusers/passwords', json={'users': ['alice'], 'password': 'typed password 1'}).get_json()
        self.assertNotIn('csv', body)
        self.assertEqual(c.post('/api/hostusers/passwords', json={'users': ['alice'], 'password': 'short'}).status_code, 400)

    def test_edit_and_delete_apply_and_deleting_a_home_takes_destructive(self):
        c = self.client()
        c.post('/api/hostusers', json={'username': 'alice'})
        r = c.put('/api/hostusers/alice', json={'shell': '/usr/bin/zsh', 'locked': True, 'hosts': ['nas']})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual((r.get_json()['user']['shell'], r.get_json()['user']['locked']), ('/usr/bin/zsh', True))
        self.assertEqual(len(self.started), 2)
        self.assertEqual(c.delete('/api/hostusers/alice', json={'remove_home': True}).status_code, 200)
        self.assertEqual(c.get('/api/hostusers').get_json()['removed'][0]['username'], 'alice')
        self.assertEqual(c.post('/api/hostusers/alice/forget', json={}).status_code, 200)
        self.assertEqual(c.get('/api/hostusers').get_json()['removed'], [])

    def test_a_privileged_group_takes_hosts_command(self):
        admin = self.client()
        admin.post('/api/roles', json={'name': 'helpdesk', 'permissions': ['hostusers.manage', 'deploy.apply', 'deploy.report', 'deploy.view']})
        c = self.client('hd', 'helpdesk')
        self.assertEqual(c.post('/api/hostusers', json={'username': 'alice', 'groups': ['sudo']}).status_code, 403)
        self.assertEqual(c.post('/api/hostusers', json={'username': 'alice', 'groups': ['sfshare']}).status_code, 200)
        self.assertEqual(c.put('/api/hostusers/alice', json={'groups': ['wheel']}).status_code, 403)
        self.assertEqual(c.delete('/api/hostusers/alice', json={'remove_home': True}).status_code, 403)

    def test_an_account_already_in_a_privileged_group_takes_hosts_command_to_change_or_give_a_password(self):
        admin = self.client()
        admin.post('/api/hostusers', json={'username': 'ops', 'groups': ['sudo'], 'locked': True})
        admin.post('/api/hostusers', json={'username': 'alice', 'groups': ['sfshare']})
        admin.post('/api/roles', json={'name': 'helpdesk', 'permissions': ['hostusers.manage', 'deploy.apply', 'deploy.report', 'deploy.view']})
        c = self.client('hd', 'helpdesk')
        self.started.clear()
        self.assertEqual(c.put('/api/hostusers/ops', json={'locked': False}).status_code, 403)
        self.assertEqual(c.put('/api/hostusers/ops', json={'groups': ['sfshare']}).status_code, 403)
        self.assertEqual(c.post('/api/hostusers/passwords', json={'users': ['ops'], 'password': 'typed password 1'}).status_code, 403)
        self.assertEqual(c.post('/api/hostusers/passwords', json={}).status_code, 403)       # everyone includes ops
        self.assertEqual(self.started, [])
        self.assertTrue(hostusers.get(self.conn, 'ops')['locked'])
        self.assertEqual(c.post('/api/hostusers/passwords', json={'users': ['alice']}).status_code, 200)
        self.assertEqual(c.put('/api/hostusers/alice', json={'shell': '/usr/bin/zsh'}).status_code, 200)

    def test_an_operator_may_not_manage_host_accounts(self):
        c = self.client('op', 'operator')
        self.assertEqual(c.get('/api/hostusers').status_code, 403)
        self.assertEqual(c.post('/api/hostusers', json={'username': 'alice'}).status_code, 403)

    def test_a_dry_run_sync_is_a_report(self):
        c = self.client()
        c.post('/api/hostusers', json={'username': 'alice'})
        self.assertEqual(c.post('/api/hostusers/sync', json={'mode': 'report'}).status_code, 200)
        items, kw = self.started[-1]
        self.assertEqual(kw['mode'], 'report')
        self.assertTrue(all(it['args'] == [] and 'data' not in it for it in items))


class Script(Base):
    """The sync script in bash, as the runner would run it, against fake account tools and a fake Samba."""

    def setUp(self):
        super().setUp()
        self.bin = Path(self.tmp) / 'bin'
        self.bin.mkdir()
        for t in TOOLS:
            (self.bin / t).symlink_to(FAKE)
        self.state = Path(self.tmp) / 'accounts.json'
        self.marks = Path(self.tmp) / 'marks'
        self.write({'users': {'archie': {'uid': 1000, 'group': 'archie', 'shell': '/bin/bash', 'gecos': '', 'status': 'P', 'expired': False},
                              'daemon': {'uid': 1, 'group': 'daemon', 'shell': '/usr/sbin/nologin', 'gecos': '', 'status': 'L', 'expired': False}},
                    'groups': {'archie': {'gid': 1000, 'members': []}, 'daemon': {'gid': 1, 'members': []}, 'media': {'gid': 1500, 'members': []}},
                    'smb': {}})

    def write(self, st):
        self.state.write_text(json.dumps(st))

    def read(self):
        return json.loads(self.state.read_text())

    def run_sync(self, mode='apply', passwords=None):
        items = {it['host']: it for it in hostusers.deploy_items(self.conn, mode, passwords)}
        it = items['nas']
        env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'FAKE_ACCOUNTS': str(self.state),
               'SF_HOSTUSERS_MARKS': str(self.marks)}
        r = subprocess.run(['bash', '-c', it['script'], 'sync', *it['args']], input=it.get('data', b''), env=env, capture_output=True,
                           timeout=60)
        return r.returncode, r.stdout.decode() + r.stderr.decode()

    def test_a_dry_run_changes_nothing(self):
        hostusers.create(self.conn, {'username': 'alice', 'groups': ['media']}, 't')
        rc, out = self.run_sync('report')
        self.assertEqual(rc, 0, out)
        self.assertIn('missing   alice is not here (would be UID 3000)', out)
        self.assertNotIn('alice', self.read()['users'])

    def test_apply_makes_the_account_joins_groups_and_sets_both_passwords_without_printing_them(self):
        hostusers.create(self.conn, {'username': 'alice', 'full_name': 'Alice Smith', 'groups': ['sfshare', 'media'], 'samba': True}, 't')
        rc, out = self.run_sync('apply', {'alice': 'Sup3rSecretPassword'})
        self.assertEqual(rc, 0, out)
        st = self.read()
        self.assertEqual((st['users']['alice']['uid'], st['users']['alice']['gecos'], st['users']['alice']['status']), (3000, 'Alice Smith', 'P'))
        self.assertEqual(st['groups']['sfshare']['gid'], 2900)
        self.assertIn('alice', st['groups']['sfshare']['members'])
        self.assertIn('alice', st['groups']['media']['members'])
        self.assertEqual(st['smb'], {'alice': 'enabled'})
        fed = (Path(str(self.state) + '.stdin')).read_text()
        self.assertIn("chpasswd: 'alice:Sup3rSecretPassword\\n'", fed)
        self.assertIn("smbpasswd: 'Sup3rSecretPassword\\nSup3rSecretPassword\\n'", fed)
        self.assertNotIn('Sup3rSecretPassword', out)
        self.assertNotIn('Sup3rSecretPassword', Path(str(self.state) + '.log').read_text(), 'a password on a command line')
        self.assertTrue((self.marks / 'alice').exists())
        rc, out = self.run_sync('report')
        self.assertEqual(rc, 0, out)
        self.assertNotIn('missing', out, 'applied once, the dry run finds nothing left to do')

    def test_a_group_the_list_drops_is_left_and_a_lock_is_undone(self):
        hostusers.create(self.conn, {'username': 'alice', 'groups': ['media'], 'locked': True}, 't')
        self.run_sync('apply', {'alice': 'Sup3rSecretPassword'})
        st = self.read()
        self.assertEqual((st['users']['alice']['status'], st['users']['alice']['expired']), ('L', True))
        hostusers.update(self.conn, 'alice', {'groups': [], 'locked': False}, 't')
        rc, out = self.run_sync('apply')
        self.assertEqual(rc, 0, out)
        st = self.read()
        self.assertNotIn('alice', st['groups']['media']['members'])
        self.assertEqual((st['users']['alice']['status'], st['users']['alice']['expired']), ('P', False))

    def test_removal_takes_only_what_storageforge_made(self):
        hostusers.create(self.conn, {'username': 'alice'}, 't')
        hostusers.create(self.conn, {'username': 'archie'}, 't')         # there before: looked after, never deleted
        self.run_sync('apply')
        hostusers.remove(self.conn, 'alice', False, 't')
        hostusers.remove(self.conn, 'archie', False, 't')
        rc, out = self.run_sync('apply')
        self.assertEqual(rc, 0, out)
        st = self.read()
        self.assertNotIn('alice', st['users'])
        self.assertIn('archie', st['users'])
        self.assertIn('archie was here before StorageForge managed it: kept', out)
        self.assertFalse((self.marks / 'alice').exists())

    def test_a_system_account_and_a_taken_uid_are_conflicts(self):
        self.conn.execute("INSERT INTO host_users (username, uid, created_at, updated_at) VALUES ('daemon', 3005, 0, 0)")
        hostusers.create(self.conn, {'username': 'bob', 'uid': 1000}, 't')
        rc, out = self.run_sync('apply')
        self.assertEqual(rc, 1)
        self.assertIn('daemon is a system account here (UID 1): not touched', out)
        self.assertIn('UID 1000 is already archie here: bob not made', out)
        self.assertNotIn('bob', self.read()['users'])


if __name__ == '__main__':
    unittest.main()
