"""Cloud-init templates kept (design 2026-11-26-cloud-init-templates, CT-02): the store with its immutable versions, remove, the
version a saved plan pins, the limits, the comparison in sentences, the API with cloudinit.edit and hosts.command, its audit rows that
never hold a body, and the CLI. Runs on PostgreSQL too when STORAGEFORGE_TEST_PG is set (dbfactory)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dbfactory

from storageforge_index import cloudinit as ci
from storageforge_index import cloudinit_store as store
from storageforge_index import changes, server, users
from signin import sign_in

PW = 'a long enough password'
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtleWtleWtleWtleQ me@laptop'
PLAIN = {'note': 'web servers', 'packages': ['nginx', 'chrony'], 'timezone': 'UTC'}
MARKED = 'a-file-text-only-the-body-holds'


def vault_key(conn, name='laptop', pub=KEY):
    conn.execute("INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, comment, dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at, origin) "
                 "VALUES (:u, :n, 'ssh-ed25519', :k, :f, '', :b, :b, :b, :b, 1, 'generated')", {'u': 'u-' + name, 'n': name, 'k': pub, 'f': 'SHA256:' + name, 'b': b'x'})


def plan(conn, name, *cloudinit):
    """A saved change plan whose vm-create steps name these templates, as a plan saved with CT-05's field holds them."""
    body = {'name': name, 'tasks': [{'type': 'vm-create', 'host': 'kvm', 'params': {'name': f'vm{i}', 'cloudinit': c}} for i, c in enumerate(cloudinit)]}
    conn.execute('INSERT INTO change_plans (name, body_json, created_at, updated_at) VALUES (:n, :b, 1, 1)', {'n': name, 'b': json.dumps(body)})


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = dbfactory.make(self, Path(self.tmp.name) / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)


class Store(Base):
    def test_every_save_is_a_new_version_and_a_version_never_changes(self):
        v1 = store.save(self.conn, 'web-base', PLAIN, 'ann', note='first')
        self.assertEqual((v1['name'], v1['version'], v1['author']), ('web-base', 1, 'ann'))
        self.assertEqual(v1['sha256'], store.sha(ci.canonical(ci.check(PLAIN)[0])))
        v2 = store.save(self.conn, 'web-base', {**PLAIN, 'packages': ['nginx']}, 'bob', note='no chrony')
        self.assertEqual(v2['version'], 2)
        self.assertEqual(store.load(self.conn, 'web-base', 1)['packages'], ['nginx', 'chrony'], 'v1 is as it was saved')
        self.assertEqual(store.load(self.conn, 'web-base', 2)['packages'], ['nginx'])
        t = store.get(self.conn, 'web-base')
        self.assertEqual((t['current_version'], t['note'], t['created_by']), (2, 'web servers', 'ann'))
        self.assertEqual([(v['version'], v['author'], v['note']) for v in t['versions']], [(2, 'bob', 'no chrony'), (1, 'ann', 'first')])
        self.assertEqual(t['template']['packages'], ['nginx'])
        self.assertEqual(store.get(self.conn, 'web-base', version=1)['template']['packages'], ['nginx', 'chrony'])
        with self.assertRaises(Exception):          # the database itself refuses to change a version
            self.conn.execute("UPDATE cloudinit_template_versions SET note = 'x'")

    def test_a_name_is_found_without_regard_to_case_and_keeps_its_spelling(self):
        store.save(self.conn, 'Web-Base', PLAIN, 'ann')
        self.assertEqual(store.save(self.conn, 'web-base', PLAIN, 'ann')['version'], 2)
        self.assertEqual(store.get(self.conn, 'WEB-BASE')['name'], 'Web-Base')
        self.assertEqual([t['name'] for t in store.listing(self.conn)], ['login-only', 'Web-Base'])

    def test_names_that_are_refused(self):
        for bad in ('', '-x', 'a b', 'web@3', 'web:x', 'x' * 65, 'a/b'):
            with self.assertRaisesRegex(ValueError, 'name', msg=bad):
                store.save(self.conn, bad, PLAIN, 'ann')
        for reserved in ('login-only', 'Login-Only'):
            with self.assertRaisesRegex(ValueError, 'built in'):
                store.save(self.conn, reserved, PLAIN, 'ann')

    def test_a_body_is_checked_as_a_save_reads_it(self):
        with self.assertRaises(ci.TemplateError) as e:
            store.save(self.conn, 'web', {'colour': 'red'}, 'ann')
        self.assertIn('colour is not a field', str(e.exception))
        with self.assertRaisesRegex(ValueError, 'not a vault secret name'):
            store.save(self.conn, 'web', {'users': [{'name': 'deploy', 'password_secret': '../web-pw'}]}, 'ann')
        with self.assertRaisesRegex(ValueError, 'note'):
            store.save(self.conn, 'web', PLAIN, 'ann', note='two\nlines')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM cloudinit_templates'), 0, 'nothing is kept of a refused save')

    def test_a_vault_key_not_in_the_vault_is_a_warning(self):
        body = {'users': [{'name': 'deploy', 'ssh_keys': [{'vault_key': 'laptop'}]}]}
        self.assertIn('vault key laptop is not in the vault', ' '.join(store.save(self.conn, 'web', body, 'ann')['warnings']))
        vault_key(self.conn)
        self.assertEqual(store.save(self.conn, 'web', body, 'ann')['warnings'], [])

    def test_the_limits(self):
        with mock.patch.object(store, 'MAX_VERSIONS', 3):
            for _ in range(3):
                store.save(self.conn, 'web-base', PLAIN, 'ann')
            with self.assertRaisesRegex(ValueError, 'web-base has 3 versions: delete one that no saved plan uses, or save under a new name'):
                store.save(self.conn, 'web-base', PLAIN, 'ann')
        with mock.patch.object(store, 'MAX_TEMPLATES', 2):
            store.save(self.conn, 'db-base', PLAIN, 'ann')
            store.remove(self.conn, 'db-base', 'ann')           # a removed template keeps its place: its versions stay
            with self.assertRaisesRegex(ValueError, 'at most 2 templates'):
                store.save(self.conn, 'third', PLAIN, 'ann')

    def test_a_version_that_does_not_match_its_hash_is_refused(self):
        store.save(self.conn, 'web-base', PLAIN, 'ann')
        self.conn.execute('DROP TRIGGER cloudinit_template_versions_no_update' + ('' if self.db.dialect == 'sqlite' else ' ON cloudinit_template_versions'))
        self.conn.execute('UPDATE cloudinit_template_versions SET body_json = :b', {'b': ci.canonical(ci.check({'runcmd': [['reboot']]})[0])})
        with self.assertRaisesRegex(ValueError, 'web-base v1 does not match its hash'):
            store.load(self.conn, 'web-base', 1)

    def test_unknown_names_and_versions(self):
        with self.assertRaises(LookupError):
            store.get(self.conn, 'nope')
        store.save(self.conn, 'web', PLAIN, 'ann')
        with self.assertRaisesRegex(LookupError, 'web has no v7'):
            store.load(self.conn, 'web', 7)

    def test_used_by_reads_the_plans_as_json(self):
        store.save(self.conn, 'web-base', PLAIN, 'ann')
        plan(self.conn, 'two vms', 'web-base@1:' + 'a' * 64, 'WEB-BASE@1')
        plan(self.conn, 'another', 'web-base@2')
        plan(self.conn, 'other template', 'web-basement@1')
        self.conn.execute('INSERT INTO change_plans (name, body_json, created_at, updated_at) VALUES (:n, :b, 1, 1)',
                          {'n': 'just text', 'b': json.dumps({'name': 'just text', 'note': 'cloudinit web-base@1', 'tasks': []})})
        used = store.used_by(self.conn)
        self.assertEqual(sorted((u['plan'], u['version']) for u in used['web-base']), [('another', 2), ('two vms', 1)])
        self.assertEqual(store.listing(self.conn)[1]['used_by'], 2)

    def test_a_pinned_version_cannot_be_deleted_and_an_unpinned_one_can(self):
        for _ in range(3):
            store.save(self.conn, 'web-base', PLAIN, 'ann')
        plan(self.conn, 'web', 'web-base@2:' + 'b' * 64)
        with self.assertRaisesRegex(ValueError, 'web-base v2 is pinned by 1 saved plan: web'):
            store.delete_version(self.conn, 'web-base', 2)
        with self.assertRaisesRegex(ValueError, 'v3 is the newest version of web-base'):
            store.delete_version(self.conn, 'web-base', 3)      # so a number is never given to two bodies
        store.delete_version(self.conn, 'web-base', 1)
        self.assertEqual([v['version'] for v in store.get(self.conn, 'web-base')['versions']], [3, 2])
        with self.assertRaisesRegex(LookupError, 'web-base has no v1'):
            store.delete_version(self.conn, 'web-base', 1)
        self.assertEqual(store.save(self.conn, 'web-base', PLAIN, 'ann')['version'], 4)

    def test_a_version_deleted_after_plan_preparation_cannot_be_saved_as_a_pin(self):
        for _ in range(2):
            store.save(self.conn, 'web-base', PLAIN, 'ann')
        prepare = changes.prepare

        def prepare_then_delete(conn, body):
            prepared = prepare(conn, body)
            other = self.db.connect()
            try:
                store.delete_version(other, 'web-base', 1)
            finally:
                other.close()
            return prepared

        body = {'name': 'web', 'tasks': [{'type': 'vm-create', 'host': 'kvm', 'params': {'name': 'web', 'cloudinit': 'web-base@1'}}]}
        with mock.patch.object(changes, 'prepare', side_effect=prepare_then_delete):
            with self.assertRaisesRegex(ValueError, 'web-base has no v1'):
                changes.save_plan(self.conn, body, 'ann')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM change_plans'), 0)
        body['tasks'][0]['params']['cloudinit'] = 'web-base@2'
        self.assertTrue(changes.save_plan(self.conn, body, 'ann'))

    def test_the_last_version_is_not_deleted(self):
        store.save(self.conn, 'web-base', PLAIN, 'ann')
        with self.assertRaisesRegex(ValueError, 'only version'):
            store.delete_version(self.conn, 'web-base', 1)

    def test_remove_keeps_every_version_and_the_plans_that_pin_them(self):
        store.save(self.conn, 'web-base', PLAIN, 'ann')
        plan(self.conn, 'a', 'web-base@1')
        plan(self.conn, 'b', 'web-base@1')
        plan(self.conn, 'c', 'web-base@1')
        res = store.remove(self.conn, 'web-base', 'ann')
        self.assertEqual(res['message'], '3 saved plans use web-base and keep working; it can no longer be chosen for new steps')
        self.assertEqual([t['name'] for t in store.listing(self.conn)], ['login-only'])
        self.assertEqual([t['name'] for t in store.listing(self.conn, removed=True)], ['login-only', 'web-base'])
        self.assertEqual(store.load(self.conn, 'web-base', 1)['packages'], ['nginx', 'chrony'], 'a pinned version still renders')
        self.assertIsNotNone(store.get(self.conn, 'web-base')['removed_at'])
        with self.assertRaisesRegex(ValueError, 'was removed'):
            store.save(self.conn, 'web-base', PLAIN, 'ann')
        with self.assertRaisesRegex(ValueError, 'already removed'):
            store.remove(self.conn, 'web-base', 'ann')
        with self.assertRaisesRegex(ValueError, 'built in'):
            store.remove(self.conn, 'login-only', 'ann')

    def test_login_only_is_listed_first_and_has_no_row(self):
        first = store.listing(self.conn)[0]
        self.assertEqual((first['name'], first['builtin']), ('login-only', True))
        self.assertIn('built in', first['note'])
        self.assertEqual(store.get(self.conn, 'Login-Only')['builtin'], True)

    def test_two_versions_compared_in_sentences(self):
        store.save(self.conn, 'web-base', {'packages': ['nginx'], 'timezone': 'UTC', 'write_files': [{'path': '/etc/issue', 'content': 'a'}]}, 'ann')
        store.save(self.conn, 'web-base', {'packages': ['nginx', 'chrony'], 'timezone': 'Europe/Berlin',
                                           'write_files': [{'path': '/etc/issue', 'content': 'b'}, {'path': '/etc/motd', 'content': 'hi'}]}, 'ann')
        res = store.compare(self.conn, 'web-base', 1, 2)
        text = ' '.join(res['changes'])
        self.assertIn('Packages: chrony added.', text)
        self.assertIn('Time zone is UTC in v1 and Europe/Berlin in v2.', text)
        self.assertIn('1 file only in v2: /etc/motd.', text)
        self.assertIn('File /etc/issue changed.', text)
        self.assertEqual(store.compare(self.conn, 'web-base', 1, 1)['changes'], ['v1 and v1 are the same.'])

    def test_what_needs_hosts_command(self):
        def parts(body):
            return store.root_parts(ci.check(body)[0])
        self.assertEqual(parts(PLAIN), [])
        self.assertEqual(parts({'users': [{'name': 'deploy', 'sudo': 'nopasswd'}]}), [], 'sudo without a key logs nobody in')
        self.assertEqual(parts({'users': [{'name': 'deploy', 'ssh_keys': [{'pubkey': KEY}]}]}), [], 'a key without sudo is not root')
        self.assertEqual(parts({'runcmd': [['true']]}), ['commands'])
        self.assertEqual(parts({'bootcmd': [['true']]}), ['commands'])
        self.assertEqual(parts({'write_files': [{'path': '/etc/motd', 'content': 'hi'}]}), ['files'])
        self.assertEqual(parts({'extra': 'snap:\n  commands: []\n'}), ['the extra block'])
        self.assertEqual(parts({'users': [{'name': 'deploy', 'sudo': 'nopasswd', 'ssh_keys': [{'pubkey': KEY}]}]}),
                         ['user deploy, whose key has sudo'])

    def test_a_preview_of_a_saved_version_an_unsaved_body_and_login_only(self):
        vault_key(self.conn, pub=KEY + ' with a comment')
        store.save(self.conn, 'web-base', {**PLAIN, 'users': [{'name': 'deploy', 'ssh_keys': [{'vault_key': 'laptop'}]}]}, 'ann')
        r = store.preview(self.conn, name='web-base', target='vm-create', vm={'name': 'web-01', 'ssh_key': KEY})
        self.assertEqual((r['template'], r['version'], r['target']), ('web-base', 1, 'vm-create'))
        self.assertIn('"nginx"', r['files']['user-data'])
        self.assertIn(' '.join(KEY.split()[:2]), r['files']['user-data'], 'a vault key\'s public half, without its comment')
        self.assertIn('randhash:deploy', r['slots'])
        self.assertIsNone(r['files']['vendor-data'])
        self.assertEqual(set(r['sha256']), {'user-data', 'meta-data'})
        r = store.preview(self.conn, template={'packages': ['htop']}, target='incus')
        self.assertIn('"htop"', r['files']['user-data'])
        self.assertIsNone(r['version'])
        r = store.preview(self.conn, name='login-only', target='pve-native', vm={'name': 'web-01', 'storage': 'local', 'user': 'gabe'})
        self.assertIn('--ciuser', r['qm']['set'])
        self.assertTrue(store.preview(self.conn, name='web-base', target='truenas')['files']['meta-data'].startswith('instance-id: sf-'),
                        'TrueNAS takes a seed written on the appliance, with a meta-data (CT-09)')
        self.assertIsNone(store.preview(self.conn, name='web-base', target='xo')['files']['meta-data'], 'Xen Orchestra writes its own (CT-09)')
        with self.assertRaises(ci.TemplateError):
            store.preview(self.conn, template={'params': [{'name': 'addr', 'kind': 'ip', 'required': True}],
                                               'hostname': '{name}'}, target='vm-create', values={'addr': 'not-an-ip'})
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM cloudinit_template_versions'), 1, 'a preview saves nothing')


class Api(Base):
    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)
        self.root = self.login('root')

    def login(self, name, role=None):
        if role:
            users.create(self.conn, name, PW, role)
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def audit(self, action):
        return [(r[0], json.loads(r[1])) for r in self.conn.all('SELECT actor, detail_json FROM audit_log WHERE action = :a ORDER BY audit_id', {'a': action})]

    def test_save_list_show_compare_preview_and_remove_through_the_routes(self):
        c = self.root
        r = c.put('/api/cloudinit/templates/web-base', json={'template': {**PLAIN, 'write_files': [{'path': '/etc/motd', 'content': MARKED}]}, 'note': 'first'})
        self.assertEqual(r.status_code, 200, r.json)
        self.assertEqual((r.json['version'], r.json['author']), (1, 'root'))
        sha = r.json['sha256']
        self.assertEqual(c.put('/api/cloudinit/templates/web-base', json={'template': PLAIN}).json['version'], 2)
        listed = c.get('/api/cloudinit/templates').json
        self.assertEqual([t['name'] for t in listed['templates']], ['login-only', 'web-base'])
        self.assertIn('users', listed['fields'])
        self.assertIn('vm-create', listed['targets'])
        shown = c.get('/api/cloudinit/templates/web-base?version=1').json
        self.assertEqual(shown['template']['write_files'][0]['content'], MARKED)
        self.assertEqual(c.get('/api/cloudinit/templates/web-base/compare?a=1&b=2').json['changes'], ['1 file only in v1: /etc/motd.'])
        p = c.post('/api/cloudinit/render', json={'name': 'web-base', 'version': 1, 'target': 'vm-create', 'vm': {'name': 'web-01'}})
        self.assertEqual(p.status_code, 200, p.json)
        self.assertIn(MARKED, p.json['files']['user-data'])
        self.assertEqual(c.delete('/api/cloudinit/templates/web-base?version=1').status_code, 200)
        r = c.delete('/api/cloudinit/templates/web-base')
        self.assertEqual(r.status_code, 200, r.json)
        self.assertEqual(r.json['message'], 'no saved plan uses web-base; it can no longer be chosen for new steps')
        self.assertEqual([t['name'] for t in c.get('/api/cloudinit/templates').json['templates']], ['login-only'])
        self.assertEqual([t['name'] for t in c.get('/api/cloudinit/templates?removed=1').json['templates']], ['login-only', 'web-base'])
        # audited with the name, the version and the hash: never the body
        self.assertEqual(self.audit('cloudinit.template.save')[0], ('web:root', {'name': 'web-base', 'version': 1, 'sha256': sha}))
        self.assertEqual([d for _, d in self.audit('cloudinit.template.remove')], [{'name': 'web-base', 'version': 1}, {'name': 'web-base'}])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM audit_log WHERE detail_json LIKE :m', {'m': f'%{MARKED}%'}), 0)

    def test_errors_and_their_status(self):
        c = self.root
        self.assertEqual(c.get('/api/cloudinit/templates/nope').status_code, 404)
        self.assertEqual(c.delete('/api/cloudinit/templates/nope').status_code, 404)
        r = c.put('/api/cloudinit/templates/web', json={'template': {'colour': 'red', 'timezone': 'x y'}})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(len(r.json['problems']), 2, r.json)
        self.assertEqual(c.put('/api/cloudinit/templates/login-only', json={'template': PLAIN}).status_code, 400)
        self.assertEqual(c.put('/api/cloudinit/templates/web', json={}).status_code, 400)
        self.assertEqual(c.post('/api/cloudinit/render', json={'name': 'web-base', 'target': 'vm-create'}).status_code, 404)
        self.assertEqual(c.post('/api/cloudinit/render', json={'target': 'nowhere'}).status_code, 400)
        self.assertEqual(c.get('/api/cloudinit/templates/web/compare?a=1').status_code, 400)

    def test_a_large_template_fits_in_a_request(self):
        files = [{'path': f'/srv/f{i}', 'content': 'x' * 15000} for i in range(3)]
        r = self.root.put('/api/cloudinit/templates/big', json={'template': {'write_files': files}})
        self.assertEqual(r.status_code, 200, r.json)
        p = self.root.post('/api/cloudinit/render', json={'template': {'write_files': files}, 'target': 'vm-create'})
        self.assertEqual(p.status_code, 200, p.json)

    def test_who_may_do_what(self):
        viewer, operator = self.login('val', 'viewer'), self.login('otto', 'operator')
        self.assertEqual(viewer.get('/api/cloudinit/templates').status_code, 200)
        self.assertEqual(viewer.post('/api/cloudinit/render', json={'target': 'vm-create'}).status_code, 200, 'a preview is a read')
        self.assertEqual(viewer.put('/api/cloudinit/templates/web', json={'template': PLAIN}).status_code, 403)
        # the operator role holds cloudinit.edit, not hosts.command: plain fields only
        self.assertEqual(operator.put('/api/cloudinit/templates/web', json={'template': PLAIN}).status_code, 200)
        for body in ({'runcmd': [['true']]}, {'bootcmd': [['true']]}, {'write_files': [{'path': '/etc/motd', 'content': 'hi'}]},
                     {'extra': 'snap:\n  commands: []\n'}, {'users': [{'name': 'deploy', 'sudo': 'nopasswd', 'ssh_keys': [{'pubkey': KEY}]}]}):
            self.assertEqual(operator.put('/api/cloudinit/templates/web', json={'template': body}).status_code, 403, body)
            self.assertEqual(self.root.put('/api/cloudinit/templates/web', json={'template': body}).status_code, 200, body)
        self.assertEqual(viewer.delete('/api/cloudinit/templates/web').status_code, 403)
        self.assertEqual(operator.delete('/api/cloudinit/templates/web').status_code, 200)
        self.assertEqual(store.get(self.conn, 'web')['current_version'], 6, 'no refused save left a version')


class Cli(Base):
    def cli(self, *args):
        from storageforge_index import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(['--db', self.db.url, 'cloudinit', *args])
        return rc, out.getvalue() + err.getvalue()

    def test_a_round_trip(self):
        d = Path(self.tmp.name)
        (d / 'web.json').write_text(json.dumps(PLAIN))
        (d / 'web.yaml').write_text('note: web servers\npackages: [nginx]\ntimezone: Europe/Berlin\n')
        rc, out = self.cli('save', 'web-base', str(d / 'web.json'), '--note', 'first')
        self.assertEqual(rc, 0, out)
        self.assertIn('saved web-base v1', out)
        self.assertEqual(self.cli('save', 'web-base', str(d / 'web.yaml'))[0], 0)
        rc, out = self.cli('list')
        self.assertEqual(rc, 0, out)
        self.assertIn('login-only', out)
        self.assertIn('web-base', out)
        rc, out = self.cli('show', 'web-base', '--version', '1', '--json')
        self.assertEqual(json.loads(out)['packages'], ['nginx', 'chrony'])
        rc, out = self.cli('compare', 'web-base', '1', '2')
        self.assertIn('Packages: chrony removed.', out)
        rc, out = self.cli('render', 'web-base@1', '--for', 'vm-create', '--vm', 'web-01', '--out', str(d / 'seed'))
        self.assertEqual(rc, 0, out)
        self.assertIn('"chrony"', (d / 'seed' / 'user-data').read_text())
        self.assertIn('instance-id: sf-web-01-@@SF:stamp@@', (d / 'seed' / 'meta-data').read_text())
        self.assertFalse((d / 'seed' / 'network-config').exists())
        rc, out = self.cli('render', 'web-base', '--for', 'incus')
        self.assertEqual(rc, 0, out)
        self.assertIn('Europe/Berlin', out)
        self.assertEqual(self.cli('remove', 'web-base', '--version', '1')[0], 0)
        rc, out = self.cli('remove', 'web-base')
        self.assertEqual(rc, 0, out)
        self.assertIn('can no longer be chosen', out)
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'cloudinit.%' ORDER BY audit_id")]
        self.assertEqual(actions, ['cloudinit.template.save', 'cloudinit.template.save', 'cloudinit.template.remove', 'cloudinit.template.remove'])
        self.assertTrue(all(r[0].startswith('cli:') for r in self.conn.all("SELECT actor FROM audit_log WHERE action LIKE 'cloudinit.%'")))

    def test_refusals_exit_1_with_the_reasons(self):
        d = Path(self.tmp.name)
        (d / 'bad.json').write_text(json.dumps({'timezone': 'x y', 'colour': 'red'}))
        rc, out = self.cli('save', 'web', str(d / 'bad.json'))
        self.assertEqual(rc, 1)
        self.assertIn('colour is not a field', out)
        self.assertIn('Time zone', out)
        self.assertEqual(self.cli('show', 'nope')[0], 1)
        (d / 'list.yaml').write_text('- a\n')
        self.assertEqual(self.cli('save', 'web', str(d / 'list.yaml'))[0], 1)


if __name__ == '__main__':
    unittest.main()
