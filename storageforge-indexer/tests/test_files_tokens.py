"""The main controller's SF Files read tokens (filesindex.py): one row each, so a use recorded at the same time as a revoke cannot
bring the token back (review M3), kept as their hash, in the backup."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import shutil
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import backup, filesindex
from storageforge_index.db import Database

from test_security import template_db


class Tokens(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = Path(tempfile.mkdtemp(prefix='sff-tok-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        shutil.copy(template_db(), self.tmp / 'db')
        self.db = Database(f'sqlite:///{self.tmp}/db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def test_a_use_read_before_a_revoke_does_not_bring_the_token_back(self):
        token, row = filesindex.issue(self.conn, 'sf files', ['*'], ['/'], 30, 'admin')
        used = filesindex.check(self.conn, token)
        stale = filesindex._tokens(self.conn) if hasattr(filesindex, '_tokens') else None   # what a touch read before the revoke
        filesindex.revoke(self.conn, row['id'], 'admin')
        with mock.patch.object(filesindex, '_tokens', return_value=stale, create=True):
            filesindex.touch(self.conn, used | {'used_at': 0})
        self.assertIsNone(filesindex.check(self.conn, token))
        self.assertTrue([t for t in filesindex.listing_tokens(self.conn) if t['id'] == row['id']][0]['revoked'])

    def test_tokens_are_rows_of_their_own_kept_as_their_hash_and_backed_up(self):
        token, row = filesindex.issue(self.conn, 'a', ['nas'], ['/srv'], 30, 'admin', write_back=True)
        filesindex.issue(self.conn, 'b', ['*'], ['/'], 30, 'admin')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM files_index_tokens'), 2)
        self.assertNotIn(token, str(self.conn.all('SELECT * FROM files_index_tokens')))
        got = filesindex.check(self.conn, token)
        self.assertEqual((got['hosts'], got['paths'], got['write_back']), (['nas'], ['/srv'], True))
        self.assertIn('files_index_tokens', backup.ESSENTIAL)
        with self.assertRaises(ValueError):
            filesindex.issue(self.conn, 'a', ['*'], ['/'], 30, 'admin')          # a live token has that name
        filesindex.touch(self.conn, got)
        self.assertIsNotNone([t for t in filesindex.listing_tokens(self.conn) if t['name'] == 'a'][0]['used_at'])


if __name__ == '__main__':
    unittest.main()


class Routes(unittest.TestCase):
    """The read route family on a real app: what it logs, how it is limited, which routes share the expensive slots."""

    def setUp(self):
        import tempfile
        from storageforge_index import server
        self.tmp = Path(tempfile.mkdtemp(prefix='sff-tokr-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        shutil.copy(template_db(), self.tmp / 'db')
        self.db = Database(f'sqlite:///{self.tmp}/db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.token, _ = filesindex.issue(self.conn, 'sf', ['*'], ['/'], 30, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)
        self.client = self.web.test_client()

    def test_an_admin_cannot_issue_or_revoke_without_a_fresh_factor(self):
        from signin import sign_in
        sign_in(self.client, 'admin1', fresh=False)
        for method, suffix in [('POST', ''), ('DELETE', '/' + filesindex.check(self.conn, self.token)['id'])]:
            r = self.client.open('/api/files-index/tokens' + suffix, method=method, json={'name': 'extra', 'hosts': ['*'], 'paths': ['/']})
            self.assertEqual(r.status_code, 403)
            self.assertTrue(r.get_json()['reauth'])
        self.assertIsNotNone(filesindex.check(self.conn, self.token))

    def test_search_and_duplicates_share_the_expensive_slots(self):
        from storageforge_index import server
        self.assertTrue({'/api/files-index/v1/search', '/api/files-index/v1/duplicates'} <= server.EXPENSIVE_ROUTES)

    def test_the_log_says_on_whose_behalf_the_index_was_read(self):
        from storageforge_index import errlog
        with mock.patch.object(errlog, 'say') as say:
            r = self.client.get('/api/files-index/v1/hosts', headers={'Authorization': f'Bearer {self.token}', 'X-SF-Files-User': 'alice\x1b[31m forged'})
        self.assertEqual(r.status_code, 200)
        said = ' '.join(str(c.args[0]) for c in say.call_args_list)
        self.assertIn('files-index sf for alice', said)
        self.assertNotIn('\x1b', said)

    def test_whether_storageforge_manages_a_file_is_asked_within_the_scope(self):
        from storageforge_files import paths
        h = {'Authorization': f'Bearer {self.token}'}
        self.assertTrue(self.client.get(f'/api/files-index/v1/managed?host=nas&p={paths.b64(b"/etc/fstab")}', headers=h).get_json()['managed'])
        self.assertFalse(self.client.get(f'/api/files-index/v1/managed?host=nas&p={paths.b64(b"/srv/a.txt")}', headers=h).get_json()['managed'])
        narrow, _ = filesindex.issue(self.conn, 'narrow', ['*'], ['/srv'], 30, 'admin')
        r = self.client.get(f'/api/files-index/v1/managed?host=nas&p={paths.b64(b"/etc/fstab")}', headers={'Authorization': f'Bearer {narrow}'})
        self.assertEqual(r.status_code, 404)

    def test_wrong_tokens_from_one_address_are_limited_whatever_their_ending(self):
        codes = [self.client.get('/api/files-index/v1/hosts', headers={'Authorization': f'Bearer sffi_wrong{i:04d}'}).status_code for i in range(40)]
        self.assertIn(429, codes)
        self.assertEqual(self.client.get('/api/files-index/v1/hosts', headers={'Authorization': f'Bearer {self.token}'},
                                         environ_base={'REMOTE_ADDR': '192.0.2.9'}).status_code, 200)
