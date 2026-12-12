"""The main controller's SF Files read tokens (filesindex.py): one row each, so a use recorded at the same time as a revoke cannot
bring the token back (review M3), kept as their hash, in the backup."""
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
