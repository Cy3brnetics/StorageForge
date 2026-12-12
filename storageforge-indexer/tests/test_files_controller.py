"""The main controller's side of SF Files (filesindex.py, routes_filesindex.py): a read-only route family behind a token made by an
admin, kept as its hash, limited to its scope of hosts and paths before any answer leaves; and SF Files browsing a really scanned
folder through it, then checking that folder against what is on disk now (a security checkpoint of the design)."""
import os
import unittest

import test_feature_routes as tfr

from storageforge_files import index as index_mod, paths
from storageforge_files.library import Library
from storageforge_files.transport import Entry, FakeTransport

from filesfake import Files, allow

ODD = b'caf\xe9.bin'


class FilesIndex(tfr.Scanned):
    def setUp(self):
        super().setUp()
        (self.data / os.fsdecode(ODD)).write_bytes(b'odd')
        self.scan()
        self.root = str(self.data)
        r = self.client.post('/api/files-index/tokens', json={'name': 'sf files', 'hosts': [self.name], 'paths': [self.root]})
        self.assertEqual(r.status_code, 201, r.get_json())
        self.token, self.token_id = r.get_json()['token'], r.get_json()['id']
        self.bare = self.web.test_client()

    def get(self, url, token=None):
        return self.bare.get(url, headers={'Authorization': f'Bearer {token or self.token}', 'X-SF-Files-User': 'alice'})

    def listing(self, path: bytes, token=None):
        return self.get(f'/api/files-index/v1/listing?host={self.name}&p={paths.b64(path)}', token)

    def test_a_token_is_shown_once_and_kept_as_its_hash(self):
        rows = self.client.get('/api/files-index/tokens').get_json()['tokens']
        self.assertEqual(len(rows), 1)
        self.assertNotIn('sha256', rows[0])
        self.assertNotIn(self.token, str(rows))
        stored = self.conn.scalar("SELECT value_json FROM settings WHERE key = 'files_index.tokens'")
        self.assertNotIn(self.token, stored)

    def test_one_folder_from_the_index_within_the_scope(self):
        got = self.listing(os.fsencode(self.root)).get_json()
        names = {e['name']: e for e in got['entries']}
        self.assertTrue({'album', 'album-copy', 'old', 'report.pdf', 'gone.txt'} <= set(names))
        self.assertEqual(names['album']['type'], 'dir')
        self.assertEqual(names['report.pdf']['size'], 1 << 16)
        self.assertIsNotNone(got['scanned_at'])
        self.assertIn('caf\\xe9.bin', names)                   # a name that is not UTF-8, as a scan keeps it (backslashreplace)

    def test_outside_the_scope_is_not_there_and_above_it_is_only_the_way_down(self):
        self.assertEqual(self.listing(b'/etc').status_code, 404)
        parent = os.fsencode(os.path.dirname(self.root))
        got = self.listing(parent).get_json()
        self.assertTrue(got['partial'])
        self.assertEqual([e['name'] for e in got['entries']], [os.path.basename(self.root)])
        self.assertEqual(self.get(f'/api/files-index/v1/listing?host=elsewhere&path={self.root}').status_code, 404)

    def test_search_and_duplicates_are_limited_to_the_scope(self):
        got = self.get(f'/api/files-index/v1/search?q=*.jpg&limit=50').get_json()['results']
        self.assertTrue(got)
        self.assertTrue(all(r['path'].startswith(self.root + '/') for r in got))
        other = self.client.post('/api/files-index/tokens', json={'name': 'narrow', 'hosts': [self.name], 'paths': ['/nowhere']}).get_json()['token']
        self.assertEqual(self.get('/api/files-index/v1/search?q=*.jpg', other).get_json()['results'], [])
        dupes = self.get('/api/files-index/v1/duplicates?min_files=1&min_size=0').get_json()['groups']
        self.assertTrue(any({os.path.basename(c['path']) for c in g['copies']} == {'album', 'album-copy'} for g in dupes))
        self.assertEqual(self.get('/api/files-index/v1/hosts').get_json()['hosts'][0]['name'], self.name)

    def test_no_token_a_wrong_one_a_session_or_a_revoked_one_gets_nothing(self):
        self.assertEqual(self.bare.get('/api/files-index/v1/hosts').status_code, 401)
        self.assertEqual(self.get('/api/files-index/v1/hosts', 'sffi_wrong').status_code, 401)
        self.assertEqual(self.client.get('/api/files-index/v1/hosts').status_code, 401)        # an admin's session is no token
        self.assertEqual(self.client.delete(f'/api/files-index/tokens/{self.token_id}').status_code, 200)
        self.assertEqual(self.get('/api/files-index/v1/hosts').status_code, 401)

    def test_making_a_token_is_an_admins_and_audited(self):
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'files_index.%'")]
        self.assertIn('files_index.token', actions)
        for bad in ({'name': 'x', 'hosts': [], 'paths': ['/']}, {'name': 'x', 'hosts': ['*'], 'paths': ['relative']},
                    {'name': 'x', 'hosts': ['*'], 'paths': ['/'], 'days': 0}, {'name': '', 'hosts': ['*'], 'paths': ['/']}):
            self.assertEqual(self.client.post('/api/files-index/tokens', json=bad).status_code, 400, bad)

    def test_sf_files_browses_the_scanned_folder_then_checks_it_against_the_disk(self):
        send = lambda url, headers: (lambda r: (r.status_code, r.data))(self.bare.get(url, headers=headers))  # noqa: E731
        idx = index_mod.SendIndex(send, self.token)
        (self.data / 'after-the-scan.txt').write_text('new\n')
        (self.data / 'gone.txt').unlink()
        live = {}
        root = os.fsencode(self.root)
        for d in os.scandir(root):
            st = d.stat(follow_symlinks=False)
            live[root + b'/' + d.name] = Entry(d.name, 'dir' if d.is_dir(follow_symlinks=False) else 'file', st.st_size, int(st.st_mtime))
        f = Files(hosts={self.name: {}}, rules=[allow()])
        self.addCleanup(f.close)
        f.transport.files[self.name] = {root: ('dir', 0, 0, None), **live}
        f.library.index = idx
        b = f.browser('alice')
        first = b.get(f'/api/folder?host={self.name}&p={paths.b64(root)}').get_json()
        self.assertEqual(first['index']['state'], 'ok')
        self.assertIn('gone.txt', {e['name'] for e in first['entries']})
        checked = b.get(f'/api/verify?host={self.name}&p={paths.b64(root)}').get_json()
        got = {e['name']: e['state'] for e in checked['entries']}
        self.assertEqual((got['after-the-scan.txt'], got['gone.txt'], got['report.pdf'], got['caf\\xe9.bin']), ('new', 'gone', 'same', 'same'))
        self.assertEqual(checked['state'], 'verified')
        found = b.get(f'/api/search?q=*.jpg&host={self.name}').get_json()
        self.assertTrue(found['results'])
        self.assertIsInstance(f.library, Library)
        self.assertIsInstance(f.transport, FakeTransport)


if __name__ == '__main__':
    unittest.main()
