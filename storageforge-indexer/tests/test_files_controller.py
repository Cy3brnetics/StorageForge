"""The main controller's side of SF Files (filesindex.py, routes_filesindex.py): a read-only route family behind a token made by an
admin, kept as its hash, limited to its scope of hosts and paths before any answer leaves; and SF Files browsing a really scanned
folder through it, then checking that folder against what is on disk now (a security checkpoint of the design)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import unittest

import test_feature_routes as tfr

from storageforge_files import index as index_mod, paths
from storageforge_files.library import Library
from storageforge_files.transport import Entry, FakeTransport

from filesfake import Files, allow

ODD = b'caf\xe9.bin'


class _Scoped(tfr.Scanned):
    """A real scan, a read token and a write-back token, both scoped to the scanned folder."""

    def setUp(self):
        super().setUp()
        (self.data / os.fsdecode(ODD)).write_bytes(b'odd')
        self.scan()
        self.root = str(self.data)
        r = self.client.post('/api/files-index/tokens', json={'name': 'sf files', 'hosts': [self.name], 'paths': [self.root]})
        self.assertEqual(r.status_code, 201, r.get_json())
        self.token, self.token_id = r.get_json()['token'], r.get_json()['id']
        self.bare = self.web.test_client()
        r = self.client.post('/api/files-index/tokens', json={'name': 'sf files wb', 'hosts': [self.name], 'paths': [self.root], 'write_back': True})
        self.wb_token = r.get_json()['token']

    def send(self, url, headers, body=None):
        r = self.bare.get(url, headers=headers) if body is None else self.bare.post(url, headers=headers, json=body)
        return r.status_code, r.data

    def get(self, url, token=None):
        return self.bare.get(url, headers={'Authorization': f'Bearer {token or self.token}', 'X-SF-Files-User': 'alice'})

    def listing(self, path: bytes, token=None):
        return self.get(f'/api/files-index/v1/listing?host={self.name}&p={paths.b64(path)}', token)



class FilesIndex(_Scoped):
    def test_a_token_is_shown_once_and_kept_as_its_hash(self):
        rows = self.client.get('/api/files-index/tokens').get_json()['tokens']
        self.assertEqual(sorted(r['write_back'] for r in rows), [False, True])
        self.assertNotIn('sha256', rows[0])
        self.assertNotIn(self.token, str(rows))
        stored = str(self.conn.all('SELECT * FROM files_index_tokens'))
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
        idx = index_mod.SendIndex(self.send, self.wb_token)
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
        self.assertEqual(checked['write_back']['state'], 'sent')
        self.assertEqual((checked['write_back']['added'], checked['write_back']['removed']), (1, 1))
        again = b.get(f'/api/folder?host={self.name}&p={paths.b64(root)}').get_json()          # the index now has it right
        self.assertEqual({e['name'] for e in again['entries']} >= {'after-the-scan.txt'}, True)
        self.assertNotIn('gone.txt', {e['name'] for e in again['entries']})
        found = b.get(f'/api/search?q=*.jpg&host={self.name}').get_json()
        self.assertTrue(found['results'])
        self.assertIsInstance(f.library, Library)
        self.assertIsInstance(f.transport, FakeTransport)


class WriteBack(_Scoped):
    """Owner's answer 12: a verified folder corrects that folder of the index, and nothing beyond it."""

    def body(self, entries, complete=True, path=None, user='authelia:alice', **kw):
        import time
        return {'host': self.name, 'p': paths.b64(path or os.fsencode(self.root)), 'complete': complete, 'at': int(time.time()), 'user': user,
                'entries': entries} | kw

    def live(self, *skip):
        out = []
        for d in os.scandir(os.fsencode(self.root)):
            if d.name in {os.fsencode(x) for x in skip}:      # scandir of a bytes path gives bytes names
                continue
            st = d.stat(follow_symlinks=False)
            out.append({'n': paths.b64(d.name), 'type': 'dir' if d.is_dir(follow_symlinks=False) else 'file', 'size': st.st_size,
                        'mtime': int(st.st_mtime)})
        return out

    def post(self, body, token=None):
        return self.bare.post('/api/files-index/v1/refresh', json=body, headers={'Authorization': f'Bearer {token or self.wb_token}'})

    def names(self, path):
        return {e['name']: e for e in self.listing(path).get_json()['entries']}

    def test_a_complete_listing_adds_updates_and_removes_in_that_folder_only(self):
        (self.data / 'after.txt').write_text('new\n')
        (self.data / 'gone.txt').unlink()
        (self.data / 'edited.txt').write_text('a good deal longer now\n')
        below_before = self.names(os.fsencode(self.data / 'album'))
        r = self.post(self.body(self.live()))
        self.assertEqual(r.status_code, 200, r.get_json())
        got = r.get_json()
        self.assertEqual((got['added'], got['updated'], got['removed']), (1, 1, 1))
        now = self.names(os.fsencode(self.root))
        self.assertIn('after.txt', now)
        self.assertNotIn('gone.txt', now)
        self.assertEqual(now['edited.txt']['size'], len('a good deal longer now\n'))
        self.assertEqual(self.names(os.fsencode(self.data / 'album')), below_before)           # nothing below the folder moved
        rows = self.conn.all("SELECT action, process, user_name, checked FROM agent_file_events WHERE host = :h ORDER BY event_id", {'h': self.name})
        self.assertEqual({r[0] for r in rows}, {'sf-new', 'sf-changed', 'sf-gone', 'sf-verified'})
        self.assertTrue(all(r[1] == 'sf-files' and r[2] == 'authelia:alice' for r in rows))
        from storageforge_index import agentfiles
        self.assertTrue(all(e['label'] == 'checked by SF Files' for e in agentfiles.recent(self.conn, self.name)))
        self.assertEqual(agentfiles.ransomware_signs(self.conn, self.name), [])              # never a burst

    def test_a_truncated_listing_never_removes_and_a_gone_folder_waits_for_a_scan(self):
        r = self.post(self.body(self.live('gone.txt'), complete=False)).get_json()
        self.assertEqual(r['removed'], 0)
        self.assertIn('gone.txt', self.names(os.fsencode(self.root)))
        r = self.post(self.body(self.live('album'))).get_json()
        self.assertEqual((r['removed'], r['needs_scan']), (0, 1))
        self.assertIn('album', self.names(os.fsencode(self.root)))
        self.assertIn('a.jpg', self.names(os.fsencode(self.data / 'album')))

    def test_only_a_write_back_token_within_its_scope_with_single_names(self):
        self.assertEqual(self.post(self.body(self.live()), self.token).status_code, 403)        # a read token
        self.assertEqual(self.post(self.body(self.live()), 'sffi_wrong').status_code, 401)
        self.assertEqual(self.post(self.body(self.live(), path=b'/etc')).status_code, 404)
        for bad in ([{'n': paths.b64(b'a/b'), 'type': 'file', 'size': 1, 'mtime': 1}], [{'n': paths.b64(b'..'), 'type': 'file', 'size': 1, 'mtime': 1}],
                    [{'n': paths.b64(b'x'), 'type': 'device', 'size': 1, 'mtime': 1}], [{'n': paths.b64(b'x'), 'type': 'file', 'size': -1, 'mtime': 1}]):
            self.assertEqual(self.post(self.body(bad)).status_code, 400, bad)
        self.assertEqual(self.post(self.body(self.live(), user='alice')).status_code, 400)
        self.assertEqual(self.post(self.body(self.live(), at=1)).status_code, 400)               # a stale listing
        self.assertEqual(self.post(self.body(self.live(), path=os.fsencode(self.data / 'nowhere'))).status_code, 409)

    def test_nothing_is_applied_while_a_scan_of_the_host_runs(self):
        self.conn.execute("UPDATE scans SET status = 'running' WHERE scan_id = (SELECT max(scan_id) FROM scans)")
        self.assertEqual(self.post(self.body(self.live('gone.txt'))).status_code, 409)
        self.assertIn('gone.txt', self.names(os.fsencode(self.root)))


if __name__ == '__main__':
    unittest.main()
