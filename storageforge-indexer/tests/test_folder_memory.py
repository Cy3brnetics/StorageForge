"""Issue #19: the folder analysis worker ran out of memory on a 13 M-file PostgreSQL index, and was started again by every request.

- Conn.stream reads a large result in batches, through a named (server-side) cursor on PostgreSQL, where execute() + fetchmany() had the
  whole result in the client first; every file_records loop of the folder analyses goes through it.
- The folder index is built one mount at a time, in arrays: it must be the index the dicts made before, folder for folder.
- A worker killed for memory is not started again on every request: the analyses that need it are refused for a while, with a message
  that names the memory limit and the setting that raises it, and the server answers 507 with it.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import random
import shutil
import signal
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from signin import sign_in
from storageforge_index import copies, filemap, folders, folderwork
from storageforge_index.db import Conn
from storageforge_index.stream import to_row

M64 = folders.M64


def reference_dir_index(conn, host=None, mounts=None) -> dict:
    """folders.dir_index as it was before issue #19 (dicts keyed by (mount, path)), kept as the answer the compact one must give."""
    hsql = ''
    if mounts is not None:
        if not mounts:
            return {}
        hsql += f" AND m.mount_id IN ({', '.join(str(int(m)) for m in mounts)})"
    dirs = {did: (mid, path) for did, mid, path in conn.all(
        f"""SELECT d.dir_id, d.mount_id, d.path FROM directories d JOIN mounts m ON m.mount_id = d.mount_id
            WHERE m.scan_state = 'indexed' {hsql}""")}
    own, raw = {}, {}
    rows = conn.all(f"""SELECT f.mount_id, f.dir_id, f.filename, f.file_size_bytes, f.is_directory, f.is_symlink
                        FROM file_records f JOIN mounts m ON m.mount_id = f.mount_id WHERE m.scan_state = 'indexed' {hsql}""")
    for mid, dir_id, name, size, is_dir, is_link in rows:
        d = dirs.get(dir_id)
        if d is None:
            continue
        parent = d[1]
        total = raw.setdefault(dir_id, [0, 0])
        total[0] += size or 0
        total[1] += 1
        if is_link:
            continue
        if is_dir:
            path = (f'/{name}' if parent == '/' else f'{parent}/{name}') if parent else '/'
            own.setdefault((mid, path), [0, 0, 0])
            if parent:
                own.setdefault((mid, parent), [0, 0, 0])
            continue
        acc = own.setdefault((mid, parent), [0, 0, 0])
        acc[0] = (acc[0] + hash((name, size))) & M64
        acc[1] += 1
        acc[2] += size or 0
    prints = {}
    for key in sorted(own, key=lambda k: 0 if k[1] == '/' else k[1].count('/'), reverse=True):
        acc = own[key]
        mid, path = key
        fp = folders.folder_print(acc[0], acc[1])
        prints.setdefault(mid, {})[path] = (fp, acc[1], acc[2])
        if path != '/':
            up, _, name = path.rpartition('/')
            p = own.get((mid, up or '/'))
            if p is not None:
                p[0] = (p[0] + folders.child_term(name, fp)) & M64
                p[1] += acc[1]
                p[2] += acc[2]
    by_mount = {}
    for dir_id, (mid, path) in dirs.items():
        if path:
            by_mount.setdefault(mid, {})[path] = raw.get(dir_id, [0, 0])
    return {mid: folders.MountDirs(by_mount.get(mid, {}), prints.get(mid, {})) for mid in {*by_mount, *prints}}


def as_plain(md) -> dict:
    return {k: list(getattr(md, k)) for k in folders.MountDirs.__slots__}


class Index(unittest.TestCase):
    """A small fleet written through the scanner's own path."""

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.db = dbfactory.make(self, tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.job = 0

    def mount(self, host: str, entries: list[tuple[str, str, int]], point: str = '/') -> int:
        """entries: (kind f|d|l, path, size)."""
        c = self.conn
        hid = c.scalar('SELECT host_id FROM hosts WHERE hostname = :h', {'h': host}) or c.scalar(
            "INSERT INTO hosts (hostname, ssh_host, inventory_json) VALUES (:h, :h, '{}') RETURNING host_id", {'h': host})
        mid = c.scalar("INSERT INTO mounts (host_id, mount_point, filesystem_type, scan_state) VALUES (:h, :p, 'ext4', 'indexed') RETURNING mount_id",
                       {'h': hid, 'p': point})
        scan = self.db.begin_scan(c, hid)
        self.job += 1
        rows = [to_row([k.encode(), str(size).encode(), b'644', b'0', b'0', b'1000000000', b'/x' if k == 'l' else b'', path.encode()])
                for k, path, size in entries]
        self.db.stage_create(c, self.job)
        self.db.stage_insert(c, self.job, rows)
        self.db.apply_diff(c, scan, self.job, mid, point, True)
        self.db.stage_drop(c, self.job)
        self.db.finish_scan(c, scan, hid, dict(entries=len(rows), bytes=0, added=len(rows), modified=0, deleted=0, read_errors=0), 'ok', 0.1)
        return mid


def random_tree(rng: random.Random, n: int) -> list[tuple[str, str, int]]:
    """Files, empty folders, folders of only links, a copy of one folder, deep paths and names that sort around '/'."""
    names = ['a', 'a-b', 'a.b', 'b', 'photos', 'x y', 'é', 'z0']
    out, dirs = [('d', '/', 0)], {'/'}
    for i in range(n):
        depth = rng.randint(1, 5)
        parts = [rng.choice(names) for _ in range(depth)]
        for j in range(1, depth):
            d = '/' + '/'.join(parts[:j])
            if d not in dirs:
                dirs.add(d)
                out.append(('d', d, 4096))
        path = '/' + '/'.join(parts) + f'/f{i}'
        parent = path.rsplit('/', 1)[0]
        if parent not in dirs:
            dirs.add(parent)
            out.append(('d', parent, 4096))
        out.append((rng.choice('ffffffl'), path, rng.choice([0, 1, 4096, 1 << 20])))
    out += [('d', '/empty', 4096), ('d', '/empty/inner', 4096), ('d', '/links', 4096), ('l', '/links/one', 0)]
    out += [('d', '/copy', 4096)] + [(k, '/copy' + p[len('/photos'):], s) for k, p, s in out if p.startswith('/photos/')]
    return out


class CompactIndex(Index):
    def test_the_compact_index_is_the_one_the_dicts_made(self):
        rng = random.Random(19)
        a = self.mount('nas', random_tree(rng, 400))
        b = self.mount('pc', random_tree(rng, 250), '/srv')
        self.mount('pc', [('d', '/mnt', 4096)], '/mnt')            # a mount with one folder and nothing in it
        want = reference_dir_index(self.conn)
        got = folders.dir_index(self.conn)
        self.assertEqual(set(got), set(want))
        for mid in want:
            with self.subTest(mount=mid):
                self.assertEqual(as_plain(got[mid]), as_plain(want[mid]))
        self.assertEqual(set(folders.dir_index(self.conn, None, [b])), {b})
        self.assertEqual(folders.dir_index(self.conn, None, []), {})
        self.assertIn('/empty/inner', got[a].prints, 'an empty folder has a print, from its entry in its parent')
        self.assertEqual(folders.duplicate_folders(self.conn, 'nas', min_files=1, min_bytes=0, index=got),
                         folders.duplicate_folders(self.conn, 'nas', min_files=1, min_bytes=0, index=want))

    def test_the_worker_builds_one_mount_at_a_time(self):
        a = self.mount('nas', random_tree(random.Random(1), 50))
        b = self.mount('pc', random_tree(random.Random(2), 50))
        built, real = [], folders.dir_index

        def counting(conn, host=None, mounts=None):
            built.append(mounts)
            return real(conn, host, mounts)
        folderwork._kept.pop(self.db.url, None)
        self.addCleanup(folderwork._kept.pop, self.db.url, None)
        with mock.patch.object(folders, 'dir_index', counting):
            index = folderwork.dir_index(self.db.url, self.conn)
        self.assertEqual(sorted(built), [[a], [b]])
        self.assertEqual({m: as_plain(md) for m, md in index.items()}, {m: as_plain(md) for m, md in reference_dir_index(self.conn).items()})


class Streams(Index):
    def test_a_stream_gives_every_row_in_batches(self):
        self.mount('nas', [('d', '/d', 4096)] + [('f', f'/d/f{i}', i) for i in range(25)])
        batches = list(self.conn.stream('SELECT filename FROM file_records ORDER BY filename', size=10))
        rows = self.conn.all('SELECT filename FROM file_records ORDER BY filename')
        self.assertGreater(len(rows), 25)
        self.assertEqual([len(b) for b in batches], [10, 10, len(rows) - 20])
        self.assertEqual([tuple(r) for b in batches for r in b], [tuple(r) for r in rows])

    def test_a_stream_stopped_early_leaves_the_connection_usable(self):
        self.mount('nas', [('d', '/d', 4096)] + [('f', f'/d/f{i}', i) for i in range(25)])
        n = self.conn.scalar('SELECT count(*) FROM file_records')
        for _rows in self.conn.stream('SELECT filename FROM file_records', size=5):
            break
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM file_records'), n)
        with self.conn.tx():
            self.conn.execute("UPDATE hosts SET ssh_user = 'x'")
        self.assertEqual(self.conn.scalar('SELECT ssh_user FROM hosts'), 'x')

    @unittest.skipUnless(dbfactory.PG, 'the server-side cursor is PostgreSQL\'s (STORAGEFORGE_TEST_PG)')
    def test_on_postgresql_the_rows_come_through_a_server_side_cursor(self):
        """The cause of issue #19: the rows of an ordinary psycopg cursor are all in this process before the first fetchmany()."""
        self.mount('nas', [('d', '/d', 4096)] + [('f', f'/d/f{i}', i) for i in range(30)])
        seen = []
        for rows in self.conn.stream('SELECT filename FROM file_records', size=8):
            seen.append(len(rows))
            open_cursors = self.conn.all("SELECT name FROM pg_cursors WHERE name LIKE 'sf_stream_%'")
            self.assertEqual(len(open_cursors), 1, 'a named cursor on the server holds the result')
        self.assertEqual(sum(seen), self.conn.scalar('SELECT count(*) FROM file_records'))
        self.assertLessEqual(max(seen), 8)
        self.assertEqual(self.conn.all("SELECT name FROM pg_cursors WHERE name LIKE 'sf_stream_%'"), [], 'closed with the stream')
        self.assertEqual(self.conn.raw.info.transaction_status, 0, 'and its transaction ended: the connection is idle again')

    def test_the_folder_analyses_read_files_only_through_streams(self):
        """Every pass over file_records in the analyses the worker makes goes through Conn.stream, never execute() + fetchmany()."""
        nas = self.mount('nas', random_tree(random.Random(3), 60))
        self.mount('pc', random_tree(random.Random(3), 60))
        executed, streamed = [], []
        real_execute, real_stream = Conn.execute, Conn.stream

        def execute(conn, sql, params=None):
            executed.append(sql)
            return real_execute(conn, sql, params)

        def stream(conn, sql, params=None, size=50_000):
            streamed.append(sql)
            return real_stream(conn, sql, params, size)
        folderwork._kept.pop(self.db.url, None)
        self.addCleanup(folderwork._kept.pop, self.db.url, None)
        with mock.patch.object(Conn, 'execute', execute), mock.patch.object(Conn, 'stream', stream):
            folderwork.compute(self.db.url, 'filemap', (None, 0, True, True))
            folderwork.compute(self.db.url, 'cold', (None, 0.1, 0))
            list(copies._rows_under(self.conn, nas, '/', '/photos'))
            filemap.file_groups(self.conn, None, 0, {}, True)
        whole = [s for s in executed if 'FROM file_records f' in s and 'count(*)' not in s and 'WHERE f.file_size_bytes = :s' not in s]
        self.assertEqual(whole, [], 'a pass over file_records outside a stream')
        self.assertTrue(any('FROM file_records WHERE mount_id' in s for s in streamed), 'the folder index')
        self.assertTrue(any('f.modified_at' in s for s in streamed), 'cold folders')
        self.assertTrue(any('f.checksum_hash' in s for s in streamed), 'the file map\'s exact copies')


class OutOfMemory(Index):
    def setUp(self):
        super().setUp()
        self.mount('nas', [('d', '/srv', 4096), ('d', '/srv/a', 4096), ('d', '/srv/b', 4096)]
                   + [('f', f'/srv/{d}/f{i}.txt', 4096) for d in 'ab' for i in range(5)])
        self.worker = folderwork.Worker()
        self.addCleanup(self.worker.stop)

    def kill(self):
        """The worker dies as the kernel's OOM killer ends it: SIGKILL."""
        if self.worker.pool is None:
            self.worker.run(self.db.url, 'cold', ('nas', 1.0, 1))
        os.kill(next(iter(self.worker.pool._processes)), signal.SIGKILL)
        time.sleep(0.3)

    def test_killed_for_memory_it_is_not_started_again_on_the_next_request(self):
        self.kill()
        kills = iter([3, 4])                       # memory.events: one more OOM kill while it ran
        with mock.patch.object(folderwork, 'oom_kills', lambda: next(kills)), \
                mock.patch.object(folderwork, 'memory_limit', lambda: 2 << 30):
            with self.assertRaises(folderwork.OutOfMemory) as caught:
                self.worker.run(self.db.url, 'dupes', ('nas', 3, 1, False))
        msg = str(caught.exception)
        self.assertIn('ran out of memory', msg)
        self.assertIn('2.0 GiB', msg)
        self.assertIn('STORAGEFORGE_MEM_LIMIT', msg)
        self.assertIsNone(self.worker.pool)
        for kind, args in (('dupes', ('nas', 3, 1, False)), ('index', ()), ('filemap', ('nas', 1, False, True))):
            with self.subTest(kind), self.assertRaises(folderwork.OutOfMemory):
                self.worker.run(self.db.url, kind, args)
        self.assertIsNone(self.worker.pool, 'refused without starting a worker')
        self.assertEqual(set(self.worker.status()), {'index'})
        self.assertEqual(self.worker.run(self.db.url, 'cold', ('nas', 1.0, 1))['folders'],
                         folderwork.compute(self.db.url, 'cold', ('nas', 1.0, 1))['folders'], 'what does not read the folder index still runs')
        self.assertIn('groups', self.worker.run(self.db.url, 'filemap', ('nas', 1, False, False)), 'and so does the quick file map')

    def test_when_the_wait_is_over_it_is_tried_again_and_a_success_clears_it(self):
        self.kill()
        with mock.patch.object(folderwork, 'oom_kills', iter([0, 1]).__next__):
            with self.assertRaises(folderwork.OutOfMemory):
                self.worker.run(self.db.url, 'index', ())
        first = self.worker.held['index']['wait']
        self.assertEqual(first, folderwork.HOLD_FIRST)
        self.worker.held['index']['until'] = time.time() - 1
        self.kill()
        with mock.patch.object(folderwork, 'oom_kills', iter([1, 2]).__next__), self.assertRaises(folderwork.OutOfMemory):
            self.worker.run(self.db.url, 'index', ())
        self.assertEqual(self.worker.held['index']['wait'], 2 * first, 'longer each time it fails again')
        self.worker.held['index']['until'] = time.time() - 1
        self.assertEqual(self.worker.run(self.db.url, 'dupes', ('nas', 3, 1, False))['total_groups'], 1)
        self.assertEqual(self.worker.status(), {})
        self.assertNotIn('index', self.worker.held)

    def test_two_deaths_in_a_row_hold_it_without_a_sign_of_memory(self):
        """Outside a cgroup (or a v1 one without the count), dying twice in a row while making it is the sign."""
        with mock.patch.object(folderwork, 'oom_kills', lambda: None):
            self.kill()
            with self.assertRaisesRegex(RuntimeError, 'another starts with the next request') as caught:
                self.worker.run(self.db.url, 'index', ())
            self.assertNotIsInstance(caught.exception, folderwork.OutOfMemory)
            self.kill()
            with self.assertRaisesRegex(folderwork.OutOfMemory, r'stopped 2 times in a row \(killed\), most likely out of memory'):
                self.worker.run(self.db.url, 'index', ())

    def test_the_cgroup_files_are_read_as_the_kernel_writes_them(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        with mock.patch.object(folderwork, 'CGROUP', str(root)):
            self.assertIsNone(folderwork.memory_limit())
            self.assertIsNone(folderwork.oom_kills())
            (root / 'memory.max').write_text('2147483648\n')
            (root / 'memory.events').write_text('low 0\nhigh 0\nmax 12\noom 2\noom_kill 2\noom_group_kill 0\n')
            self.assertEqual(folderwork.memory_limit(), 2 << 30)
            self.assertEqual(folderwork.oom_kills(), 2)
            (root / 'memory.max').write_text('max\n')
            self.assertIsNone(folderwork.memory_limit())

    def test_the_server_answers_507_with_what_the_page_shows(self):
        from storageforge_index import server, users
        users.create(self.conn, 'admin', 'a long enough password', 'admin')
        app = server.App(self.db)
        app.folder_worker = self.worker
        client = server.create_app(app, 's' * 48).test_client()
        self.assertEqual(sign_in(client, 'admin').status_code, 200)
        self.kill()
        with mock.patch.object(folderwork, 'oom_kills', iter([5, 6]).__next__):
            r = client.get('/api/filemap?folders=1&min_size=1')
        self.assertEqual(r.status_code, 507)
        body = r.get_json()
        self.assertIn('STORAGEFORGE_MEM_LIMIT', body['error'])
        self.assertEqual(body['memory']['setting'], 'STORAGEFORGE_MEM_LIMIT')
        self.assertTrue(body['memory']['out_of_memory'])
        r = client.get('/api/folders/duplicates?min_files=2')
        self.assertEqual(r.status_code, 507, 'and the same for the twin folders, without a new worker')
        self.assertIsNone(self.worker.pool)
        self.assertNotIn('Retry-After', r.headers, 'not a 503 the page would ask again and again')
        until = time.monotonic() + 90          # a new worker starts first: on a slow machine the page gets a 503 and asks again
        while (r := client.get('/api/filemap?min_size=1')).status_code == 503 and time.monotonic() < until:
            self.assertIn('Retry-After', r.headers)
            time.sleep(0.5)
        self.assertEqual(r.status_code, 200, 'the quick file map still loads')


if __name__ == '__main__':
    unittest.main()
