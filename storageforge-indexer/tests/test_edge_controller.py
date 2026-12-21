"""SF Edge's controller on its own: it starts and runs with no main controller, its keys and tokens, and its audit log."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from storageforge_edge import audit, keys, store, tokens
from storageforge_edge.controller import Controller, Refused

from edgefake import Edge

ROOT = Path(__file__).resolve().parent.parent


class RunsAlone(unittest.TestCase):
    def test_it_starts_enrols_and_serves_a_bundle_with_no_main_controller_and_never_imports_its_database(self):
        # In a process of its own, with a home and a working folder that hold nothing of StorageForge's and no STORAGEFORGE_ setting
        # but the edge's own data folder: init, the API, a token, a join, a bundle, a pull. Then what was imported.
        script = textwrap.dedent('''
            import json, sys
            sys.path.insert(0, sys.argv[1])
            from edgefake import Edge
            e = Edge()
            assert e.client.get('/api/v1/health').get_json()['ok']
            node = e.join()
            e.bundle('exit1', [('nginx.conf', 0o644, 'events {}\\n')])
            result = node.pull_once(e.transport)
            assert result['ok'] and result['reported'], result
            print(json.dumps(sorted(m for m in sys.modules if m.startswith('storageforge'))))
        ''')
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if not k.startswith('STORAGEFORGE')}
            env.update(HOME=home, PYTHONPATH=str(ROOT), TMPDIR=home)
            out = subprocess.run([sys.executable, '-c', script, str(ROOT / 'tests')], cwd=home, env=env, capture_output=True, text=True,
                                 timeout=120)
            self.assertEqual(out.returncode, 0, out.stderr)
            loaded = set(json.loads(out.stdout.strip().splitlines()[-1]))
            self.assertEqual({m for m in loaded if m.startswith('storageforge_index')}, {'storageforge_index', 'storageforge_index.accessrules', 'storageforge_index.pqsign', 'storageforge_index.ringpath',
                                                                                         'storageforge_index.sfnet'})
            for main_part in ('server', 'db', 'vault', 'dbfactory', 'cli', 'users', 'deploy'):
                self.assertNotIn(f'storageforge_index.{main_part}', loaded)
            self.assertEqual([p.name for p in Path(home).iterdir() if not p.name.startswith('tmp')], [],
                             'nothing of the main controller is made in its home')

    def test_init_twice_keeps_the_key_and_the_files_are_only_the_owners(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, made = Controller.init(Path(tmp) / 'd')
            second, made_again = Controller.init(Path(tmp) / 'd')
            self.assertTrue(made)
            self.assertFalse(made_again)
            self.assertEqual(first.fingerprint, second.fingerprint)
            self.assertEqual(stat.S_IMODE(os.stat(Path(tmp) / 'd').st_mode), 0o700)
            for name in ('signing.key', 'audit.key', 'edge.db'):
                self.assertEqual(stat.S_IMODE(os.stat(Path(tmp) / 'd' / name).st_mode), 0o600, name)

    def test_opening_a_folder_that_was_never_initialised_says_so(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(FileNotFoundError, 'storageforge-edge init'):
            Controller(tmp)

    def test_the_schema_has_the_tables_of_this_slice_and_the_empty_ones_of_later_phases(self):
        e = Edge()
        self.addCleanup(e.close)
        with e.ctl.connect() as conn:
            names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            self.assertLessEqual({'edge_nodes', 'edge_tokens', 'edge_settings', 'edge_audit', 'edge_bundles', 'edge_nonces',
                                  'edge_resources', 'edge_targets', 'edge_sites'}, names)
            self.assertEqual(store.version(conn), len(store.MIGRATIONS))
            for empty in ('edge_resources', 'edge_targets', 'edge_sites'):
                self.assertEqual(conn.execute(f'SELECT count(*) FROM {empty}').fetchone()[0], 0)


class HybridKey(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = keys.generate(Path(self.tmp.name) / 'k')

    def test_a_key_is_never_overwritten_and_reads_back_the_same(self):
        with self.assertRaises(FileExistsError):
            keys.generate(Path(self.tmp.name) / 'k')
        self.assertEqual(keys.load(Path(self.tmp.name) / 'k').public, self.key.public)

    def test_a_key_file_others_can_read_is_refused(self):
        os.chmod(Path(self.tmp.name) / 'k', 0o644)
        with self.assertRaisesRegex(keys.EdgeSignError, '0600'):
            keys.load(Path(self.tmp.name) / 'k')

    def test_both_halves_must_verify_and_a_namespace_is_not_another(self):
        sig = self.key.sign(keys.NS_BUNDLE, b'data')
        keys.verify(self.key.public, keys.NS_BUNDLE, b'data', sig)
        with self.assertRaisesRegex(keys.EdgeSignError, 'Ed25519'):
            keys.verify(self.key.public, keys.NS_REQUEST, b'data', sig)
        other = keys.generate(Path(self.tmp.name) / 'other').sign(keys.NS_BUNDLE, b'data')
        with self.assertRaisesRegex(keys.EdgeSignError, 'ML-DSA-87'):
            keys.verify(self.key.public, keys.NS_BUNDLE, b'data', {**sig, 'mldsa87': other['mldsa87']})
        with self.assertRaisesRegex(keys.EdgeSignError, 'Ed25519'):
            keys.verify(self.key.public, keys.NS_BUNDLE, b'data', {**sig, 'ed25519': other['ed25519']})
        with self.assertRaisesRegex(keys.EdgeSignError, 'two halves'):
            keys.verify(self.key.public, keys.NS_BUNDLE, b'data', {'ed25519': sig['ed25519']})


class Tokens(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)

    def _enrol(self, text, now=None):
        secret, _ = tokens.parse(text)
        k = keys.generate(self.e.root / f'k{os.urandom(4).hex()}')
        wg = keys.generate_wireguard(self.e.root / f'w{os.urandom(4).hex()}')
        proof = {'purpose': 'enrol', 'wg_public': wg, 'sign_public': k.public, 'controller': self.e.ctl.fingerprint}
        body = {'token': secret, 'wg_public': wg, 'sign_public': k.public, 'proof': k.sign(keys.NS_ENROL, keys.canonical(proof))}
        with self.e.ctl.connect() as conn:
            return self.e.ctl.enrol(conn, body, now)

    def test_a_token_works_once(self):
        text = self.e.token('exit1')
        self.assertEqual(self._enrol(text)['node'], 'exit1')
        with self.assertRaises(Refused) as caught:
            self._enrol(text)
        self.assertEqual(caught.exception.status, 403)

    def test_a_token_runs_out_after_24_hours(self):
        text = self.e.token('exit1')
        with self.assertRaises(Refused):
            self._enrol(text, now=int(time.time()) + 24 * 3600 + 1)
        with self.e.ctl.connect() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM edge_nodes').fetchone()[0], 0)
            last = audit.tail(conn, 1)[0]
        self.assertEqual((last['action'], last['outcome'], last['detail']), ('enrol', 'refused', {'why': 'expired'}))

    def test_the_token_is_nowhere_in_the_database_its_files_or_the_audit_log(self):
        text = self.e.token('exit1')
        self._enrol(text)
        secret, _ = tokens.parse(text)
        with self.e.ctl.connect() as conn:
            conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
            dump = '\n'.join(conn.iterdump())
            self.assertEqual(conn.execute('SELECT token_hash FROM edge_tokens').fetchone()[0], tokens.hash_secret(secret))
            audit_text = json.dumps(audit.tail(conn, 100))
        for needle in (secret, text):
            self.assertNotIn(needle, dump)
            self.assertNotIn(needle, audit_text)
            for f in (self.e.root / 'ctl').rglob('*'):
                if f.is_file():
                    self.assertNotIn(needle.encode(), f.read_bytes(), f.name)

    def test_a_token_names_a_node_once_unless_it_replaces_it(self):
        self._enrol(self.e.token('exit1'))
        with self.assertRaisesRegex(tokens.TokenError, '--replace'):
            self.e.token('exit1')
        self.assertEqual(self._enrol(self.e.token('exit1', replace=True))['node'], 'exit1')

    def test_a_bad_name_or_kind_is_refused(self):
        for name, kind in (('Exit', 'exit'), ('-x', 'exit'), ('a' * 64, 'site'), ('ok', 'router')):
            with self.assertRaises(tokens.TokenError):
                self.e.token(name, kind)

    def test_the_audit_refuses_a_detail_that_looks_like_a_secret(self):
        with self.e.ctl.connect() as conn, self.assertRaises(audit.AuditError):
            self.e.ctl.audit(conn, 'test', 'x', 'ok', detail={'token': 'abc'})


class AuditChain(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.e.token('exit1')
        self.e.token('site1', 'site')

    def test_the_chain_verifies(self):
        with self.e.ctl.connect() as conn:
            self.assertEqual(self.e.ctl.verify_audit(conn), (True, 3, None))

    def test_the_table_refuses_update_and_delete(self):
        with self.e.ctl.connect() as conn:
            for sql in ("UPDATE edge_audit SET outcome = 'x'", 'DELETE FROM edge_audit'):
                with self.assertRaisesRegex(sqlite3.IntegrityError, 'append-only'):
                    conn.execute(sql)

    def test_a_changed_row_is_found_even_with_the_triggers_dropped(self):
        with self.e.ctl.connect() as conn:
            conn.execute('DROP TRIGGER edge_audit_no_update')
            conn.execute("UPDATE edge_audit SET subject = 'exit2' WHERE audit_id = 2")
            self.assertEqual(self.e.ctl.verify_audit(conn), (False, 1, 2))

    def test_a_deleted_row_is_found(self):
        with self.e.ctl.connect() as conn:
            conn.execute('DROP TRIGGER edge_audit_no_delete')
            conn.execute('DELETE FROM edge_audit WHERE audit_id = 2')
            self.assertEqual(self.e.ctl.verify_audit(conn), (False, 1, 3))

    def test_the_cli_says_when_the_chain_is_broken(self):
        from storageforge_edge import cli
        data = str(self.e.root / 'ctl')
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(['--data', data, 'audit', 'verify']), 0)
        self.assertIn('3 entries verify', out.getvalue())
        with self.e.ctl.connect() as conn:
            conn.execute('DROP TRIGGER edge_audit_no_update')
            conn.execute("UPDATE edge_audit SET outcome = 'refused' WHERE audit_id = 3")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(['--data', data, 'audit', 'verify']), 1)
        self.assertIn('BROKEN at entry 3', out.getvalue())


class PublishAtStart(unittest.TestCase):
    """An upgrade that changes what the compilers write reaches the nodes when serve starts, with no plan to set it off (the lab: an
    exit kept its bundle compiled with bad GeoIP lines until an unrelated plan, the fix having kept the same version number)."""

    def setUp(self):
        from storageforge_edge import edgeexits, resourceexits
        self.edgeexits = edgeexits
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.e.join('exit1', 'exit')
        self.e.join('site1', 'site')
        with self.e.ctl.connect() as conn, store.tx(conn):
            conn.execute("INSERT INTO edge_resources (name, domain, exit_host, protocol, created_at, created_by) "
                         "VALUES ('files', 'files.example.org', 'exit1', 'https', 0, 'test')")
            resourceexits.set_exits(conn, 'files', resourceexits.from_legacy(conn, 'files', 'exit1', None))
            conn.execute("INSERT INTO edge_targets (resource, site, address, port) VALUES ('files', 'site1', '192.168.1.10', 443)")
        self.real = edgeexits.bundle_files

    def old_compiler(self, *a, **kw):
        # what the code before the upgrade wrote: one line more in each exit file
        return [(p, m, c + '# written by the old compiler\n') for p, m, c in self.real(*a, **kw)]

    def serials(self):
        with self.e.ctl.connect() as conn:
            return dict(conn.execute('SELECT node, max(serial) FROM edge_bundles GROUP BY node').fetchall())

    def at_start(self):
        from storageforge_edge import publish
        with self.e.ctl.connect() as conn:
            return publish.at_start(self.e.ctl, conn)

    def test_a_changed_compiler_output_is_published_at_start_and_only_to_the_nodes_it_changes(self):
        from unittest import mock
        from storageforge_index import __version__
        with mock.patch.object(self.edgeexits, 'bundle_files', self.old_compiler), self.e.ctl.connect() as conn:
            self.assertEqual(set(self.e.ctl.publish(conn, 'test')['made']), {'exit1', 'site1'})
        before = self.serials()
        done = self.at_start()
        self.assertEqual(done['made'], {'exit1': before['exit1'] + 1}, 'the site\'s files are the same: it gets no bundle')
        self.assertEqual(self.serials()['site1'], before['site1'])
        with self.e.ctl.connect() as conn:
            row = conn.execute("SELECT manifest FROM edge_bundles WHERE node = 'exit1' ORDER BY serial DESC LIMIT 1").fetchone()
            entry = audit.tail(conn)[0]
        self.assertNotIn('old compiler', row[0])
        self.assertEqual((entry['actor'], entry['action'], entry['outcome']), ('system', 'net-publish', 'ok'))
        self.assertEqual(entry['detail'], {'at': 'start', 'version': __version__, 'nodes': ['exit1']})

    def test_a_start_that_changes_nothing_publishes_nothing_and_writes_nothing_in_the_audit_log(self):
        with self.e.ctl.connect() as conn:
            self.e.ctl.publish(conn, 'test')
            self.e.ctl.new_token(conn, 'exit9', 'exit', 'test')          # a node that never enrolled gets no bundle
            entries = len(audit.tail(conn, 1000))
        before = self.serials()
        self.assertEqual(self.at_start(), {'made': {}})
        self.assertEqual(self.at_start(), {'made': {}}, 'restarts do not bump the serials')
        self.assertEqual(self.serials(), before)
        self.assertNotIn('exit9', before)
        with self.e.ctl.connect() as conn:
            self.assertEqual(len(audit.tail(conn, 1000)), entries)

    def test_serve_publishes_before_it_answers(self):
        from unittest import mock
        from storageforge_edge import cli
        with mock.patch.object(self.edgeexits, 'bundle_files', self.old_compiler), self.e.ctl.connect() as conn:
            self.e.ctl.publish(conn, 'test')
        before = self.serials()
        with mock.patch.object(cli.tls, 'make_server', side_effect=RuntimeError('not serving in a test')), \
                contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaisesRegex(RuntimeError, 'not serving'):
            cli.main(['--data', str(self.e.root / 'ctl'), 'serve', '--no-upkeep'])
        self.assertEqual(self.serials()['exit1'], before['exit1'] + 1)
        self.assertIn('compiled again at start: new bundles for exit1', err.getvalue())

    def test_an_exit_stuck_on_a_stale_bundle_takes_the_new_one_and_refuses_the_old_ones_replayed(self):
        """Issue 6 from the exit's side: bundle by the old code, failed check, upgrade, the next serial, and no way back."""
        from unittest import mock
        from storageforge_edge import node as edgenode
        n = edgenode.Node(self.e.root / 'node-exit1')
        checks = []

        def run(argv, cwd, env):
            # the exit's own check and reload: nginx refuses what the old compiler wrote
            if argv[1] != 'check':
                return 0, ''
            checks.append(env['SF_EDGE_SERIAL'])
            bad = any('old compiler' in p.read_text() for p in Path(argv[2]).rglob('*') if p.is_file())
            return (1, 'nginx: [emerg] invalid setting') if bad else (0, '')

        def pull():
            return n.pull_once(self.e.transport, run=run)
        # the edge network itself is not under test, and needs an interface
        with mock.patch.object(edgenode.edgenet, 'apply', return_value=(True, 'the edge network is set')):
            with self.e.ctl.connect() as conn:
                self.e.ctl.publish(conn, 'test')
            good = self.newest()
            self.assertTrue(pull()['ok'])
            with mock.patch.object(self.edgeexits, 'bundle_files', self.old_compiler), self.e.ctl.connect() as conn:
                self.e.ctl.publish(conn, 'test')
            stale = self.newest()
            serial = stale['manifest']['serial']
            self.assertFalse(pull()['ok'])
            self.assertFalse(pull()['ok'])
            self.assertEqual(checks.count(str(serial)), 1, 'a bundle that failed is not tried again')
            self.at_start()
            rep = pull()
            self.assertEqual((rep['ok'], rep['serial'], rep['reported']), (True, serial + 1, True), rep)
            in_use = os.readlink(Path(n.state['root']) / 'current')
            tried = list(checks)
            forged = {'manifest': {**stale['manifest'], 'serial': serial + 2}, 'signature': stale['signature']}
            for old, why in ((good, 'is not newer than'), (stale, 'is not newer than'), (forged, 'refused')):
                again = n.take(old, run)
                self.assertFalse(again['ok'])
                self.assertIn(why, again['reason'])
        self.assertEqual(checks, tried, 'refused before a byte is written or checked')
        self.assertEqual(n.state['last_applied'], serial + 1)
        self.assertEqual(os.readlink(Path(n.state['root']) / 'current'), in_use)

    def newest(self):
        with self.e.ctl.connect() as conn:
            m, sig = conn.execute("SELECT manifest, signature FROM edge_bundles WHERE node = 'exit1' ORDER BY serial DESC LIMIT 1").fetchone()
        return {'manifest': json.loads(m), 'signature': json.loads(sig)}

    def serve_with(self, failures, minutes):
        """serve, its publishing failing as failures say, with its upkeep run for that many minutes. (the publishes tried, stderr)."""
        from unittest import mock
        from storageforge_edge import cli, publish
        real, left, tried, threads = publish.publish, list(failures), [], []

        class Over(BaseException):
            pass

        def flaky(*a, **kw):
            tried.append(1)
            if left:
                raise left.pop(0)
            return real(*a, **kw)

        def thread(target, daemon):
            threads.append(target)
            return mock.Mock()
        with mock.patch.object(publish, 'publish', flaky), mock.patch.object(cli.tls, 'make_server'), \
                mock.patch.object(cli.monitor, 'tick'), mock.patch.object(cli, 'threading', SimpleNamespace(Thread=thread)), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            cli.main(['--data', str(self.e.root / 'ctl'), 'serve'])
            upkeep = next(t for t in threads if t.__name__ == 'upkeep')
            clock = SimpleNamespace(time=time.time, sleep=mock.Mock(side_effect=[None] * minutes + [Over()]))
            with mock.patch.object(cli, 'time', clock), self.assertRaises(Over):
                upkeep()
        return len(tried), err.getvalue()

    def test_a_start_that_could_not_publish_is_tried_again_every_minute_until_it_has(self):
        from unittest import mock
        from storageforge_edge import edgenet
        for failure in (sqlite3.OperationalError('database is locked'), edgenet.NetError('not now')):
            with self.subTest(failure=failure):
                with mock.patch.object(self.edgeexits, 'bundle_files', self.old_compiler), self.e.ctl.connect() as conn:
                    self.e.ctl.publish(conn, 'test')
                    failed = self.e.audit().count(('system', 'net-publish', 'failed'))
                before = self.serials()
                tried, err = self.serve_with([failure] * 3, minutes=6)
                self.assertEqual(self.serials(), {**before, 'exit1': before['exit1'] + 1})
                self.assertNotIn('old compiler', json.dumps(self.newest()))
                self.assertEqual(tried, 4, 'the start, two more failures, the one that worked, and none after it')
                self.assertIn(str(failure), err)
                self.assertIn('new bundles for exit1', err)
                self.assertLessEqual(self.e.audit().count(('system', 'net-publish', 'failed')) - failed, 1, 'not a line a minute in the audit log')

    def test_a_later_try_says_each_error_once_and_short(self):
        from storageforge_edge import edgenet
        locked, long = sqlite3.OperationalError('database is locked'), edgenet.NetError('x' * 5000 + '\nsecond line')
        tried, err = self.serve_with([locked] * 5 + [long] * 4 + [locked] * 3, minutes=14)
        later = [line for line in err.splitlines() if 'tried every minute' in line]
        self.assertEqual(tried, 13, 'a try a minute all the same')
        self.assertEqual(len(later), 2, later)
        self.assertTrue(later[0].endswith(': database is locked'))
        self.assertTrue(later[1].endswith(': ' + 'x' * 300), 'the first line, cut at 300')
        self.assertNotIn('second line', err.split('tried every minute', 1)[1])

    def test_a_later_try_quotes_nothing_of_the_file_it_failed_on(self):
        from storageforge_edge import cli
        secret = 'bm90YXJlYWxoYXNo'
        users = self.e.ctl.authelia_dir / 'users_database.yml'
        users.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        for body in (f'users:\n  ann:\n    password: "$argon2id$v=19${secret}\n', f'users:\n  ann:\n    password: $argon2id${secret}: x: y\n',
                     f'users:\n  ann:\n    password: *{secret}\n', f'users:\n  ann:\n    password: !{secret} x\n'):
            with self.subTest(body=body):
                users.unlink(missing_ok=True)
                keys.write_private(users, body.encode())
                told = set()
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertFalse(cli._compile_at_start(self.e.ctl, told))
                    self.assertFalse(cli._compile_at_start(self.e.ctl, told))
                said = err.getvalue()
                self.assertEqual(len(said.splitlines()), 1, said)
                self.assertRegex(said, r'Error at line \d+ of the file it read \(authelia\.py:\d+\)')
                for part in (secret, secret[:6], 'argon2', 'password'):
                    self.assertNotIn(part, said)
        for exc in (KeyError(secret), ValueError(f'invalid literal: {secret}'), RuntimeError(secret)):
            self.assertEqual(cli._why(exc), type(exc).__name__)

    def test_a_start_that_published_is_not_run_again_by_the_upkeep(self):
        self.assertEqual(self.serve_with([], minutes=3)[0], 1)


if __name__ == '__main__':
    unittest.main()
