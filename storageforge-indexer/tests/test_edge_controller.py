"""SF Edge's controller on its own: it starts and runs with no main controller, its keys and tokens, and its audit log."""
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


if __name__ == '__main__':
    unittest.main()
