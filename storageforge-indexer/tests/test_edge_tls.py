"""TLS for the edge controller: a real server on loopback, a node that pins its certificate through the controller's signed
statement, a renewed certificate pinned again only on that signature, an impostor refused before anything is sent, TLS 1.2 refused,
and the guard that every classical primitive the edge controller names has a row of its crypto inventory."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import fnmatch
import os
import re
import socket
import ssl
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

from storageforge_edge import inventory, tls
from storageforge_edge import node as edgenode
from storageforge_edge.app import create_app
from storageforge_edge.controller import Controller

from edgefake import PY

ROOT = Path(__file__).resolve().parent.parent


class Served:
    """A controller's app served over TLS on a loopback port, until stop()."""

    def __init__(self, ctl, port=0, internal=False):
        self.server = tls.make_server('127.0.0.1', port, ctl.tls_dir, create_app(ctl), internal=internal)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class RealTls(unittest.TestCase):
    def setUp(self):
        quiet = unittest.mock.patch.object(tls._Handler, 'log_message', lambda *a: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.ctl, _ = Controller.init(self.root / 'ctl', 'test')
        self.srv = Served(self.ctl)
        self.addCleanup(lambda: self.srv.stop())
        self.url = f'https://127.0.0.1:{self.srv.port}'

    def token(self, name='exit1'):
        with self.ctl.connect() as conn:
            return self.ctl.new_token(conn, name, 'exit', 'test')

    def join(self, name='exit1'):
        return edgenode.join(self.root / f'node-{name}', edgenode.http_transport(self.url), self.token(name), self.root / f'r-{name}', self.url)

    def test_a_node_pins_the_certificate_the_controller_signed_for(self):
        node = self.join()
        self.assertEqual(node.state['tls_sha256'], self.ctl.tls_fingerprint)
        self.assertEqual(node.pull_once(node.transport())['reason'], 'up to date')

    def test_a_renewed_certificate_is_pinned_again_on_the_controllers_signature(self):
        node = self.join()
        old = node.state['tls_sha256']
        self.srv.stop()
        new = tls.make_self_signed(self.ctl.tls_dir, tls.names_here())
        self.srv = Served(self.ctl, self.srv.port)
        with self.ctl.connect() as conn:
            self.ctl.make_bundle(conn, 'exit1', [('a.conf', 0o644, 'x\n')], [PY, '-c', 'pass'], [PY, '-c', 'pass'], 'test')
        result = node.pull_once(node.transport())
        self.assertTrue(result['ok'], result)
        self.assertNotEqual(old, new)
        self.assertEqual(edgenode.Node(self.root / 'node-exit1').state['tls_sha256'], new, 'the new pin is kept')

    def test_another_controller_at_the_same_address_is_refused_before_anything_is_sent(self):
        node = self.join()
        self.srv.stop()
        other, _ = Controller.init(self.root / 'other', 'test')
        self.srv = Served(other, self.srv.port)
        with self.assertRaises(edgenode.NodeError) as cm:
            node.pull_once(node.transport())
        self.assertIn('did not sign', str(cm.exception))
        with other.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM edge_audit WHERE action != 'init'").fetchone()[0], 0)

    def test_a_token_for_another_controller_sends_no_token(self):
        other, _ = Controller.init(self.root / 'other', 'test')
        with other.connect() as conn:
            text = other.new_token(conn, 'exit9', 'exit', 'test')
        with self.assertRaises(edgenode.NodeError):
            edgenode.join(self.root / 'n9', edgenode.http_transport(self.url), text, self.root / 'r9', self.url)
        with self.ctl.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM edge_audit WHERE action = 'enrol'").fetchone()[0], 0)

    def test_tls_1_2_is_refused_and_1_3_answers(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        with self.assertRaises((ssl.SSLError, OSError)):
            with socket.create_connection(('127.0.0.1', self.srv.port), timeout=5) as raw, ctx.wrap_socket(raw):
                pass
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection(('127.0.0.1', self.srv.port), timeout=5) as raw, ctx.wrap_socket(raw) as s:
            self.assertEqual(s.version(), 'TLSv1.3')

    def test_the_internal_certificate_is_served_behind_the_proxy(self):
        internal = Served(self.ctl, internal=True)
        self.addCleanup(internal.stop)
        ctx = ssl.create_default_context(cafile=str(self.ctl.tls_dir / tls.INTERNAL_CERT))
        with socket.create_connection(('127.0.0.1', internal.port), timeout=5) as raw, ctx.wrap_socket(raw, server_hostname='edge') as s:
            self.assertEqual(s.version(), 'TLSv1.3')
        with self.assertRaises(ssl.SSLError):
            with socket.create_connection(('127.0.0.1', self.srv.port), timeout=5) as raw, ctx.wrap_socket(raw, server_hostname='edge'):
                pass

    def test_the_hybrid_key_exchange_is_what_openssl_negotiates(self):
        result = tls.check(f'127.0.0.1:{self.srv.port}')
        if result['hybrid'] is None:
            self.skipTest(result['note'])
        self.assertTrue(result['hybrid'], result)
        self.assertIn('MLKEM', result['group'])


class Guard(unittest.TestCase):
    """Every classical public-key primitive the edge controller names is accounted for by a row of its inventory."""

    def hits(self) -> dict:
        from storageforge_index import cryptoinventory
        patterns = {k: re.compile(v) for k, v in cryptoinventory.PRIMITIVES.items()}
        out = {}
        for sub, exts in inventory.SCAN:
            for folder, dirs, names in os.walk(ROOT / sub):
                dirs[:] = [d for d in dirs if d != '__pycache__']
                for name in names:
                    p = Path(folder, name)
                    rel = p.relative_to(ROOT).as_posix()
                    if p.suffix in exts and rel not in inventory.SCAN_SKIP:
                        found = {k for k, rx in patterns.items() if rx.search(p.read_text(errors='replace').lower())}
                        if found:
                            out[rel] = found
        return out

    def test_every_classical_use_has_a_row_and_every_entry_is_still_true(self):
        hits = self.hits()
        self.assertGreater(len(hits), 3)
        with tempfile.TemporaryDirectory() as tmp:
            ctl, _ = Controller.init(Path(tmp) / 'c', 'test')
            with ctl.connect() as conn:
                ids = {r['id'] for r in inventory.inventory(ctl, conn)['rows']}
        for rel, found in sorted(hits.items()):
            covered = {}
            for pattern, rows in inventory.ACCOUNTED.items():
                if fnmatch.fnmatchcase(rel, pattern):
                    covered.update(rows)
            self.assertEqual(sorted(found - set(covered)), [], f'{rel}: add it to inventory.ACCOUNTED with the row that covers it')
        for pattern, rows in inventory.ACCOUNTED.items():
            files = [rel for rel in hits if fnmatch.fnmatchcase(rel, pattern)]
            for primitive, row_ids in rows.items():
                self.assertTrue(any(primitive in hits[f] for f in files), f'{pattern} no longer names {primitive}')
                for rid in (row_ids,) if isinstance(row_ids, str) else row_ids:
                    self.assertIn(rid, ids, f'{pattern}: {primitive} points at {rid}, which the inventory does not have')

    def test_the_inventory_lists_the_sign_in_and_the_hops_inside(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctl, _ = Controller.init(Path(tmp) / 'c', 'test')
            with ctl.connect() as conn:
                rows = {r['id']: r for r in inventory.inventory(ctl, conn)['rows']}
        self.assertEqual(rows['signin-webauthn']['status'], 'classical-no-pq')
        self.assertEqual(rows['signin-passwords']['status'], 'pq')
        self.assertEqual(rows['tls-internal']['status'], 'hybrid')
        self.assertEqual(rows['tls-certificate']['status'], 'classical-no-pq')
        self.assertEqual(rows['backup']['status'], 'needs-action')


if __name__ == '__main__':
    unittest.main()
