"""storageforge_common: what StorageForge's own web services share (the audit chain, private files, white-label, TLS). Adapted from
SF Edge's tests of the modules these were written from (test_edge_controller's AuditChain and key files, test_edge_brand, test_edge_tls)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import socket
import sqlite3
import ssl
import tempfile
import threading
import unittest
from pathlib import Path

from storageforge_common import audit, brand, keyfiles, tls

SCHEMA = """
CREATE TABLE svc_audit (audit_id INTEGER PRIMARY KEY AUTOINCREMENT, ts_us INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    subject TEXT, outcome TEXT NOT NULL, detail_json TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
CREATE TRIGGER svc_audit_no_update BEFORE UPDATE ON svc_audit BEGIN SELECT RAISE(ABORT, 'svc_audit is append-only'); END;
CREATE TRIGGER svc_audit_no_delete BEFORE DELETE ON svc_audit BEGIN SELECT RAISE(ABORT, 'svc_audit is append-only'); END;
"""


class Tmp(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)


class AuditChain(Tmp):
    def setUp(self):
        super().setUp()
        self.conn = sqlite3.connect(self.tmp / 'db', isolation_level=None)
        self.addCleanup(self.conn.close)
        self.conn.executescript(SCHEMA)
        self.key = os.urandom(32)
        for i in range(3):
            audit.append(self.conn, self.key, 'test', 'thing', 'ok', f's{i}', {'n': i}, table='svc_audit')

    def test_the_chain_verifies_and_the_tail_is_newest_first(self):
        self.assertEqual(audit.verify(self.conn, self.key, table='svc_audit'), (True, 3, None))
        self.assertEqual([e['subject'] for e in audit.tail(self.conn, table='svc_audit')], ['s2', 's1', 's0'])

    def test_the_table_refuses_update_and_delete(self):
        for sql in ("UPDATE svc_audit SET outcome = 'x'", 'DELETE FROM svc_audit'):
            with self.assertRaisesRegex(sqlite3.IntegrityError, 'append-only'):
                self.conn.execute(sql)

    def test_a_changed_or_deleted_row_is_found_even_with_the_triggers_dropped(self):
        self.conn.execute('DROP TRIGGER svc_audit_no_update')
        self.conn.execute("UPDATE svc_audit SET subject = 'x' WHERE audit_id = 2")
        self.assertEqual(audit.verify(self.conn, self.key, table='svc_audit'), (False, 1, 2))

    def test_another_key_does_not_verify(self):
        self.assertEqual(audit.verify(self.conn, os.urandom(32), table='svc_audit')[0], False)

    def test_a_secret_never_goes_in_and_a_table_name_is_checked(self):
        for detail in ({'token': 'x'}, {'nested': {'password': 'x'}}, {'content': 'x'}):
            with self.assertRaises(audit.AuditError):
                audit.append(self.conn, self.key, 'test', 'x', 'ok', detail=detail, table='svc_audit')
        for bad in ('svc_audit; DROP TABLE x', 'audit', 'Svc_audit'):
            with self.assertRaises(audit.AuditError):
                audit.verify(self.conn, self.key, table=bad)


class KeyFiles(Tmp):
    def test_written_once_0600_never_through_a_symlink_and_read_only_when_private(self):
        keyfiles.write_private(self.tmp / 'k', b'secret')
        self.assertEqual(oct((self.tmp / 'k').stat().st_mode & 0o777), '0o600')
        with self.assertRaises(FileExistsError):
            keyfiles.write_private(self.tmp / 'k', b'other')
        self.assertEqual(keyfiles.read_private(self.tmp / 'k'), b'secret')
        os.symlink(self.tmp / 'k', self.tmp / 'link')
        with self.assertRaises(OSError):
            keyfiles.read_private(self.tmp / 'link')
        with self.assertRaises(OSError):
            keyfiles.write_private(self.tmp / 'link', b'x')
        os.chmod(self.tmp / 'k', 0o644)
        with self.assertRaisesRegex(keyfiles.KeyFileError, '0600'):
            keyfiles.read_private(self.tmp / 'k')


class Brand(Tmp):
    def setUp(self):
        super().setUp()
        self.settings = {}

    def test_with_nothing_set_there_is_no_name_no_logo_and_a_transparent_portal(self):
        b = brand.get(self.settings.get)
        self.assertEqual(brand.public(b), {'display_name': '', 'logo': False, 'favicon': False})
        brand.write_portal_assets(b, self.tmp / 'assets')
        self.assertTrue((self.tmp / 'assets' / 'logo.png').read_bytes().startswith(brand.PNG_MAGIC))
        self.assertTrue((self.tmp / 'assets' / 'favicon.ico').read_bytes().startswith(brand.ICO_MAGIC))

    def test_once_set_the_name_and_logo_come_back(self):
        logo = brand.transparent_png(8)
        brand.set_(self.settings.__setitem__, display_name=' Lab ', logo=logo)
        b = brand.get(self.settings.get)
        self.assertEqual((b['display_name'], b['logo']), ('Lab', logo))
        brand.set_(self.settings.__setitem__, logo=b'')
        self.assertEqual(brand.get(self.settings.get)['logo'], b'')

    def test_bad_images_and_names_are_refused(self):
        for kw in ({'display_name': 'x' * 61}, {'display_name': 'a\nb'}, {'logo': b'<svg/>'}, {'logo': brand.PNG_MAGIC + bytes(300 * 1024)},
                   {'favicon': b'GIF89a'}):
            with self.assertRaises(brand.BrandError, msg=kw):
                brand.set_(self.settings.__setitem__, **kw)
        with self.assertRaises(brand.BrandError):
            brand.decode('!!', 'logo')


class Tls(Tmp):
    def setUp(self):
        super().setUp()
        self.fp = tls.make_self_signed(self.tmp, tls.names_here(['files.example.net']))
        tls.make_self_signed(self.tmp, ['files', 'localhost', '127.0.0.1'], cert_name=tls.INTERNAL_CERT, key_name=tls.INTERNAL_KEY)

    def test_the_certificate_is_ecdsa_self_signed_for_its_names_and_its_key_private(self):
        got = tls.info(self.tmp)
        self.assertEqual((got['sha256'], got['algorithm'], got['self_signed']), (self.fp, 'ECDSA secp256r1', True))
        self.assertIn('files.example.net', got['names'])
        self.assertEqual(oct((self.tmp / tls.KEY).stat().st_mode & 0o777), '0o600')
        self.assertEqual(len(tls.colons(self.fp).split(':')), 32)

    def test_a_key_that_is_not_the_certificates_is_refused(self):
        other = self.tmp / 'other'
        tls.make_self_signed(other, ['x'])
        with self.assertRaisesRegex(tls.TlsError, "not the certificate's"):
            tls.use(self.tmp, self.tmp / tls.CERT, other / tls.KEY)

    def test_names_come_from_the_services_own_variable(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {'SVC_TLS_NAMES': 'a.lan, 192.0.2.7'}):
            self.assertTrue({'a.lan', '192.0.2.7'} <= set(tls.names_here(env='SVC_TLS_NAMES')))
            self.assertNotIn('a.lan', tls.names_here())

    def test_the_server_speaks_tls_1_3_only_and_serves_the_internal_certificate_when_asked(self):
        def app(environ, start):
            start('200 OK', [('Content-Type', 'text/plain')])
            return [environ['wsgi.url_scheme'].encode()]
        for internal in (False, True):
            srv = tls.make_server('127.0.0.1', 0, self.tmp, app, internal=internal)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            port = srv.server_address[1]
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            with self.assertRaises((ssl.SSLError, OSError)):
                with socket.create_connection(('127.0.0.1', port), timeout=5) as raw, ctx.wrap_socket(raw):
                    pass
            want = self.tmp / (tls.INTERNAL_CERT if internal else tls.CERT)
            ctx = ssl.create_default_context(cafile=str(want))
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw, \
                    ctx.wrap_socket(raw, server_hostname='files' if internal else 'localhost') as s:
                self.assertEqual(s.version(), 'TLSv1.3')
                s.sendall(b'GET / HTTP/1.0\r\nHost: x\r\n\r\n')
                self.assertTrue(s.recv(4096).startswith(b'HTTP/1.0 200'))


if __name__ == '__main__':
    unittest.main()
