"""Backup and restore of the edge controller: one age file holding its database, keys, certificates and the sign-in service's
configuration, users and database; a wrong passphrase or a changed byte refused; another controller's backup refused unless forced;
classical recipients refused unless recorded as an exception."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from storageforge_edge import authelia, backup, keys
from storageforge_edge.controller import Controller

PASS = b'a long backup passphrase'


class AgeFormat(unittest.TestCase):
    def test_the_passphrase_format_round_trips_and_is_age_v1(self):
        data = b'x' * (backup.CHUNK * 2 + 17)
        out = io.BytesIO()
        backup.age_encrypt_passphrase(io.BytesIO(data), out, PASS, log_n=10)
        raw = out.getvalue()
        self.assertTrue(raw.startswith(b'age-encryption.org/v1\n-> scrypt '))
        back = io.BytesIO()
        backup.age_decrypt_passphrase(io.BytesIO(raw), back, PASS)
        self.assertEqual(back.getvalue(), data)
        with self.assertRaises(backup.BackupError):
            backup.age_decrypt_passphrase(io.BytesIO(raw), io.BytesIO(), b'not the passphrase')
        flipped = bytearray(raw)
        flipped[-5] ^= 1
        with self.assertRaises(backup.BackupError):
            backup.age_decrypt_passphrase(io.BytesIO(bytes(flipped)), io.BytesIO(), PASS)
        greedy = raw.replace(b' 10\n', b' 22\n', 1)
        with self.assertRaises(backup.BackupError) as cm:
            backup.age_decrypt_passphrase(io.BytesIO(greedy), io.BytesIO(), PASS)
        self.assertIn('work factor', str(cm.exception))

    def test_only_hybrid_recipients_are_taken_without_an_exception(self):
        self.assertEqual(backup.recipient_kind('age1pq1' + 'q' * 1500), 'hybrid')
        self.assertEqual(backup.recipient_kind('age1' + 'q' * 58), 'classical')
        self.assertEqual(backup.recipient_kind('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'), 'classical')
        with self.assertRaises(backup.BackupError):
            backup.recipient_kind('not a recipient')


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.ctl, _ = Controller.init(self.root / 'a', 'test', domain='edge.example.net', port=8470)
        authelia.add_user(self.ctl.authelia_dir, 'alice', 'correct horse battery staple', ['edge-admins'])
        db = sqlite3.connect(self.ctl.authelia_dir / 'db.sqlite3')        # Authelia's own database, as it makes it
        db.execute('CREATE TABLE totp_configurations (username TEXT, secret BLOB)')
        db.execute("INSERT INTO totp_configurations VALUES ('alice', x'0102')")
        db.commit()
        db.close()
        with self.ctl.connect() as conn:
            self.ctl.new_token(conn, 'exit1', 'exit', 'test')
        self.file = self.root / 'edge.age'
        self.done = backup.backup(self.ctl, self.file, 'cli:test', PASS)

    def test_everything_comes_back_into_an_empty_folder(self):
        names = set(self.done['manifest']['files'])
        self.assertTrue({'edge.db', 'signing.key', 'audit.key', 'tls/tls.crt', 'tls/tls.key', 'tls/internal.key',
                         'authelia/configuration.yml', 'authelia/users_database.yml', 'authelia/secrets/session',
                         'authelia/db.sqlite3', 'authelia/assets/logo.png'} <= names, names)
        self.assertEqual(backup.age_kinds(self.file), ['scrypt'])
        self.assertNotIn(b'alice', self.file.read_bytes())
        done = backup.restore(self.root / 'b', self.file, 'cli:test', PASS)
        self.assertTrue(done['audit_ok'])
        self.assertIsNone(done['replaced'])
        b = Controller(self.root / 'b')
        self.assertEqual((b.fingerprint, b.tls_fingerprint), (self.ctl.fingerprint, self.ctl.tls_fingerprint))
        for rel in ('users_database.yml', 'secrets/jwt', 'configuration.yml'):
            self.assertEqual((b.authelia_dir / rel).read_bytes(), (self.ctl.authelia_dir / rel).read_bytes(), rel)
        db = sqlite3.connect(b.authelia_dir / 'db.sqlite3')
        self.assertEqual(db.execute('SELECT username FROM totp_configurations').fetchall(), [('alice',)])
        db.close()
        with b.connect() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM edge_tokens').fetchone()[0], 1)
            self.assertEqual([r[0] for r in conn.execute('SELECT action FROM edge_audit ORDER BY audit_id')][-2:], ['token-new', 'restore'], 'the backup is taken before its own entry')
        keys.read_private(b.path / 'signing.key', 1 << 20)       # 0600, or it raises

    def test_a_wrong_passphrase_or_a_changed_byte_is_refused(self):
        with self.assertRaises(backup.BackupError):
            backup.restore(self.root / 'b', self.file, 'cli:test', b'the wrong passphrase')
        raw = bytearray(self.file.read_bytes())
        raw[len(raw) // 2] ^= 0x40
        bad = self.root / 'bad.age'
        bad.write_bytes(bytes(raw))
        with self.assertRaises(backup.BackupError):
            backup.restore(self.root / 'b', bad, 'cli:test', PASS)
        self.assertFalse((self.root / 'b' / 'edge.db').exists())

    def test_another_controllers_backup_is_refused_unless_forced_and_what_was_there_is_kept(self):
        other, _ = Controller.init(self.root / 'c', 'test')
        with self.assertRaises(backup.BackupError) as cm:
            backup.restore(other.path, self.file, 'cli:test', PASS)
        self.assertIn('--force', str(cm.exception))
        self.assertEqual(Controller(other.path).fingerprint, other.fingerprint)
        done = backup.restore(other.path, self.file, 'cli:test', PASS, force=True)
        self.assertEqual(Controller(other.path).fingerprint, self.ctl.fingerprint)
        replaced = Path(done['replaced'])
        self.assertTrue((replaced / 'signing.key').exists())
        self.assertTrue((replaced / 'tls' / 'tls.key').exists())
        with Controller(other.path).connect() as conn:
            detail = json.loads(conn.execute("SELECT detail_json FROM edge_audit WHERE action = 'restore'").fetchone()[0])
        self.assertTrue(detail['forced'])

    def test_a_backup_never_overwrites_and_needs_a_passphrase_or_recipients(self):
        with self.assertRaises(backup.BackupError):
            backup.backup(self.ctl, self.file, 'cli:test', PASS)
        with self.assertRaises(backup.BackupError):
            backup.backup(self.ctl, self.root / 'x.age', 'cli:test', b'short')
        with self.assertRaises(backup.BackupError):
            backup.backup(self.ctl, self.root / 'x.age', 'cli:test', None, ['age1' + 'q' * 58])
        self.assertFalse((self.root / 'x.age').exists())
        with self.ctl.connect() as conn:
            from storageforge_edge import inventory
            row = next(r for r in inventory.inventory(self.ctl, conn)['rows'] if r['id'] == 'backup')
        self.assertEqual(row['status'], 'pq')


if __name__ == '__main__':
    unittest.main()
