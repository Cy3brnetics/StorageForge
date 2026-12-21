"""A KEK rotation rewraps the DEK of every sealed row in one transaction (vault.SEALED_TABLES, BE-62). A table holding a wrapped key that
the list does not name would stay under a KEK that is gone after the next rotation, and every key in it lost: the migrations are read
here to see that the list names them all."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import re
import shutil
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import vault

SECRET = 's' * 48
NEW = 'n' * 48
MIGRATIONS = Path(vault.__file__).with_name('migrations')


def columns_by_table(folder: Path) -> dict[str, set[str]]:
    """Each table the migrations of one folder leave, with its columns: CREATE TABLE, ADD COLUMN, RENAME TO and DROP TABLE, in order."""
    tables: dict[str, set[str]] = {}
    for f in sorted(folder.glob('*.sql')):
        text = re.sub(r'--[^\n]*', '', f.read_text())
        for stmt in text.split(';'):
            s = ' '.join(stmt.split())
            if m := re.match(r'CREATE TABLE (?:IF NOT EXISTS )?(\w+) \((.*)\)$', s, re.I):
                cols, depth, part = [], 0, ''
                for ch in m.group(2) + ',':
                    depth += (ch == '(') - (ch == ')')
                    if ch == ',' and depth == 0:
                        cols.append(part.strip().split(' ')[0].lower())
                        part = ''
                    else:
                        part += ch
                tables.setdefault(m.group(1).lower(), set()).update(c for c in cols if c not in ('primary', 'unique', 'foreign', 'check', 'constraint'))
            elif m := re.match(r'ALTER TABLE (\w+) ADD COLUMN (?:IF NOT EXISTS )?(\w+)', s, re.I):
                tables.setdefault(m.group(1).lower(), set()).add(m.group(2).lower())
            elif m := re.match(r'ALTER TABLE (\w+) RENAME TO (\w+)', s, re.I):
                tables[m.group(2).lower()] = tables.pop(m.group(1).lower(), set())
            elif m := re.match(r'ALTER TABLE (\w+) DROP COLUMN (\w+)', s, re.I):
                tables.get(m.group(1).lower(), set()).discard(m.group(2).lower())
            elif m := re.match(r'DROP TABLE (?:IF EXISTS )?(\w+)', s, re.I):
                tables.pop(m.group(1).lower(), None)
    return tables


class SealedTables(unittest.TestCase):

    def test_the_list_names_every_table_holding_a_wrapped_key_in_both_migrations_folders(self):
        named = {t for t, *_ in vault.SEALED_TABLES}
        self.assertEqual(vault.SEALED_TABLES[0][0], 'ssh_keys', 'a rotation returns the count of the first table, ssh_keys')
        for dialect in ('sqlite', 'postgres'):
            with self.subTest(dialect=dialect):
                tables = columns_by_table(MIGRATIONS / dialect)
                self.assertIn('ssh_keys', tables, 'the migrations were read')
                # vault_meta holds the audit key wrapped by the KEK, which the rotation's own UPDATE vault_meta rewraps
                wrapped = {t for t, cols in tables.items() if any('wrapped' in c for c in cols)}
                self.assertEqual(wrapped, named | {'vault_meta'})
                for table, id_col, uuid_col, stamped in vault.SEALED_TABLES:
                    cols = tables[table]
                    self.assertLessEqual({id_col, uuid_col, 'dek_nonce', 'wrapped_dek'}, cols, table)
                    self.assertEqual('rotated_at' in cols, stamped, table)


class LocalRotation(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET})
        env.start()
        self.addCleanup(env.stop)
        for name in ('STORAGEFORGE_ENCLAVE', 'STORAGEFORGE_VAULT_SECRET_FILE'):
            os.environ.pop(name, None)
        vault.Vault(self.db, self.conn, SECRET.encode()).init()
        self.v = vault.Vault(self.db, self.conn).unlock()
        self.addCleanup(self.v.close)

    def test_every_sealed_row_is_rewrapped_and_stamped_where_its_table_keeps_a_stamp(self):
        self.v.generate_key('a')
        self.v.generate_key('b')
        self.v.store_credential('c1', 'u', 'pw-one')
        deks = {}
        for user in ('alice', 'bob'):
            ru, dek = str(uuid.uuid4()), os.urandom(32)
            dn, wd = vault.seal(self.v._need_kek(), dek, self.v._aad(ru, 'dek'))
            deks[ru] = dek
            self.conn.execute('INSERT INTO enclave_stepup (username, rec_uuid, dek_nonce, wrapped_dek, nonce, ciphertext, created_at, updated_at) '
                              'VALUES (:u, :r, :dn, :wd, :n, :c, 1, 1)', {'u': user, 'r': ru, 'dn': dn, 'wd': wd, 'n': b'n' * 12, 'c': b'c' * 16})
        before = {t: dict(self.conn.all(f'SELECT {i}, wrapped_dek FROM {t}')) for t, i, _, _ in vault.SEALED_TABLES}
        started = int(time.time())
        self.assertEqual(self.v.rotate_secret(NEW.encode()), 2, 'the count of ssh_keys rows')
        for table, id_col, _, stamped in vault.SEALED_TABLES:
            after = dict(self.conn.all(f'SELECT {id_col}, wrapped_dek FROM {table}'))
            self.assertEqual(after.keys(), before[table].keys(), table)
            self.assertTrue(all(bytes(after[k]) != bytes(before[table][k]) for k in after), table)
            if stamped:
                self.assertTrue(all(r[0] >= started for r in self.conn.all(f'SELECT rotated_at FROM {table}')), table)
        os.environ['STORAGEFORGE_VAULT_SECRET'] = NEW
        with vault.Vault(self.db, self.conn).unlock() as v2:
            self.assertTrue(v2.public_key('a').startswith('ssh-ed25519 '))
            self.assertEqual(v2.credential('c1', step='x')['password'], 'pw-one')
            for ru, dn, wd in self.conn.all('SELECT rec_uuid, dek_nonce, wrapped_dek FROM enclave_stepup'):
                with vault.open_into(v2._need_kek(), v2._blob(dn), v2._blob(wd), v2._aad(ru, 'dek')) as dek:
                    self.assertEqual(bytes(dek.view()), deks[ru])

    def test_a_row_that_fails_to_rewrap_leaves_every_table_as_it_was(self):
        self.v.generate_key('a')
        self.v.store_credential('c1', 'u', 'pw-one')
        before = {t: self.conn.all(f'SELECT {i}, dek_nonce, wrapped_dek FROM {t} ORDER BY 1') for t, i, _, _ in vault.SEALED_TABLES}
        real = vault.seal
        calls = []

        def fail_on_the_credential(*a):
            calls.append(1)
            if len(calls) == 2:                  # the ssh key is written first, then the credential fails
                raise RuntimeError('boom')
            return real(*a)
        with mock.patch.object(vault, 'seal', fail_on_the_credential), self.assertRaises(RuntimeError):
            self.v.rotate_secret(NEW.encode())
        for table, id_col, _, _ in vault.SEALED_TABLES:
            self.assertEqual(self.conn.all(f'SELECT {id_col}, dek_nonce, wrapped_dek FROM {table} ORDER BY 1'), before[table], table)
        self.assertEqual(self.v.credential('c1', step='x')['password'], 'pw-one', 'the old KEK still opens it')


if __name__ == '__main__':
    unittest.main()
