"""The store of host readings (readings.py, BE-66): one save, get, data and last_at for the security, infrastructure, device and
package readings, which security.py, inframeasure, netdevice, secplus, the console and the map share."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import readings, security


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        os.environ['STORAGEFORGE_DATA_DIR'] = self.tmp
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_DATA_DIR', None)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.db.migrate(self.conn)
        self.addCleanup(self.conn.close)

    def test_a_save_replaces_the_hosts_reading_of_that_kind(self):
        now = int(time.time())
        readings.save(self.conn, 'web-01', 'infra', now - 10, 'measure', {'a': 1})
        readings.save(self.conn, 'web-01', 'infra', now, 'measure', {'b': 2})
        readings.save(self.conn, 'web-01', 'host', now - 5, 'measure', {'c': 3})
        self.assertEqual(readings.get(self.conn, 'web-01', 'infra'), {'b': 2, 'measured_at': now, 'via': 'measure', 'stale': False})
        self.assertEqual(readings.data(self.conn, 'web-01', 'infra'), {'b': 2})
        self.assertEqual(readings.last_at(self.conn, 'web-01', 'infra'), now)
        self.assertEqual(readings.get(self.conn, 'web-01')['c'], 3, 'the kind is host when none is named')

    def test_reads_match_the_host_in_any_case_and_a_missing_reading_is_none(self):
        readings.save(self.conn, 'sw1', 'device', 1000, 'device', {'vrfs': []})
        self.assertEqual(readings.data(self.conn, 'SW1', 'device'), {'vrfs': []})
        self.assertEqual(readings.last_at(self.conn, 'SW1', 'device'), 1000)
        self.assertTrue(readings.get(self.conn, 'Sw1', 'device')['stale'])
        for read in (readings.get, readings.data, readings.last_at):
            self.assertIsNone(read(self.conn, 'sw1', 'infra'))
            self.assertIsNone(read(self.conn, 'sw2', 'device'))

    def test_two_rows_that_differ_only_in_case_read_as_the_newest(self):
        readings.save(self.conn, 'web-01', 'host', 1000, 'measure', {'old': True})
        readings.save(self.conn, 'WEB-01', 'host', 2000, 'measure', {'old': False})
        self.assertEqual(readings.data(self.conn, 'web-01', 'host'), {'old': False})
        self.assertEqual(readings.last_at(self.conn, 'web-01', 'host'), 2000)

    def test_the_old_security_names_are_the_store(self):
        self.assertIs(security._save_measurement, readings.save)
        self.assertIs(security.measurement, readings.get)
        self.assertEqual(security.STALE_AFTER, readings.STALE_AFTER)


if __name__ == '__main__':
    unittest.main()
