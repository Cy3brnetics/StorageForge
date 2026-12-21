"""sfnetwork.py's helpers take the setting key (the SF Edge design, "The network: sfedge"): the storage network is kept under 'sfnet'
as before, and the edge network under 'sfedge', each with its own range, interface name and members, neither touching the other."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import shutil
import tempfile
import unittest

import dbfactory
from storageforge_index import alerts, overlays, sfnet, sfnetwork


class KeptUnderItsKey(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for name, address in (('nas', '10.42.0.10'), ('vps', '203.0.113.7')):
            self.conn.execute('INSERT INTO hosts (hostname, ip_address, ssh_host) VALUES (:h, :a, :a)', {'h': name, 'a': address})

    def test_the_default_key_is_the_storage_network_as_before(self):
        made = sfnetwork.create(self.conn, 'gabe')
        self.assertEqual(alerts.get_setting(self.conn, 'sfnet'), made)
        self.assertEqual(sfnetwork.load(self.conn), sfnetwork.load(self.conn, 'sfnet'))
        self.assertIsNone(sfnetwork.load(self.conn, 'sfedge'))
        with self.assertRaisesRegex(sfnet.NetworkError, 'the storage network already exists'):
            sfnetwork.create(self.conn, 'gabe')

    def test_two_networks_two_ranges_two_names_and_members_of_their_own(self):
        storage = sfnetwork.create(self.conn, 'gabe', iface='sf-0a1b2c3d', port=52001)
        edge = sfnetwork.create(self.conn, 'gabe', topology='hub', iface='sfe-0a1b2c3d', port=52002, key='sfedge')
        self.assertNotEqual(storage['range'], edge['range'], 'the edge network never takes a range the storage network has')
        self.assertEqual(edge['iface'], 'sfe-0a1b2c3d')
        self.assertEqual(alerts.get_setting(self.conn, 'sfedge'), edge)
        sfnetwork.join(self.conn, 'vps', 'gabe', hub=True, key='sfedge')
        self.assertEqual([m['host'] for m in sfnetwork.load(self.conn, 'sfedge')['members']], ['vps'])
        self.assertEqual(sfnetwork.load(self.conn)['members'], [], 'the storage network is untouched')
        sfnetwork.leave(self.conn, 'vps', 'gabe', key='sfedge')
        self.assertEqual(sfnetwork.load(self.conn, 'sfedge')['members'][0]['state'], 'revoked')

    def test_names_a_network_does_not_use_and_keys_it_does_not_keep_are_refused(self):
        with self.assertRaisesRegex(sfnet.NetworkError, 'not a name'):
            sfnetwork.create(self.conn, 'gabe', iface='sf-0a1b2c3d', key='sfedge')
        with self.assertRaisesRegex(sfnet.NetworkError, 'not a name'):
            sfnetwork.create(self.conn, 'gabe', iface='sfe-0a1b2c3d')
        with self.assertRaisesRegex(ValueError, 'not a network'):
            sfnetwork.load(self.conn, 'hosts')
        with self.assertRaisesRegex(sfnet.NetworkError, 'no edge network yet'):
            sfnetwork.join(self.conn, 'vps', 'gabe', key='sfedge')

    def test_the_interface_name_says_which_network_it_is(self):
        self.assertEqual(overlays.network_of('sfe-0a1b2c3d'), 'storageforge-edge')
        self.assertEqual(overlays.network_of('sf-0a1b2c3d'), 'storageforge')
        self.assertEqual(overlays.network_of('sf0'), 'storageforge')
        self.assertEqual(overlays.label('storageforge-edge'), 'the edge network')


if __name__ == '__main__':
    unittest.main()
