"""A share mounted over the StorageForge network (sfnet) names its server by its sfnet address (10.203.0.1:/export): the graph
and the canvas still trace it to that server (graph.host_addresses)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import unittest

from test_tasks import Fleet

from storageforge_index import graph, sfnetwork


class HostAddresses(Fleet):
    def net(self, **nas):
        members = [{'host': 'nas', 'address': '10.203.0.1', 'state': 'active', **nas},
                   {'host': 'pc', 'address': '10.203.0.2', 'state': 'revoked'}]
        sfnetwork._save(self.conn, {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh', 'controller': None, 'members': members}, 'test')

    def test_ssh_and_active_sfnet_addresses_name_their_host(self):
        self.net()
        addrs = graph.host_addresses(self.conn)
        self.assertEqual(addrs['nas'], ['10.0.0.5', '10.203.0.1'])
        self.assertNotIn('10.203.0.2', addrs['pc'], 'a revoked member no longer answers for its old address')

    def test_without_a_network_the_hosts_own_addresses_stand(self):
        self.assertEqual(graph.host_addresses(self.conn)['nas'], ['10.0.0.5'])

    def test_a_tunnel_address_is_left_out(self):
        self.conn.execute("UPDATE hosts SET ssh_host = '127.77.0.3' WHERE hostname = 'pc'")
        self.assertEqual(graph.host_addresses(self.conn)['pc'], [])

    def test_the_graph_traces_an_sfnet_mount_to_its_server(self):
        self.net()
        peers = {}
        for name, addrs in graph.host_addresses(self.conn).items():
            for k in addrs:
                peers.setdefault(k.lower(), name)
        self.assertEqual(peers.get(graph._remote_host('10.203.0.1:/mnt/data01/share').lower()), 'nas')


if __name__ == '__main__':
    unittest.main()
