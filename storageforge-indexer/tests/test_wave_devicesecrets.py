"""The devicesecrets package of the post-quantum work: a device's WireGuard keys never reach a command line (RouterOS, OpenWrt,
pfSense), and the wireguard-psk kind is made only with its peer or pair."""
import base64
import os
import unittest
from unittest import mock

try:
    import test_secretstore
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_secretstore
from storageforge_index import secretstore, server, sfnetwork, tbadapters, users, vault

PW = test_secretstore.PW


class InternalKind(test_secretstore.Db):
    """pm-coverage-2: a wireguard-psk is held to its peer or pair (rotate_plan refuses to rotate one), so one made on its own could
    never change. Only the two paths that give a peer or a pair its key make one; everyone else is told the kinds they may make."""

    def client(self):
        users.create(self.conn, 'admin', PW, 'admin')
        c = server.create_app(server.App(self.db), 's' * 48).test_client()
        self.assertEqual(c.post('/api/login', json={'username': 'admin', 'password': PW}).status_code, 200)
        return c

    def test_the_web_refuses_the_kind_and_says_which_kinds_there_are(self):
        c = self.client()
        r = c.post('/api/keys/secrets', json={'name': 'grafana-db', 'kind': secretstore.WG_PSK, 'hosts': 'web'})
        self.assertEqual(r.status_code, 400, r.get_json())
        said = r.get_json()['error']
        self.assertIn('made with its peer', said)
        for k in secretstore.kinds():
            self.assertIn(k['kind'], said)
        self.assertNotIn('kind is one of password, token, hex, pin, wireguard, wireguard-psk', said)
        self.assertEqual(said.count(secretstore.WG_PSK), 0, 'the refusal never offers the kind it refuses')
        self.assertIsNone(secretstore.meta(self.conn, 'grafana-db'), 'nothing was made')
        self.assertEqual(c.post('/api/keys/secrets', json={'name': 'grafana-db', 'kind': 'wireguard', 'hosts': 'web'}).status_code, 201)

    def test_an_unknown_kind_lists_only_the_kinds_a_person_may_make(self):
        with self.assertRaises(secretstore.SecretError) as caught:
            secretstore.make(self.v, self.conn, 'x', 'ssh')
        self.assertNotIn(secretstore.WG_PSK, str(caught.exception))
        self.assertIn('wireguard', str(caught.exception))
        with self.assertRaises(secretstore.SecretError) as caught:
            secretstore.length_of('ssh', None)
        self.assertNotIn(secretstore.WG_PSK, str(caught.exception))

    def test_only_an_internal_caller_makes_one(self):
        with self.assertRaises(secretstore.SecretError):
            secretstore.make(self.v, self.conn, 'k', secretstore.WG_PSK)
        row, value = secretstore.make(self.v, self.conn, 'k', secretstore.WG_PSK, internal=True)
        self.assertEqual((row['kind'], len(base64.b64decode(value))), (secretstore.WG_PSK, 32))

    def test_a_toolbox_peer_still_gets_its_key(self):
        peer = 'B' * 43 + '='
        got, old = tbadapters._make_peer_psk(self.conn, 'web', {'iface': 'wg0', 'pubkey': peer}, lambda: vault.Vault(self.db, self.conn).unlock())
        self.assertEqual(old, [])
        self.assertEqual(secretstore.meta(self.conn, got['name'])['kind'], secretstore.WG_PSK)
        self.assertEqual(len(base64.b64decode(got['value'])), 32)

    def test_a_pair_on_the_storageforge_network_still_gets_its_key(self):
        pair = sfnetwork.sfnet.pair_key('web', 'nas')
        with mock.patch.object(sfnetwork.sfnet, 'pairs', return_value={pair}):
            done = sfnetwork._ensure_psk(self.conn, {'members': []}, 'gabe', lambda: vault.Vault(self.db, self.conn).unlock())
        self.assertEqual(done, [pair])
        name = sfnetwork._psk_state(self.conn)['pairs'][pair]['secret']
        self.assertEqual(secretstore.meta(self.conn, name)['kind'], secretstore.WG_PSK)


if __name__ == '__main__':
    unittest.main()
