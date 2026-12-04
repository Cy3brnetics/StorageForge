"""What the crypto inventory says about TLS is what was negotiated, or plainly not known (the tlstruth fix package).

- The controller's TLS clients: the check offers what the clients offer and keeps the group the server chose, apart from what a
  connection itself reported, which it never overrides (pm-netweb-2, pm-downgrade-1).
- A webhook's and the release check's endpoint is checked under the alerts' target rule (pm-netweb-5).
- The proxy row tells "nothing classical seen" from "cannot see" (pm-inventory-2).
- The tailscale sidecar never credits a tailnet session with its own group (pm-inventory-3, pm-upgrade-3).
"""
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import dbfactory
    import test_wave_pqnet as pqnet
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory, test_wave_pqnet as pqnet
from storageforge_index import alerts, cryptoinventory, tlspeers

HAS_GROUP = hasattr(ssl.SSLSocket, 'group')     # Python 3.15: a connection names its group


class Sock:
    """A connection that names its group, as an SSLSocket does from Python 3.15."""

    def __init__(self, protocol, group):
        self._p, self._g = protocol, group

    def version(self):
        return self._p

    def group(self):
        return self._g


class Db(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='tlstruth-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        tlspeers._seen.clear()
        self.addCleanup(tlspeers._seen.clear)

    def peers(self):
        return {p['peer']: p for p in tlspeers.listing(self.conn)}

    def inv(self):
        return {r['id']: r for r in cryptoinventory._tls_clients(self.conn)}


@unittest.skipUnless(shutil.which('openssl'), 'needs openssl')
class Served(Db):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='tlstruth-cert-'))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=peer',
                        '-keyout', str(cls.dir / 'key.pem'), '-out', str(cls.dir / 'cert.pem')], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def serve(self, *flags) -> int:
        port = pqnet.free_port()
        p = subprocess.Popen(['openssl', 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(self.dir / 'cert.pem'), '-key', str(self.dir / 'key.pem'),
                              '-quiet', *flags], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
                return port
            except OSError:
                time.sleep(0.05)
        self.fail('openssl s_server did not start')


class ControllerOffer(Served):
    """The check offers what the controller's clients offer, in their order, no protocol forced, and keeps the group the server
    chose: a server that has the hybrid but picks X25519 is classical, and says it could do better."""

    def connect(self, port, peer):
        """A real connection from the platform client, as the controller makes one."""
        ctx = tlspeers.offer(ssl.create_default_context())
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw, ctx.wrap_socket(raw) as s:
            tlspeers.observe('api-connection', peer, 'pve9 (pve)', f'127.0.0.1:{port}', s)
        tlspeers.flush(self.conn)

    def test_a_server_that_prefers_x25519_over_its_hybrid_is_classical_and_named(self):
        port = self.serve('-groups', 'X25519/X25519MLKEM768')
        self.connect(port, 'api:9')
        got = tlspeers.check(self.conn, 'api-connection', 'api:9', 'pve9 (pve)', f'127.0.0.1:{port}')
        self.assertEqual((got['hybrid'], got['group']), (False, 'X25519'))
        self.assertIn('can do X25519MLKEM768 but picks X25519 when classical groups are offered too', got['note'])
        row = self.peers()['api:9']
        self.assertEqual((row['hybrid'], row['checked_group']), (0, 'X25519'))
        self.assertNotEqual(row['group'], 'X25519MLKEM768', 'the check never writes the column a connection fills')
        inv = self.inv()
        peer = inv['tls-peer:api:9']
        self.assertEqual((peer['status'], peer['mechanism']), ('classical-no-pq', 'X25519'))
        self.assertIn(f'127.0.0.1:{port}', peer['detail'])
        self.assertIn('the openssl command, whose library may differ from the one Python links', peer['detail'])
        self.assertNotIn('X25519MLKEM768 (', peer['detail'])
        self.assertNotRegex(peer['detail'], r'Last connection [^.]*X25519MLKEM768')
        self.assertIn('prefer the hybrid groups', peer['action'])
        self.assertEqual(inv['tls-clients']['status'], 'classical-no-pq')
        self.assertIn('0 take a hybrid group, 1 do not', inv['tls-clients']['detail'])

    def test_a_server_that_prefers_a_hybrid_still_reads_hybrid(self):
        port = self.serve('-groups', 'X25519MLKEM768/X25519')
        self.connect(port, 'api:9')
        got = tlspeers.check(self.conn, 'api-connection', 'api:9', 'pve9 (pve)', f'127.0.0.1:{port}')
        self.assertEqual((got['hybrid'], got['group']), (True, 'X25519MLKEM768'))
        peer = self.inv()['tls-peer:api:9']
        self.assertEqual((peer['status'], peer['mechanism']), ('hybrid', 'X25519MLKEM768'))
        self.assertIn("Checked with the controller's offer", peer['detail'])
        self.assertIn('negotiates TLSv1.3, X25519MLKEM768', peer['detail'])
        if not HAS_GROUP:
            self.assertRegex(peer['detail'], r'Last connection TLSv1\.3 \(', 'the connection named no group, so none is shown as its own')

    def test_the_check_goes_to_the_address_it_is_given_and_sends_the_name(self):
        port = self.serve('-groups', 'X25519MLKEM768')
        with mock.patch.object(tlspeers.subprocess, 'run', wraps=subprocess.run) as run:
            got = tlspeers.probe(f'peer.invalid:{port}', connect=f'127.0.0.1:{port}')
        self.assertEqual(got[:2], (True, 'X25519MLKEM768'), 'openssl connected to the checked address, not to the name')
        argv = run.call_args_list[0].args[0]
        self.assertEqual(argv[argv.index('-connect') + 1], f'127.0.0.1:{port}')
        self.assertEqual(argv[argv.index('-servername') + 1], 'peer.invalid')
        self.assertEqual(argv[argv.index('-groups') + 1], tlspeers.CLIENT_GROUPS)
        self.assertNotIn('-tls1_3', argv)
        self.assertEqual(tlspeers.probe('x:1', connect='-oops:1'), (None, None, 'not a host:port'))


class ConnectionWins(Served):
    """Where a connection said what it took (its group, Python 3.15; or TLS 1.2), the check does not change it."""

    def test_a_check_never_overrides_the_group_a_connection_named(self):
        hybrid = self.serve('-groups', 'X25519MLKEM768/X25519')
        classical = self.serve('-groups', 'X25519/X25519MLKEM768')
        for peer, port, named, want in (('api:1', hybrid, 'X25519', 0), ('api:2', classical, 'X25519MLKEM768', 1)):
            tlspeers.observe('api-connection', peer, peer, f'127.0.0.1:{port}', Sock('TLSv1.3', named))
            tlspeers.flush(self.conn)
            tlspeers.check(self.conn, 'api-connection', peer, peer, f'127.0.0.1:{port}')
            row = self.peers()[peer]
            self.assertEqual((row['hybrid'], row['group']), (want, named), peer)
            self.assertNotEqual(row['checked_group'], named, 'the check is kept, as its own')
        tlspeers.observe('api-connection', 'api:3', 'api:3', f'127.0.0.1:{hybrid}', Sock('TLSv1.2', None))
        tlspeers.flush(self.conn)
        tlspeers.check(self.conn, 'api-connection', 'api:3', 'api:3', f'127.0.0.1:{hybrid}')
        self.assertEqual(self.peers()['api:3']['hybrid'], 0, 'a TLS 1.2 connection carried no hybrid, whatever the check met')

    def test_a_connection_that_names_its_group_after_a_check_wins(self):
        port = self.serve('-groups', 'X25519MLKEM768/X25519')
        tlspeers.check(self.conn, 'api-connection', 'api:1', 'api:1', f'127.0.0.1:{port}')
        self.assertEqual(self.peers()['api:1']['hybrid'], 1)
        tlspeers.observe('api-connection', 'api:1', 'api:1', f'127.0.0.1:{port}', Sock('TLSv1.3', 'X25519'))
        tlspeers.flush(self.conn)
        row = self.peers()['api:1']
        self.assertEqual((row['hybrid'], row['group'], row['checked_group']), (0, 'X25519', 'X25519MLKEM768'))
        self.assertRegex(self.inv()['tls-peer:api:1']['detail'], r'Last connection TLSv1\.3, X25519 \(')


class WebhookTarget(Served):
    """A webhook's and the release check's endpoint is checked under the alerts' target rule: resolved once, refused for loopback,
    link-local, multicast and reserved addresses, and openssl sent to the checked address with the name for SNI. An API
    connection is an admin-configured platform host, often on the LAN or this machine, and is checked by its name."""

    def seen(self, peer, what, address):
        self.conn.execute("INSERT INTO tls_peers (peer, what, label, address, protocol, seen_at) VALUES (:p, :w, :a, :a, 'TLSv1.3', :t)",
                          {'p': peer, 'w': what, 'a': address, 't': int(time.time())})

    def test_a_webhook_whose_name_answers_loopback_is_not_probed_by_tick(self):
        port = self.serve('-groups', 'X25519MLKEM768')
        self.seen(f'webhook:localhost:{port}', 'webhook', f'localhost:{port}')
        self.seen('selfupdate', 'self-update', f'127.0.0.1:{port}')
        with mock.patch.object(tlspeers.subprocess, 'run', side_effect=AssertionError('openssl was run')):
            self.assertEqual(tlspeers.tick(self.db), 0)
        got = self.peers()
        for peer in (f'webhook:localhost:{port}', 'selfupdate'):
            self.assertIsNone(got[peer]['hybrid'])
            self.assertTrue(got[peer]['note'].startswith('not an allowed destination'), got[peer]['note'])
            self.assertIsNotNone(got[peer]['checked_at'], 'not asked again at every pass')
            row = self.inv()[f'tls-peer:{peer}']
            self.assertEqual((row['status'], row['mechanism']), ('needs-action', 'not checked'))
            self.assertIn('alerts refuse', row['action'])

    def test_an_allowed_name_is_checked_at_the_address_it_resolved_to(self):
        port = self.serve('-groups', 'X25519MLKEM768/X25519')
        with mock.patch.object(alerts, '_resolve', return_value=['127.0.0.1']) as resolve, \
                mock.patch.object(tlspeers.subprocess, 'run', wraps=subprocess.run) as run:
            got = tlspeers.check(self.conn, 'webhook', f'webhook:hooks.example:{port}', f'hooks.example:{port}', f'hooks.example:{port}')
        resolve.assert_called_once_with('hooks.example', port)
        self.assertEqual(got['hybrid'], True)
        argv = run.call_args.args[0]
        self.assertEqual((argv[argv.index('-connect') + 1], argv[argv.index('-servername') + 1]), (f'127.0.0.1:{port}', 'hooks.example'))

    def test_a_name_that_does_not_resolve_is_not_reachable_and_an_ipv6_answer_is_bracketed(self):
        with mock.patch.object(tlspeers.subprocess, 'run', side_effect=AssertionError('openssl was run')):
            got = tlspeers.check(self.conn, 'webhook', 'webhook:x.invalid:443', 'x.invalid:443', 'x.invalid:443')
        self.assertEqual((got['hybrid'], got['note']), (None, 'could not be reached (its name does not resolve)'))
        with mock.patch.object(alerts, '_resolve', return_value=['2001:db8::5']):
            self.assertEqual(tlspeers._checked_target('hooks.example:8443'), ('[2001:db8::5]:8443', None))
        self.assertEqual(tlspeers._checked_target('-x:1'), (None, 'not a host:port'))

    def test_an_api_connection_on_this_machine_is_still_checked(self):
        port = self.serve('-groups', 'X25519MLKEM768')
        got = tlspeers.check(self.conn, 'api-connection', 'api:5', 'local (pve)', f'127.0.0.1:{port}')
        self.assertEqual((got['hybrid'], got['group']), (True, 'X25519MLKEM768'))


class Upgrade(Db):
    """Migration 093 on rows the earlier, hybrid-only check wrote: the check's group leaves tls_group, its answer is asked again,
    and what a connection said by its protocol stays."""

    def test_old_check_rows_are_checked_again_and_a_connections_answer_stays(self):
        self.conn.execute("DELETE FROM schema_version WHERE version = 93")
        self.conn.execute('ALTER TABLE tls_peers DROP COLUMN checked_group')
        rows = [("api:1", 'TLSv1.3', 'X25519MLKEM768', 1, 'X25519MLKEM768'),      # the old check: hybrid, and its group as the connection's
                ("api:2", 'TLSv1.2', None, 0, 'it finishes no TLS 1.3 handshake with a hybrid group'),
                ("api:3", 'TLSv1.3', None, None, 'could not be reached'),
                ("api:4", 'TLSv1.3', 'X25519MLKEM768', 1, None)]                  # a connection that named its group (3.15)
        for peer, proto, group, hybrid, note in rows:
            self.conn.execute("INSERT INTO tls_peers (peer, what, label, address, protocol, tls_group, hybrid, seen_at, checked_at, note) "
                              "VALUES (:p, 'api-connection', :p, 'h:443', :pr, :g, :h, 5, 5, :n)",
                              {'p': peer, 'pr': proto, 'g': group, 'h': hybrid, 'n': note})
        self.assertEqual(self.db.migrate(self.conn), ['093_tls_checked_group.sql'])
        got = {p: (r['group'], r['hybrid'], r['checked_at'], r['checked_group']) for p, r in self.peers().items()}
        self.assertEqual(got, {'api:1': (None, None, None, None), 'api:2': (None, 0, None, None), 'api:3': (None, None, None, None),
                               'api:4': ('X25519MLKEM768', 1, 5, None)})


if __name__ == '__main__':
    unittest.main()
