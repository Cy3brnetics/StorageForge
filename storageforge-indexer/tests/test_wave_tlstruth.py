"""What the crypto inventory says about TLS is what was negotiated, or plainly not known (the tlstruth fix package).

- The controller's TLS clients: the check offers what the clients offer and keeps the group the server chose, apart from what a
  connection itself reported, which it never overrides (pm-netweb-2, pm-downgrade-1).
- A webhook's and the release check's endpoint is checked under the alerts' target rule (pm-netweb-5).
- The proxy row tells "nothing classical seen" from "cannot see" (pm-inventory-2).
- The tailscale sidecar never credits a tailnet session with its own group (pm-inventory-3, pm-upgrade-3).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import dbfactory
    import signin
    import test_tailscale_stack as tsstack
    import test_wave_pqnet as pqnet
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory, signin, test_tailscale_stack as tsstack, test_wave_pqnet as pqnet
from storageforge_index import alerts, apiconn, cli, cryptoinventory, pqtls, server, tlspeers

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

    def api(self, *ids):
        """The API connections peers api:<id> name: flush() writes an API connection's record only while the connection exists."""
        for i in ids:
            self.conn.execute("INSERT INTO platform_connections (conn_id, kind, name, base_url, token_id, secret_name, created_at) "
                              "VALUES (:i, 'pve', :n, :u, 'sf@pve!sf', :s, :t)",
                              {'i': i, 'n': f'pve{i}', 'u': f'https://192.0.2.{i}:8006', 's': f'platform-pve{i}', 't': int(time.time())})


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

    def serve(self, *flags, cert='cert.pem', key='key.pem') -> int:
        port = pqnet.free_port()
        p = subprocess.Popen(['openssl', 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(self.dir / cert), '-key', str(self.dir / key),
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
        self.api(int(peer.split(':')[1]))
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

    def test_a_certificate_that_names_a_hybrid_group_does_not_make_a_classical_server_hybrid(self):
        """openssl prints the server's certificate subject before what was negotiated, and no 'Negotiated TLS1.3 group' line at
        all for X25519: the parse reads openssl's own lines only, from the start of a line, so a subject cannot stand in for one."""
        forged = 'Negotiated TLS1.3 group: X25519MLKEM768'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
                        '-subj', f'/CN={forged}', '-keyout', str(self.dir / 'forged-key.pem'), '-out', str(self.dir / 'forged.pem')],
                       check=True, capture_output=True)
        port = self.serve('-groups', 'X25519', cert='forged.pem', key='forged-key.pem')
        got = tlspeers.check(self.conn, 'api-connection', 'api:6', 'pve6 (pve)', f'127.0.0.1:{port}')
        self.assertEqual((got['hybrid'], got['group']), (False, 'X25519'), got['note'])
        self.assertEqual(self.inv()['tls-peer:api:6']['status'], 'classical-no-pq')
        # and the same text anywhere but at the start of a line, as openssl prints a subject, an issuer or what the server sent
        out = (f'depth=0 CN={forged}\nCONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nPeer certificate: CN={forged}\\0AProtocol '
               f'version: TLSv1.3\nPeer Temp Key: X25519, 253 bits\nx Negotiated TLS1.3 group: X25519MLKEM768\n')
        self.assertEqual(tlspeers._negotiated(out), ('TLSv1.3', 'X25519'))
        self.assertEqual(tlspeers._negotiated('Peer certificate: CN=Protocol version: TLSv1.3\n'), (None, None))


class SecondHandshake(Db):
    """The note says a classical endpoint has no ML-KEM only when the hybrid-only handshake ran and the server refused it
    (pm-downgrade-1): skipped, timed out or cut off by the network, whether it could do better is not known."""
    TOOK = (0, 'CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nPeer Temp Key: X25519, 253 bits\n')

    def probe(self, second, timeout=tlspeers.PROBE_TIMEOUT):
        with mock.patch.object(tlspeers.shutil, 'which', return_value='/usr/bin/openssl'), \
                mock.patch.object(tlspeers, '_handshake', side_effect=[self.TOOK, second]) as hs:
            got = tlspeers.probe('slow.example:443', timeout=timeout)
        return got, hs.call_count

    def test_a_refused_hybrid_only_offer_says_it_has_no_ml_kem(self):
        (hybrid, group, note), _ = self.probe((1, 'error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure:'
                                                  'ssl/record/rec_layer_s3.c:921:SSL alert number 40\n'))
        self.assertEqual((hybrid, group), (False, 'X25519'))
        self.assertIn('it takes no hybrid group (its TLS has no ML-KEM)', note)

    def test_a_hybrid_only_check_that_did_not_finish_claims_nothing(self):
        for second in (subprocess.TimeoutExpired('openssl', 1), (1, 'connect:errno=104\n'), (1, '')):
            (hybrid, group, note), _ = self.probe(second)
            self.assertEqual((hybrid, group), (False, 'X25519'), second)
            self.assertNotIn('ML-KEM', note, second)
            self.assertIn('the hybrid-only check did not finish, so whether it could do better is not known', note, second)
        (hybrid, group, note), calls = self.probe(None, timeout=0.4)
        self.assertEqual((hybrid, calls), (False, 1), 'too little time left: not run')
        self.assertIn('whether it could do better is not known', note)


class ConnectionWins(Served):
    """Where a connection said what it took (its group, Python 3.15; or TLS 1.2), the check does not change it."""

    def test_a_check_never_overrides_the_group_a_connection_named(self):
        hybrid = self.serve('-groups', 'X25519MLKEM768/X25519')
        classical = self.serve('-groups', 'X25519/X25519MLKEM768')
        self.api(1, 2, 3)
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

    def test_a_tls12_connection_after_a_hybrid_check_names_what_it_took(self):
        """A connection that reported TLS 1.2 set the row classical: the row names that protocol and why, not the check's group."""
        port = self.serve('-groups', 'X25519MLKEM768')
        self.api(7)
        tlspeers.check(self.conn, 'api-connection', 'api:7', 'pve7 (pve)', f'127.0.0.1:{port}')
        tlspeers.observe('api-connection', 'api:7', 'pve7 (pve)', f'127.0.0.1:{port}', Sock('TLSv1.2', None))
        tlspeers.flush(self.conn)
        row = self.inv()['tls-peer:api:7']
        self.assertEqual((row['status'], row['mechanism']), ('classical-no-pq', 'TLSv1.2'))
        self.assertIn('TLSv1.2 carries no hybrid group', row['detail'])
        self.assertIn('negotiates TLSv1.3, X25519MLKEM768', row['detail'], 'the check is still shown, as the check')
        # and a classical group a connection named is the mechanism, whatever the check met
        tlspeers.observe('api-connection', 'api:7', 'pve7 (pve)', f'127.0.0.1:{port}', Sock('TLSv1.3', 'X25519'))
        tlspeers.flush(self.conn)
        self.assertEqual(self.inv()['tls-peer:api:7']['mechanism'], 'X25519')

    def test_a_tls13_connection_that_names_no_group_after_a_tls12_one_reads_the_check(self):
        """A hybrid check, then a TLS 1.2 connection (classical, its own answer), then a TLS 1.3 connection on a Python that does not
        name the group: the answer is the check's again, never the TLS 1.2 connection's, and the row never reads classical under
        the hybrid group the check met."""
        port = self.serve('-groups', 'X25519MLKEM768')
        self.api(8, 9)
        tlspeers.check(self.conn, 'api-connection', 'api:8', 'pve8 (pve)', f'127.0.0.1:{port}')
        self.assertEqual(self.inv()['tls-peer:api:8']['status'], 'hybrid')
        tlspeers.observe('api-connection', 'api:8', 'pve8 (pve)', f'127.0.0.1:{port}', Sock('TLSv1.2', None))
        tlspeers.flush(self.conn)
        self.assertEqual((self.inv()['tls-peer:api:8']['status'], self.inv()['tls-peer:api:8']['mechanism']), ('classical-no-pq', 'TLSv1.2'))
        tlspeers.observe('api-connection', 'api:8', 'pve8 (pve)', f'127.0.0.1:{port}', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        self.assertEqual(self.peers()['api:8']['hybrid'], 1, "the check's answer, the connection having said nothing")
        row = self.inv()['tls-peer:api:8']
        self.assertEqual((row['status'], row['mechanism']), ('hybrid', 'X25519MLKEM768'))
        self.assertRegex(row['detail'], r'Last connection TLSv1\.3 \(')
        self.assertNotIn('carries no hybrid group', row['detail'])
        self.assertIn('1 take a hybrid group, 0 do not', self.inv()['tls-clients']['detail'])
        # a classical check: the row is classical under the check's group, and the reason is the check's, not TLS 1.2's
        classical = self.serve('-groups', 'X25519')
        tlspeers.check(self.conn, 'api-connection', 'api:9', 'pve9 (pve)', f'127.0.0.1:{classical}')
        for sock in (Sock('TLSv1.2', None), Sock('TLSv1.3', None)):
            tlspeers.observe('api-connection', 'api:9', 'pve9 (pve)', f'127.0.0.1:{classical}', sock)
            tlspeers.flush(self.conn)
        row = self.inv()['tls-peer:api:9']
        self.assertEqual((row['status'], row['mechanism']), ('classical-no-pq', 'X25519'))
        self.assertNotIn('TLSv1.2 carries no hybrid group', row['detail'])

    def test_with_no_check_a_tls13_connection_that_names_no_group_is_not_known(self):
        """The same order without a check: once the TLS 1.3 connection supersedes the TLS 1.2 one, nothing says what it took."""
        self.api(10)
        tlspeers.observe('api-connection', 'api:10', 'pve10 (pve)', '192.0.2.10:8006', Sock('TLSv1.2', None))
        tlspeers.flush(self.conn)
        self.assertEqual(self.inv()['tls-peer:api:10']['status'], 'classical-no-pq')
        tlspeers.observe('api-connection', 'api:10', 'pve10 (pve)', '192.0.2.10:8006', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        self.assertIsNone(self.peers()['api:10']['hybrid'])
        row = self.inv()['tls-peer:api:10']
        self.assertEqual((row['status'], row['mechanism']), ('needs-action', 'not checked'))
        self.assertIn('is not known yet', row['detail'])
        summary = self.inv()['tls-clients']
        self.assertEqual(summary['status'], 'hybrid', 'nothing classical is known')
        self.assertIn('0 take a hybrid group, 0 do not, 1 not checked yet', summary['detail'])
        # a check that finished classical with no group named (TLS 1.2, RSA key transport) is still the check's classical answer
        self.assertEqual(tlspeers._check_answer(None, tlspeers._CHECKED + ': negotiates TLSv1.2 with no group named'), 0)
        self.assertIsNone(tlspeers._check_answer(None, 'could not be reached'))
        self.assertEqual(tlspeers._check_answer('SecP384r1MLKEM1024', 'could not be reached'), 1)

    def test_a_connection_that_names_its_group_after_a_check_wins(self):
        port = self.serve('-groups', 'X25519MLKEM768/X25519')
        self.api(1)
        tlspeers.check(self.conn, 'api-connection', 'api:1', 'api:1', f'127.0.0.1:{port}')
        self.assertEqual(self.peers()['api:1']['hybrid'], 1)
        tlspeers.observe('api-connection', 'api:1', 'api:1', f'127.0.0.1:{port}', Sock('TLSv1.3', 'X25519'))
        tlspeers.flush(self.conn)
        row = self.peers()['api:1']
        self.assertEqual((row['hybrid'], row['group'], row['checked_group']), (0, 'X25519', 'X25519MLKEM768'))
        self.assertRegex(self.inv()['tls-peer:api:1']['detail'], r'Last connection TLSv1\.3, X25519 \(')


class OneWriterAtATime(Db):
    """flush() (a web request's, on every inventory read) and check() (the security loop's) each read a peer's row, work hybrid out
    from it and write it back: each does so in one transaction, so neither puts back an answer the other has just replaced, and
    the probe itself holds nothing."""
    HYBRID = (True, 'X25519MLKEM768', tlspeers._CHECKED + ': negotiates TLSv1.3, X25519MLKEM768')
    CLASSICAL = (False, 'X25519', tlspeers._CHECKED + ': negotiates TLSv1.3, X25519; it takes no hybrid group (its TLS has no ML-KEM)')

    def other(self):
        c = self.db.connect()
        self.addCleanup(c.close)
        return c

    def test_a_check_that_finishes_between_flushs_read_and_its_write_is_never_written_over(self):
        peer, addr, label = 'api:21', '192.0.2.21:8006', 'pve21 (pve)'
        self.api(21)
        with mock.patch.object(tlspeers, 'probe', return_value=self.HYBRID):
            tlspeers.check(self.conn, 'api-connection', peer, label, addr)
        self.assertEqual(self.peers()[peer]['hybrid'], 1)
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))     # names no group: flush reads the check's answer
        other, real, main, state = self.other(), tlspeers._upsert, threading.get_ident(), {}

        def check_now():
            try:
                state['got'] = tlspeers.check(other, 'api-connection', peer, label, addr)
            except Exception as exc:        # noqa: BLE001 - asserted below
                state['error'] = exc

        def between_read_and_write(conn, *a, **kw):
            if threading.get_ident() == main and 'thread' not in state:
                state['thread'] = threading.Thread(target=check_now, daemon=True)
                state['thread'].start()
                # code that lets the check in commits its new answer here; with the row held, the check waits for flush, so this
                # wait is bounded and flush then goes on
                state['thread'].join(timeout=1.5)
            return real(conn, *a, **kw)

        with mock.patch.object(tlspeers, 'probe', return_value=self.CLASSICAL), mock.patch.object(tlspeers, '_upsert', between_read_and_write):
            tlspeers.flush(self.conn)
            state['thread'].join(timeout=60)
        self.assertFalse(state['thread'].is_alive(), 'the check finished once flush had')
        self.assertNotIn('error', state)
        row = self.peers()[peer]
        self.assertEqual((row['hybrid'], row['checked_group'], row['protocol']), (0, 'X25519', 'TLSv1.3'), "the check's new answer")
        inv = self.inv()['tls-peer:' + peer]
        self.assertEqual((inv['status'], inv['mechanism']), ('classical-no-pq', 'X25519'))
        self.assertNotIn('takes a hybrid key exchange', inv['detail'])

    def test_two_first_writes_of_a_new_peer_at_once_leave_one_row(self):
        peer, addr, label = 'api:22', '192.0.2.22:8006', 'pve22 (pve)'
        self.api(22)
        conns, gate, errors = (self.other(), self.other()), threading.Barrier(2, timeout=1.5), []
        for c in conns:
            def first_insert_together(sql, params=None, real=c.execute, done=[]):   # noqa: B006 - one list per connection
                if not done and sql.lstrip().startswith('INSERT INTO tls_peers'):
                    done.append(1)
                    # both writers have read and found no row, then insert at once; a writer that waits for the other's
                    # transaction instead never arrives, and the first goes on when the wait runs out
                    with contextlib.suppress(threading.BrokenBarrierError):
                        gate.wait()
                return real(sql, params)
            c.execute = first_insert_together
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))

        def run(fn, *a):
            try:
                fn(*a)
            except Exception as exc:        # noqa: BLE001 - asserted below
                errors.append(exc)

        with mock.patch.object(tlspeers, 'probe', return_value=self.HYBRID):
            threads = [threading.Thread(target=run, args=(tlspeers.flush, conns[0]), daemon=True),
                       threading.Thread(target=run, args=(tlspeers.check, conns[1], 'api-connection', peer, label, addr), daemon=True)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=60)
        self.assertEqual(errors, [])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM tls_peers WHERE peer = :p', {'p': peer}), 1)
        row = self.peers()[peer]
        # in either order: the connection named no group, so the answer is the check's
        self.assertEqual((row['hybrid'], row['checked_group'], row['protocol']), (1, 'X25519MLKEM768', 'TLSv1.3'))

    def flush_stalled_after_its_snapshot(self):
        """A web request's flush that has taken its snapshot of what observe() held, then stalls before its transaction (descheduled,
        or waiting on SQLite's write lock, whose waiters are not served in order). Returns the event that lets it go on, its thread
        and the errors it met."""
        x, go, entered, errors = self.other(), threading.Event(), threading.Event(), []
        real = x.tx

        def stalled():
            entered.set()
            go.wait(5)
            return real()
        x.tx = stalled

        def run():
            try:
                tlspeers.flush(x)
            except Exception as exc:        # noqa: BLE001 - asserted by the caller
                errors.append(exc)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.assertTrue(entered.wait(5), 'the stalled flush took its snapshot')
        return go, t, errors

    def test_an_older_connection_flushed_after_a_later_one_is_never_written_over_it(self):
        peer, addr, label = 'api:31', '192.0.2.31:8006', 'pve31 (pve)'
        self.api(31)
        with mock.patch.object(tlspeers, 'probe', return_value=self.HYBRID):
            tlspeers.check(self.conn, 'api-connection', peer, label, addr)
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.2', None))     # an hour ago: TLS 1.2, classical by its own word
        tlspeers._seen[peer]['at'] -= 3600
        go, t, errors = self.flush_stalled_after_its_snapshot()
        # a later connection names no group, so its answer is the check's; another request flushes it first
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))
        tlspeers.flush(self.other())
        go.set()
        t.join(10)
        self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        row = self.peers()[peer]
        self.assertEqual((row['protocol'], row['hybrid'], row['checked_group']), ('TLSv1.3', 1, 'X25519MLKEM768'), 'the later connection stays')
        inv = self.inv()['tls-peer:' + peer]
        self.assertEqual((inv['status'], inv['mechanism']), ('hybrid', 'X25519MLKEM768'))
        self.assertNotIn('TLSv1.2', inv['detail'])
        # two connections in the same second are told apart by nothing else: the one flushed last is kept
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.2', None))
        tlspeers._seen[peer]['at'] = row['seen_at']
        tlspeers.flush(self.conn)
        self.assertEqual({k: self.peers()[peer][k] for k in ('protocol', 'hybrid')}, {'protocol': 'TLSv1.2', 'hybrid': 0})

    def test_an_older_connection_of_the_release_checks_old_address_does_not_move_it_back(self):
        """The release check moved to new.example and the new address was checked: a connection to old.example from before the move,
        flushed last, neither moves the row back nor drops the new address's check, so the next pass does not check a host no
        longer in use."""
        tlspeers.observe('self-update', 'selfupdate', 'release check (old.example)', 'old.example:443', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        tlspeers.observe('self-update', 'selfupdate', 'release check (old.example)', 'old.example:443', Sock('TLSv1.3', None))
        tlspeers._seen['selfupdate']['at'] -= 3600
        go, t, errors = self.flush_stalled_after_its_snapshot()
        tlspeers.observe('self-update', 'selfupdate', 'release check (new.example)', 'new.example:443', Sock('TLSv1.3', None))
        tlspeers.flush(self.other())
        with mock.patch.object(alerts, '_resolve', return_value=['192.0.2.2']), mock.patch.object(tlspeers, 'probe', return_value=self.HYBRID):
            tlspeers.check(self.conn, 'self-update', 'selfupdate', 'release check (new.example)', 'new.example:443')
        go.set()
        t.join(10)
        self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        row = self.peers()['selfupdate']
        self.assertEqual((row['address'], row['label'], row['hybrid'], row['checked_group']),
                         ('new.example:443', 'release check (new.example)', 1, 'X25519MLKEM768'))
        self.assertIsNotNone(row['checked_at'], "the new address's check is not dropped")
        inv = self.inv()['tls-peer:selfupdate']
        self.assertEqual(inv['status'], 'hybrid')
        self.assertNotIn('old.example', inv['detail'])

    def test_a_record_made_while_the_clock_ran_ahead_does_not_hold_back_the_next_connection(self):
        """The clock ran hours ahead (an RTC kept in local time read as UTC, a resumed VM) when a TLS 1.2 connection was recorded,
        then NTP stepped it back: its seen_at is in the future, later than nothing, so the next connection, which names its hybrid
        group, is written, and the row is that connection's own answer."""
        peer, addr, label = 'api:61', '192.0.2.61:8006', 'pve61 (pve)'
        self.api(61)
        real = time.time
        with mock.patch.object(tlspeers.time, 'time', lambda: real() + 10 * 3600):
            tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.2', None))
            tlspeers.flush(self.conn)
        self.assertEqual(self.peers()[peer]['protocol'], 'TLSv1.2')
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', 'X25519MLKEM768'))
        tlspeers.flush(self.conn)
        row = self.peers()[peer]
        self.assertEqual((row['protocol'], row['group'], row['hybrid']), ('TLSv1.3', 'X25519MLKEM768', 1), 'the later connection is written')
        self.assertLessEqual(row['seen_at'], int(real()))
        inv = self.inv()['tls-peer:' + peer]
        self.assertEqual((inv['status'], inv['mechanism']), ('hybrid', 'X25519MLKEM768'))
        # and from then on an older record landing late is skipped again, the kept seen_at being in the past
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.2', None))
        tlspeers._seen[peer]['at'] = row['seen_at'] - 60
        tlspeers.flush(self.conn)
        self.assertEqual(self.peers()[peer]['protocol'], 'TLSv1.3')


class NothingComesBack(Db):
    """A check never creates, or keeps, the row of an endpoint that has gone while it was probed: an API connection removed (on
    save, on read, or from the security loop's pass), or a row the security loop read and that was dropped meanwhile."""
    CLASSICAL = OneWriterAtATime.CLASSICAL

    def other(self):
        c = self.db.connect()
        self.addCleanup(c.close)
        return c

    def connection(self, n):
        """A platform connection as apiconn.add leaves it: (row, its peer, label, address)."""
        name = f'pve{n}'
        self.conn.execute("INSERT INTO platform_connections (kind, name, base_url, token_id, secret_name, created_at) "
                          "VALUES ('pve', :n, :u, 'sf@pve!sf', :s, :t)",
                          {'n': name, 'u': f'https://192.0.2.{n}:8006', 's': f'platform-{name}', 't': int(time.time())})
        row = apiconn.by_name(self.conn, name)
        return row, apiconn.tls_peer(row), f'{name} (pve)', f'192.0.2.{n}:8006'

    def assert_gone(self, *peers):
        for peer in peers:
            self.assertNotIn(peer, self.peers())
            self.assertNotIn('tls-peer:' + peer, self.inv())
        self.assertIn('0 in use', self.inv()['tls-clients']['detail'])

    def test_an_api_connection_removed_while_it_is_checked_does_not_come_back(self):
        row, used, label, addr = self.connection(41)
        tlspeers.observe('api-connection', used, label, addr, Sock('TLSv1.3', None))    # read before: it has a row
        tlspeers.flush(self.conn)
        saved = self.connection(42)[0]                                           # just saved: no row yet
        other = self.other()
        for r in (row, saved):
            def removed_meanwhile(*a, r=r, **kw):
                apiconn.remove(other, r['conn_id'])
                return self.CLASSICAL
            with mock.patch.object(tlspeers, 'probe', side_effect=removed_meanwhile):
                got = apiconn.check_tls(self.conn, r)
            self.assertIsNone(got['hybrid'])
            self.assertIn('no longer exists', got['note'])
        self.assert_gone(used, apiconn.tls_peer(saved))

    def test_a_removal_still_running_when_the_check_keeps_its_answer_wins(self):
        """remove() has deleted the connection and forgotten its peer but not committed when the check's answer is kept: the check
        waits for it (on PostgreSQL the connection's row is read FOR UPDATE, before the peer's, the order remove() takes them in),
        then finds the connection gone. Nothing waits on the other in a cycle."""
        row, peer, label, addr = self.connection(43)
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        other, held, state, real = self.other(), threading.Event(), {}, tlspeers.forget

        def forget_then_hold(conn, p):
            real(conn, p)
            if conn is other:
                held.set()
                time.sleep(1)       # remove()'s transaction stays open while the check keeps its answer, then commits

        def remove():
            try:
                apiconn.remove(other, row['conn_id'])
            except Exception as exc:        # noqa: BLE001 - asserted below
                state['error'] = exc

        def removed_meanwhile(*a, **kw):
            state['thread'] = threading.Thread(target=remove, daemon=True)
            state['thread'].start()
            self.assertTrue(held.wait(5), "remove()'s transaction is open")
            return self.CLASSICAL

        with mock.patch.object(tlspeers, 'forget', forget_then_hold), mock.patch.object(tlspeers, 'probe', side_effect=removed_meanwhile):
            got = apiconn.check_tls(self.conn, row)
            state['thread'].join(30)
        self.assertFalse(state['thread'].is_alive())
        self.assertNotIn('error', state)
        self.assertIsNone(got['hybrid'])
        self.assertIsNone(apiconn.get(self.conn, row['conn_id']))
        self.assert_gone(peer)

    def test_a_connection_recorded_after_its_removal_is_not_written_back(self):
        """A read of the connection is still running when it is removed: a handshake of its next HTTPS request is recorded after
        remove() forgot the peer. The next flush (an inventory read, or the security loop's) writes nothing, so the security loop
        does not check it either, and nothing lists the removed connection as an endpoint in use."""
        row, peer, label, addr = self.connection(45)
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        apiconn.remove(self.other(), row['conn_id'])
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))
        self.assert_gone(peer)                      # the inventory read flushes
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))
        with mock.patch.object(tlspeers, 'probe', return_value=self.CLASSICAL) as probe:
            self.assertEqual(tlspeers.tick(self.db), 0)
        probe.assert_not_called()
        self.assert_gone(peer)

    def test_a_flush_whose_snapshot_was_taken_before_the_removal_writes_nothing(self):
        """A flush took its snapshot, holding the connection's record, then stalled; the connection was removed meanwhile. Its
        write, once it goes on, finds the connection gone (on PostgreSQL waiting for a removal under way, then finding it)."""
        row, peer, label, addr = self.connection(46)
        kept, kept_peer, kept_label, kept_addr = self.connection(47)
        tlspeers.observe('api-connection', peer, label, addr, Sock('TLSv1.3', None))
        tlspeers.observe('api-connection', kept_peer, kept_label, kept_addr, Sock('TLSv1.2', None))
        go, t, errors = OneWriterAtATime.flush_stalled_after_its_snapshot(self)
        apiconn.remove(self.other(), row['conn_id'])
        go.set()
        t.join(10)
        self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertNotIn(peer, self.peers())
        self.assertNotIn('tls-peer:' + peer, self.inv())
        self.assertEqual(self.peers()[kept_peer]['protocol'], 'TLSv1.2', 'a connection that still exists is written')
        self.assertIn('1 in use', self.inv()['tls-clients']['detail'])

    def test_the_security_loops_check_of_a_row_dropped_meanwhile_keeps_nothing(self):
        """tick read the rows it checks from the table: a webhook's row dropped while it was probed, and an API connection removed
        then, are not put back by the answer."""
        row, api, label, addr = self.connection(44)
        tlspeers.observe('api-connection', api, label, addr, Sock('TLSv1.3', None))
        tlspeers.observe('webhook', 'webhook:ntfy.example:443', 'ntfy.example:443', 'ntfy.example:443', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        other, probed = self.other(), []

        def gone_meanwhile(address, **kw):
            probed.append(address)
            if address == addr:
                apiconn.remove(other, row['conn_id'])
            else:
                with other.tx():
                    other.execute("DELETE FROM tls_peers WHERE peer = 'webhook:ntfy.example:443'")
            return self.CLASSICAL

        with mock.patch.object(alerts, '_resolve', return_value=['192.0.2.9']), mock.patch.object(tlspeers, 'probe', side_effect=gone_meanwhile):
            self.assertEqual(tlspeers.tick(self.db), 0)
        self.assertEqual(sorted(probed), sorted([addr, 'ntfy.example:443']))
        self.assert_gone(api, 'webhook:ntfy.example:443')


class Documented(unittest.TestCase):
    """docs/security.md says what tlspeers does when a connection's record, a check and a move meet."""

    def test_the_two_writers_and_the_move_read_as_they_happen(self):
        doc = (Path(__file__).resolve().parent.parent.parent / 'docs' / 'security.md').read_text()
        # one of the two is kept first, from the row as it was; only the later one is worked out from what the earlier wrote
        self.assertIn('kept one after the other, the later one worked out from what the earlier one wrote', doc)
        self.assertNotIn('each worked out from what the other wrote', doc)
        self.assertIn("the old address's check is dropped (and a check of the old address still running then is not kept)", doc)
        self.assertIn("A connection's record older than the one the row already keeps", doc)
        self.assertIn('so a removed connection never comes back as an endpoint in use', doc)
        self.assertIn('neither does the record of a connection to a removed API connection (a read still running when it was removed', doc)
        self.assertIn('a kept record dated in the future (made while the clock ran ahead, before NTP stepped it back) is later than none', doc)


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

    def test_a_webhook_checked_before_whose_name_now_answers_loopback_needs_its_url_checked(self):
        """The finding's own case: checked while its name answered a public address, refused once it answers loopback. The row
        says so, and what to do, whatever the earlier check met."""
        refuse = ValueError('hooks.example (127.0.0.1) is not an allowed alert destination (loopback, link-local or multicast)')
        for groups, peer_port in (('X25519MLKEM768', 'hybrid'), ('X25519', 'classical')):
            port = self.serve('-groups', groups)
            peer = f'webhook:{peer_port}.example:{port}'
            self.seen(peer, 'webhook', f'{peer_port}.example:{port}')
            with mock.patch.object(alerts, '_resolve', return_value=['127.0.0.1']):
                self.assertIsNotNone(tlspeers.check(self.conn, 'webhook', peer, peer, f'{peer_port}.example:{port}')['hybrid'])
            with mock.patch.object(alerts, '_resolve', side_effect=refuse), \
                    mock.patch.object(tlspeers.subprocess, 'run', side_effect=AssertionError('openssl was run')):
                tlspeers.check(self.conn, 'webhook', peer, peer, f'{peer_port}.example:{port}')
            got = self.peers()[peer]
            self.assertEqual((got['hybrid'], got['checked_group']), (None, None), 'the earlier check is not kept as the answer')
            row = self.inv()[f'tls-peer:{peer}']
            self.assertEqual((row['status'], row['mechanism']), ('needs-action', 'not checked'), peer_port)
            self.assertIn('not an allowed destination', row['detail'])
            self.assertIn("alert channel's URL", row['action'])
        self.assertIn('0 take a hybrid group, 0 do not, 2 not checked yet', self.inv()['tls-clients']['detail'])
        # a connection's own report is kept, and the row still says the name is refused now
        peer = 'webhook:named.example:443'
        tlspeers.observe('webhook', peer, peer, 'named.example:443', Sock('TLSv1.3', 'X25519MLKEM768'))
        tlspeers.flush(self.conn)
        with mock.patch.object(alerts, '_resolve', side_effect=refuse):
            tlspeers.check(self.conn, 'webhook', peer, peer, 'named.example:443')
        self.assertEqual(self.peers()[peer]['hybrid'], 1)
        row = self.inv()[f'tls-peer:{peer}']
        self.assertEqual(row['status'], 'needs-action')
        self.assertRegex(row['detail'], r'Last connection TLSv1\.3, X25519MLKEM768 \(')

    def test_the_refusal_drops_the_earlier_check_even_while_a_connection_has_said_what_it_took(self):
        """A hybrid check, a TLS 1.2 connection (its own answer), the alerts' refusal, then a TLS 1.3 connection that names no group
        and a check that cannot resolve the name: the refused check's group never comes back as the endpoint's answer."""
        refuse = ValueError('hooks.example (127.0.0.1) is not an allowed alert destination (loopback, link-local or multicast)')
        port = self.serve('-groups', 'X25519MLKEM768')
        peer, address = f'webhook:hooks.example:{port}', f'hooks.example:{port}'
        self.seen(peer, 'webhook', address)
        with mock.patch.object(alerts, '_resolve', return_value=['127.0.0.1']):
            self.assertIs(tlspeers.check(self.conn, 'webhook', peer, address, address)['hybrid'], True)
        tlspeers.observe('webhook', peer, address, address, Sock('TLSv1.2', None))
        tlspeers.flush(self.conn)
        with mock.patch.object(alerts, '_resolve', side_effect=refuse):
            tlspeers.check(self.conn, 'webhook', peer, address, address)
        stored = self.peers()[peer]
        self.assertEqual((stored['hybrid'], stored['checked_group']), (0, None), "the connection's own answer stays, the check's goes")
        tlspeers.observe('webhook', peer, address, address, Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        self.assertIsNone(self.peers()[peer]['hybrid'])
        with mock.patch.object(alerts, '_resolve', side_effect=ValueError('cannot resolve hooks.example')), \
                mock.patch.object(tlspeers.subprocess, 'run', side_effect=AssertionError('openssl was run')):
            tlspeers.check(self.conn, 'webhook', peer, address, address)
        self.assertIsNone(self.peers()[peer]['hybrid'])
        row = self.inv()[f'tls-peer:{peer}']
        self.assertEqual((row['status'], row['mechanism']), ('needs-action', 'not checked'))
        self.assertIn('is not known yet', row['detail'])
        self.assertNotIn('X25519MLKEM768', row['detail'])
        self.assertIn('0 take a hybrid group, 0 do not, 1 not checked yet', self.inv()['tls-clients']['detail'])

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
        with mock.patch.object(alerts, '_resolve', return_value=['2001:db8::5', '192.0.2.7']):
            self.assertEqual(tlspeers._checked_target('hooks.example:8443'), (['[2001:db8::5]:8443', '192.0.2.7:8443'], None))
        self.assertEqual(tlspeers._checked_target('-x:1'), (None, 'not a host:port'))

    def test_a_name_that_does_not_resolve_for_a_while_keeps_the_last_answer(self):
        """A passing DNS failure forgets nothing: a webhook checked classical stays classical, named, and the summary does not turn
        hybrid; the next check that reaches it answers again."""
        port = self.serve('-groups', 'X25519')
        peer, address = f'webhook:hooks.example:{port}', f'hooks.example:{port}'
        self.seen(peer, 'webhook', address)
        with mock.patch.object(alerts, '_resolve', return_value=['127.0.0.1']):
            self.assertIs(tlspeers.check(self.conn, 'webhook', peer, address, address)['hybrid'], False)
        self.assertEqual(self.inv()['tls-clients']['status'], 'classical-no-pq')
        for resolved in (mock.patch.object(alerts, '_resolve', side_effect=ValueError('cannot resolve hooks.example')),
                         mock.patch.object(alerts, '_resolve', return_value=[])):
            with resolved, mock.patch.object(tlspeers.subprocess, 'run', side_effect=AssertionError('openssl was run')):
                got = tlspeers.check(self.conn, 'webhook', peer, address, address)
            self.assertEqual((got['hybrid'], got['note']), (None, 'could not be reached (its name does not resolve)'))
            stored = self.peers()[peer]
            self.assertEqual((stored['hybrid'], stored['checked_group']), (0, 'X25519'), 'the last answer is kept')
            row = self.inv()[f'tls-peer:{peer}']
            self.assertEqual((row['status'], row['mechanism']), ('classical-no-pq', 'X25519'))
            self.assertIn('The last check: could not be reached (its name does not resolve).', row['detail'])
            # the row says the answer it shows is the earlier check's, and what that check met, never the connections'
            self.assertTrue(row['detail'].startswith(f"An earlier check with the controller's offer met X25519 at {address}, and that answer stands"), row['detail'])
            self.assertRegex(row['detail'], r'The one before it \(\d{4}-\d\d-\d\d\) was checked with the controller.s offer .*: negotiates TLSv1\.3, X25519;')
            self.assertNotIn("connections to", row['detail'])
            summary = self.inv()['tls-clients']
            self.assertEqual(summary['status'], 'classical-no-pq')
            self.assertIn('0 take a hybrid group, 1 do not, 0 not checked yet', summary['detail'])
        # once it is reached again, the new answer is the row's, with nothing earlier
        with mock.patch.object(alerts, '_resolve', return_value=['127.0.0.1']):
            tlspeers.check(self.conn, 'webhook', peer, address, address)
        row = self.inv()[f'tls-peer:{peer}']
        self.assertNotIn('earlier check', row['detail'])
        self.assertNotIn('The one before it', row['detail'])

    def test_a_kept_answer_stays_named_through_failed_checks_and_a_connection_that_names_no_group(self):
        """A hybrid check, then a server that finishes no handshake, twice, then a TLS 1.3 connection that names no group: the row is
        still the earlier check's answer, said to be that check's, and a finished classical check with no group named is kept the same way."""
        C = tlspeers._CHECKED
        failed = (None, None, "it finishes no TLS handshake with the controller's offer (TLS 1.2 or 1.3, with one of its groups), "
                              "so the controller's connections to it fail too")
        for peer, first, mech, status in (('api:1', (True, 'X25519MLKEM768', C + ': negotiates TLSv1.3, X25519MLKEM768'), 'X25519MLKEM768', 'hybrid'),
                                          ('api:2', (False, None, C + ': negotiates TLSv1.2 with no group named; TLSv1.2 carries no hybrid group'),
                                           'classical', 'classical-no-pq')):
            self.api(int(peer[4:]))
            with mock.patch.object(tlspeers, 'probe', return_value=first):
                tlspeers.check(self.conn, 'api-connection', peer, peer, '192.0.2.1:8006')
            for _ in range(2):
                with mock.patch.object(tlspeers, 'probe', return_value=failed):
                    self.assertIsNone(tlspeers.check(self.conn, 'api-connection', peer, peer, '192.0.2.1:8006')['hybrid'])
            tlspeers.observe('api-connection', peer, peer, '192.0.2.1:8006', Sock('TLSv1.3', None))
            tlspeers.flush(self.conn)
            self.assertEqual(self.peers()[peer]['hybrid'], 1 if first[0] else 0, peer)
            row = self.inv()[f'tls-peer:{peer}']
            self.assertEqual((row['status'], row['mechanism']), (status, mech), peer)
            self.assertIn('An earlier check with the controller\'s offer met', row['detail'])
            self.assertEqual(row['detail'].count('The one before it'), 1, row['detail'])
            self.assertIn(first[2], row['detail'])
            self.assertIn('The last check: it finishes no TLS handshake', row['detail'])

    def test_the_release_check_moved_to_another_host_is_not_known_until_checked(self):
        """The release check is one endpoint whatever STORAGEFORGE_UPDATE_URL names: once its connections go to another host, the
        old host's check is not the new one's answer, and the new host is checked on the security loop's next pass."""
        old = (True, 'X25519MLKEM768', tlspeers._CHECKED + ': negotiates TLSv1.3, X25519MLKEM768')
        tlspeers.observe('self-update', 'selfupdate', 'release check (old.example)', 'old.example:443', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        with mock.patch.object(alerts, '_resolve', return_value=['192.0.2.1']), mock.patch.object(tlspeers, 'probe', return_value=old):
            tlspeers.check(self.conn, 'self-update', 'selfupdate', 'release check (old.example)', 'old.example:443')
        self.assertEqual(self.inv()['tls-peer:selfupdate']['status'], 'hybrid')
        tlspeers.observe('self-update', 'selfupdate', 'release check (new.example)', 'new.example:443', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        stored = self.peers()['selfupdate']
        self.assertEqual((stored['hybrid'], stored['checked_group'], stored['note'], stored['checked_at']), (None, None, None, None))
        row = self.inv()['tls-peer:selfupdate']
        self.assertEqual((row['status'], row['mechanism']), ('needs-action', 'not checked'))
        self.assertNotIn('X25519MLKEM768', row['detail'])
        self.assertIn('new.example:443', row['detail'])
        # the security loop checks the new address at once, and what it meets is the row's
        new = (False, 'X25519', tlspeers._CHECKED + ': negotiates TLSv1.3, X25519; it takes no hybrid group (its TLS has no ML-KEM)')
        with mock.patch.object(alerts, '_resolve', return_value=['192.0.2.2']), mock.patch.object(tlspeers, 'probe', return_value=new) as probed:
            tlspeers.tick(self.db)
        self.assertEqual(probed.call_args.args[0], 'new.example:443')
        self.assertEqual(self.inv()['tls-peer:selfupdate']['status'], 'classical-no-pq')
        # a connection to the same address keeps the check
        tlspeers.observe('self-update', 'selfupdate', 'release check (new.example)', 'new.example:443', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        self.assertEqual(self.peers()['selfupdate']['checked_group'], 'X25519')

    def test_the_release_check_moved_reads_what_the_new_connections_said(self):
        """The old address's check is dropped, so the row reads what the connections to the new one said: classical, by its
        protocol, for a TLS 1.2 connection, never the old check's hybrid nor "not checked"."""
        old = (True, 'X25519MLKEM768', tlspeers._CHECKED + ': negotiates TLSv1.3, X25519MLKEM768')
        with mock.patch.object(alerts, '_resolve', return_value=['192.0.2.1']), mock.patch.object(tlspeers, 'probe', return_value=old):
            tlspeers.check(self.conn, 'self-update', 'selfupdate', 'release check (old.example)', 'old.example:443')
        tlspeers.observe('self-update', 'selfupdate', 'release check (new.example)', 'new.example:443', Sock('TLSv1.2', None))
        tlspeers.flush(self.conn)
        stored = self.peers()['selfupdate']
        self.assertEqual((stored['hybrid'], stored['checked_group'], stored['checked_at']), (0, None, None))
        row = self.inv()['tls-peer:selfupdate']
        self.assertEqual((row['status'], row['mechanism']), ('classical-no-pq', 'TLSv1.2'))
        self.assertNotIn('X25519MLKEM768', row['detail'])

    def test_a_check_in_flight_when_the_release_check_moves_is_not_kept(self):
        """The security loop read the old address and is probing it when a web request's flush moves the row to the new one: what
        the old host said is not written back over the move, and the next pass checks the new address."""
        old = (True, 'X25519MLKEM768', tlspeers._CHECKED + ': negotiates TLSv1.3, X25519MLKEM768')
        new = (False, 'X25519', tlspeers._CHECKED + ': negotiates TLSv1.3, X25519; it takes no hybrid group (its TLS has no ML-KEM)')
        tlspeers.observe('self-update', 'selfupdate', 'release check (old.example)', 'old.example:443', Sock('TLSv1.3', None))
        tlspeers.flush(self.conn)
        seen = {}

        def moved_while_probing(address, **kw):
            # the probe takes up to 8 s and holds nothing: a web request's flush lands meanwhile
            tlspeers.observe('self-update', 'selfupdate', 'release check (new.example)', 'new.example:443', Sock('TLSv1.3', None))
            tlspeers.flush(self.conn)
            seen['mid'] = {k: self.peers()['selfupdate'][k] for k in ('address', 'hybrid', 'checked_at')}
            return old

        with mock.patch.object(alerts, '_resolve', return_value=['192.0.2.1']), \
                mock.patch.object(tlspeers, 'probe', side_effect=moved_while_probing) as probed:
            self.assertEqual(tlspeers.tick(self.db), 0, 'a check of an address no longer in use changes no answer')
        self.assertEqual(probed.call_args.args[0], 'old.example:443')
        self.assertEqual(seen['mid'], {'address': 'new.example:443', 'hybrid': None, 'checked_at': None})
        stored = self.peers()['selfupdate']
        self.assertEqual((stored['address'], stored['label'], stored['hybrid'], stored['checked_group'], stored['checked_at']),
                         ('new.example:443', 'release check (new.example)', None, None, None))
        row = self.inv()['tls-peer:selfupdate']
        self.assertEqual((row['status'], row['mechanism']), ('needs-action', 'not checked'))
        self.assertNotIn('old.example', row['detail'])
        self.assertNotIn('X25519MLKEM768', row['detail'])
        self.assertIn('0 take a hybrid group, 0 do not, 1 not checked yet', self.inv()['tls-clients']['detail'])
        # the next pass checks the new address, and what it meets is the row's
        with mock.patch.object(alerts, '_resolve', return_value=['192.0.2.2']), mock.patch.object(tlspeers, 'probe', return_value=new) as probed:
            tlspeers.tick(self.db)
        self.assertEqual(probed.call_args.args[0], 'new.example:443')
        stored = self.peers()['selfupdate']
        self.assertEqual((stored['address'], stored['hybrid'], stored['checked_group']), ('new.example:443', 0, 'X25519'))
        self.assertEqual(self.inv()['tls-peer:selfupdate']['status'], 'classical-no-pq')

    def test_an_empty_list_of_checked_addresses_is_nothing_checked(self):
        """Only None means "no list": an empty one never sends openssl the bare name, which it would resolve unchecked."""
        with mock.patch.object(alerts, '_resolve', return_value=[]):
            self.assertEqual(tlspeers._checked_target('hooks.example:443'), (None, 'could not be reached (its name does not resolve)'))
        with mock.patch.object(tlspeers.subprocess, 'run', side_effect=AssertionError('openssl was run')):
            self.assertEqual(tlspeers.probe('hooks.example:443', connect=[]), (None, None, 'could not be reached (no address to connect to)'))
            self.assertEqual(tlspeers.probe('-x:443', connect=[])[2], 'not a host:port')

    def test_each_checked_address_is_tried_in_turn_as_the_alerts_connect(self):
        """A dual-stack name whose first answer the controller cannot reach is checked at the next, as alerts._connect reaches it;
        one that takes the connection and never answers costs only its share of the bound."""
        port = self.serve('-groups', 'X25519MLKEM768')
        # 127.0.0.2 refuses: the server listens on 127.0.0.1 alone
        with mock.patch.object(alerts, '_resolve', return_value=['127.0.0.2', '127.0.0.1']):
            got = tlspeers.check(self.conn, 'webhook', f'webhook:hooks.example:{port}', f'hooks.example:{port}', f'hooks.example:{port}')
        self.assertEqual((got['hybrid'], got['group']), (True, 'X25519MLKEM768'), got['note'])
        silent = socket.socket()
        self.addCleanup(silent.close)
        silent.bind(('127.0.0.3', 0))
        silent.listen(4)                # takes the connection, never answers the hello
        started = time.monotonic()
        got = tlspeers.probe(f'hooks.example:{port}', timeout=4, connect=[f'127.0.0.3:{silent.getsockname()[1]}', f'127.0.0.1:{port}'])
        self.assertEqual(got[:2], (True, 'X25519MLKEM768'), got[2])
        self.assertLess(time.monotonic() - started, 4 + 1)
        with mock.patch.object(alerts, '_resolve', return_value=['127.0.0.2', '127.0.0.4']):
            got = tlspeers.check(self.conn, 'webhook', 'webhook:down.example:1', 'down.example:1', f'down.example:{port}')
        self.assertEqual((got['hybrid'], got['note']), (None, 'could not be reached'))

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


TRUSTED_ENV = {'STORAGEFORGE_PROXY_TLS_HEADERS': '1', 'STORAGEFORGE_PROXY_HOST': 'proxy', 'STORAGEFORGE_PROXY_HOPS': '1'}


def proxy_env(**values):
    """The three settings, the others cleared: a patch of the environment."""
    env = {k: v for k, v in os.environ.items() if k not in TRUSTED_ENV}
    env.update({k: v for k, v in values.items() if v is not None})
    return mock.patch.dict(os.environ, env, clear=True)


class ProxyRow(Db):
    """The proxy row tells "nothing classical seen" from "cannot see" (pm-inventory-2)."""

    def proxy(self):
        return {r['id']: r for r in cryptoinventory._tls(self.conn, None)}['tls-proxy']

    def test_the_condition_is_the_one_the_web_path_applies(self):
        for env, want in ((TRUSTED_ENV, True), ({**TRUSTED_ENV, 'STORAGEFORGE_PROXY_TLS_HEADERS': '0'}, False),
                          ({**TRUSTED_ENV, 'STORAGEFORGE_PROXY_HOST': None}, False), ({**TRUSTED_ENV, 'STORAGEFORGE_PROXY_HOPS': '2'}, False),
                          ({**TRUSTED_ENV, 'STORAGEFORGE_PROXY_HOPS': 'x'}, False), ({**TRUSTED_ENV, 'STORAGEFORGE_PROXY_TLS_HEADERS': 'yes'}, True), ({}, False)):
            with proxy_env(**env):
                self.assertIs(pqtls.headers_trusted(), want, env)
        hop = server._FromProxy(lambda e, s: [], 1, '', True)
        self.assertFalse(hop.trusted, 'no proxy named: never')
        self.assertFalse(server._FromProxy(lambda e, s: [], 2, '127.0.0.2', True).trusted, 'behind a second proxy: never')
        self.assertTrue(server._FromProxy(lambda e, s: [], 1, '127.0.0.2', True).trusted)

    def test_untrusted_with_no_hosts_is_not_hybrid(self):
        for env in ({}, {**TRUSTED_ENV, 'STORAGEFORGE_PROXY_TLS_HEADERS': '0'}, {**TRUSTED_ENV, 'STORAGEFORGE_PROXY_HOST': None}):
            with proxy_env(**env):
                row = self.proxy()
            self.assertEqual((row['status'], row['mechanism']), ('needs-action', 'not known'), env)
            self.assertIn('an empty list of classical hosts proves nothing', row['detail'])
            self.assertIn('openssl s_client -groups X25519MLKEM768', row['action'])
            self.assertIn('STORAGEFORGE_PROXY_TLS_HEADERS=1', row['action'])

    def test_trusted_with_no_hosts_is_hybrid_and_claims_no_order_it_cannot_see(self):
        with proxy_env(**TRUSTED_ENV):
            row = self.proxy()
        self.assertEqual(row['status'], 'hybrid')
        self.assertNotIn('first', row['mechanism'])
        self.assertIn('Which proxy, and which file, runs is not known to the app', row['detail'])

    def test_a_trusted_classical_host_needs_action(self):
        pqtls.record_host(self.conn, 'nas', pqtls.describe('X25519', 'TLSv1.3'), 'jobs')
        with proxy_env(**TRUSTED_ENV):
            row = self.proxy()
        self.assertEqual(row['status'], 'needs-action')
        self.assertIn('nginx-pq-only.conf', row['action'])


class ProxyRowWebAndCli(pqnet.VisibleBase):
    """GET /api/crypto/inventory and `crypto inventory` say the same about the proxy, trusted or not."""

    def cli(self):
        import contextlib
        import io
        import json
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['--db', self.db.url, 'crypto', 'inventory', '--json']), 0)
        return {r['id']: r for r in cryptoinventory.rows(json.loads(out.getvalue()))}['tls-proxy']

    def web(self, trusted):
        web = self.app(tls_headers=trusted)
        client, r, _ = self.login(web, '127.0.0.2')
        self.assertEqual(r.status_code, 200)
        got = client.get('/api/crypto/inventory', environ_base={'REMOTE_ADDR': '127.0.0.2'},
                         headers={'X-SF-TLS-Group': '0x11ec', 'X-SF-TLS-Protocol': 'TLSv1.3', 'X-Forwarded-For': '203.0.113.7'})
        self.assertEqual(got.status_code, 200, got.get_data(as_text=True))
        return {r['id']: r for r in cryptoinventory.rows(got.get_json())}

    def test_the_command_line_agrees_with_the_web(self):
        for trusted, status in ((True, 'hybrid'), (False, 'needs-action')):
            with proxy_env(**{**TRUSTED_ENV, 'STORAGEFORGE_PROXY_HOST': '127.0.0.2', 'STORAGEFORGE_PROXY_TLS_HEADERS': '1' if trusted else '0'}):
                rows = self.web(trusted)
                self.assertEqual(rows['tls-session']['status'], 'hybrid' if trusted else 'needs-action')
                self.assertEqual((rows['tls-proxy']['status'], self.cli()['status']), (status, status))


class SidecarUpstream(unittest.TestCase):
    """docker/tailscale/entrypoint.sh refuses an upstream on the proxy's published listener, where nginx would hand the app the
    group of the sidecar's own connection, unless the app believes no group at all (pm-inventory-3, pm-upgrade-3)."""
    setUp = tsstack.Entrypoint.setUp
    run_it = tsstack.Entrypoint.run_it

    def test_an_upstream_on_8443_is_refused_with_the_fix_named(self):
        for upstream in ('https+insecure://10.42.0.3:8443', 'https+insecure://proxy:8443', 'https+insecure://proxy:8443/',
                         'https://[fd00::5]:8443/x', 'http://10.42.0.3:8443'):
            r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM=upstream)
            self.assertEqual(r.returncode, 2, upstream + r.stdout)
            self.assertIn('https+insecure://proxy:8444', r.stdout)
            self.assertIn('docker-compose.override.yml', r.stdout)
            self.assertNotIn('tailscaled', log, 'nothing started')
            self.assertNotIn('tskey', r.stdout + r.stderr)

    def test_a_port_written_another_way_is_still_the_port(self):
        """Go reads 08443 as 8443, and a query or fragment after the port is not part of it."""
        for upstream in ('https+insecure://proxy:08443', 'https+insecure://10.42.0.3:08443', 'https+insecure://10.42.0.3:8443?x=1',
                         'https+insecure://10.42.0.3:8443#x', 'https+insecure://[fd00::5]:0008443?x'):
            r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM=upstream)
            self.assertEqual(r.returncode, 2, upstream + r.stdout)
            self.assertIn('https+insecure://proxy:8444', r.stdout, upstream)
            self.assertNotIn('tailscaled', log)
        r, _ = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM='https+insecure://10.42.0.3:09443', STORAGEFORGE_HTTPS_PORT='9443')
        self.assertEqual(r.returncode, 2, r.stdout)
        for bad in ('https+insecure://10.42.0.3:84x3', 'https+insecure://10.42.0.3:+8443', 'https+insecure://10.42.0.3: 8443'):
            r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM=bad)
            self.assertEqual(r.returncode, 2, bad + r.stdout)
            self.assertIn('not an address to serve', r.stdout, bad)
            self.assertIn('set STORAGEFORGE_TS_UPSTREAM in .env to https+insecure://proxy:8444', r.stdout, 'the refusal names the remedy')
            self.assertIn('docker compose up -d', r.stdout, bad)
            self.assertNotIn('tailscaled', log)
        for env in ({'STORAGEFORGE_TS_UPSTREAM': 'ftp://proxy:8444'}, {'STORAGEFORGE_TS_HOSTNAME': '-x'}):
            r, log = self.run_it(key='tskey-auth-x', **env)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertRegex(r.stdout, r'set STORAGEFORGE_TS_(UPSTREAM|HOSTNAME) in \.env .*docker compose up -d', env)
            self.assertNotIn('tailscaled', log)
        r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM='https+insecure://proxy:08444?x')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_port_the_proxy_is_published_on_is_refused_on_any_address_but_proxy(self):
        r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM='https+insecure://10.42.0.3', STORAGEFORGE_HTTPS_PORT='443')
        self.assertEqual(r.returncode, 2, r.stdout)
        r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM='https+insecure://10.42.0.3:9443', STORAGEFORGE_HTTPS_PORT='9443')
        self.assertEqual(r.returncode, 2, r.stdout)

    def test_with_the_headers_off_it_warns_and_serves(self):
        for off in ('0', 'no', 'FALSE'):
            r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM='https+insecure://10.42.0.3:8443', STORAGEFORGE_PROXY_TLS_HEADERS=off)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn('warning:', r.stdout)
            self.assertIn('serve --bg --https=443 https+insecure://10.42.0.3:8443', log)
        r, _ = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM='https+insecure://10.42.0.3:8443', STORAGEFORGE_PROXY_TLS_HEADERS='YES')
        self.assertEqual(r.returncode, 2, 'on, in any case')

    def test_the_sidecars_own_listener_serves_without_a_word(self):
        for upstream in ('https+insecure://proxy:8444', 'https+insecure://10.42.0.3:8444'):
            r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_UPSTREAM=upstream)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn('warning', r.stdout)
            self.assertIn(f'serve --bg --https=443 {upstream}', log)
        r, log = self.run_it(key='tskey-auth-x')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('serve --bg --https=443 https+insecure://proxy:8444', log)

    def test_compose_gives_the_sidecar_the_apps_setting(self):
        import yaml
        d = yaml.safe_load((tsstack.ROOT / 'docker-compose.yml').read_text())
        self.assertEqual(d['services']['tailscale']['environment']['STORAGEFORGE_PROXY_TLS_HEADERS'],
                         d['services']['storageforge']['environment']['STORAGEFORGE_PROXY_TLS_HEADERS'])


class FromHere(pqnet.VisibleBase):
    """A request the proxy met from this container's own address, where the sidecar sits, reads relayed: its group is the relay's
    own connection's, not the tailnet browser's (pm-inventory-3, pm-upgrade-3). The proxy here is 127.0.0.2, and this process
    reaches it from 127.0.0.1."""

    def tls(self, web, forwarded):
        """Sign in and ask /api/me, both as a request the proxy (127.0.0.2) met from forwarded: a session is kept to its address."""
        client = web.test_client()
        where = {'environ_base': {'REMOTE_ADDR': '127.0.0.2'},
                 'headers': {'X-SF-TLS-Group': '0x11ec', 'X-SF-TLS-Protocol': 'TLSv1.3', 'X-Forwarded-For': forwarded}}
        where['headers'].update(signin.headers_for('alice', ['admins']))          # with the proxy's secret
        r = client.get('/api/me', **where)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()['tls']

    def test_this_containers_own_address_reads_relayed(self):
        self.assertIn('127.0.0.1', pqnet.server._FromProxy(lambda e, s: [], 1, '127.0.0.2', True).own)
        web = self.app()
        here = self.tls(web, '127.0.0.1')
        self.assertEqual((here['kind'], here['group']), ('unknown', None))
        self.assertIn('relayed from this server', here['text'])
        last = pqnet.vault.AuditLog(self.db, self.conn, None).tail(1)[0]
        self.assertIn('relayed from this server', last['detail']['tls'], 'the sign-in audit says so too')
        self.assertEqual(self.tls(web, '203.0.113.9, 127.0.0.1')['kind'], 'unknown', 'the entry the proxy appended is the one that counts')
        self.assertEqual(self.tls(web, '127.0.0.1, 203.0.113.9')['kind'], 'post-quantum', 'a client cannot claim to be here')
        self.assertEqual(self.tls(web, '203.0.113.9')['kind'], 'post-quantum')

    def test_a_host_report_from_here_records_nothing(self):
        import hashlib
        token = 'r' * 40
        pqnet.alerts.set_setting(self.conn, 'security.host:nas', {'token_sha': hashlib.sha256(token.encode()).hexdigest(), 'host': 'nas'}, 'test')
        r = self.app().test_client().post('/api/security/report', json={'lines': []}, environ_base={'REMOTE_ADDR': '127.0.0.2'},
                                          headers={'Authorization': f'Bearer {token}', 'X-SF-TLS-Group': '0x11ec', 'X-SF-TLS-Protocol': 'TLSv1.3',
                                                   'X-Forwarded-For': '127.0.0.1'})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(pqtls.hosts(self.conn), [])


if __name__ == '__main__':
    unittest.main()
