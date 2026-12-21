"""The exit's encrypted DNS at run time: DNS over TLS connections capped and the accept loop kept, a token checked on each question,
its own authority limited to the name and no address, a certificate it signed replaced once the name has a public one, and SIGTERM.
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import ipaddress
import json
import os
import signal
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_edge import clientdns, devicedns, exit as ex, exitdoh
from test_edge_devicedns import a_of, doh_cfg, free_port, query


class Address(unittest.TestCase):
    def test_the_authority_excludes_every_address(self):
        from cryptography import x509
        with tempfile.TemporaryDirectory() as d:
            certs = Path(d)
            exitdoh.ensure_cert(certs, 'dns.edge.internal')
            ca = x509.load_pem_x509_certificate((certs / exitdoh.CA_DIR / 'ca.pem').read_bytes())
            nc = ca.extensions.get_extension_for_class(x509.NameConstraints).value
            self.assertEqual(set(nc.excluded_subtrees), {x509.IPAddress(ipaddress.ip_network('0.0.0.0/0')),
                                                         x509.IPAddress(ipaddress.ip_network('::/0'))})

    def test_an_authority_made_without_the_limit_is_made_again(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime as dt
        with tempfile.TemporaryDirectory() as d:
            certs = Path(d)
            exitdoh.ensure_cert(certs, 'dns.edge.internal')
            key = ec.generate_private_key(ec.SECP384R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'old')])
            now = dt.datetime.now(dt.timezone.utc)
            old = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                   .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3000))
                   .add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName('dns.edge.internal')], excluded_subtrees=None), critical=True)
                   .sign(key, hashes.SHA384()))
            (certs / exitdoh.CA_DIR / 'ca.pem').write_bytes(old.public_bytes(serialization.Encoding.PEM))
            (certs / exitdoh.CA_DIR / 'ca.key').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                               serialization.NoEncryption()))
            self.assertIn('authority', exitdoh.ensure_cert(certs, 'dns.edge.internal') or '')


class OwnIssued(unittest.TestCase):
    def test_own_issued_tells_its_own_from_another(self):
        from storageforge_edge import tls
        with tempfile.TemporaryDirectory() as d:
            certs = Path(d)
            exitdoh.ensure_cert(certs, 'dns.edge.internal')
            self.assertTrue(exitdoh.own_issued(certs, 'dns.edge.internal'))
            tls.make_self_signed(certs / 'dns.edge.internal', ['dns.edge.internal'], cert_name='fullchain.pem', key_name='key.pem')
            self.assertFalse(exitdoh.own_issued(certs, 'dns.edge.internal'))
            self.assertFalse(exitdoh.own_issued(certs, 'dns.none.example'))

    def test_certs_once_asks_the_acme_authority_for_a_name_its_own_signed(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d)
            exitdoh.ensure_cert(ex.certs_dir(state), 'dns.home.example.org')
            files = {'certs.json': json.dumps({'domains': [{'domain': 'dns.home.example.org', 'names': ['dns.home.example.org',
                                                                                                         '*.dns.home.example.org'], 'dns': True}]}),
                     'exit.json': '{}'}
            calls = []

            def issue_dns(state_, d_, cfg, force=False):
                calls.append((d_['domain'], force))
                return True, 'issued'
            with mock.patch.object(ex, 'current_set', lambda *a, **k: files), mock.patch.object(ex, 'issue_dns', issue_dns):
                ex.certs_once(state, now=time.time())
            self.assertEqual(calls, [('dns.home.example.org', True)])


class Signal(unittest.TestCase):
    def test_stop_quits_nginx_first_and_never_waits_on_the_counts_lock(self):
        svc = exitdoh.Service(clientdns.Resolver(), Path('/nonexistent'), None)
        proc, signin = mock.Mock(), mock.Mock()
        proc.poll.return_value = None
        svc.lock.acquire()                # the main loop stopped inside flush()
        try:
            done = threading.Event()

            def go():
                ex.stop_parts(proc, signin, None, svc)
                done.set()
            threading.Thread(target=go, daemon=True).start()
            self.assertTrue(done.wait(3), 'the handler waited on the lock')
        finally:
            svc.lock.release()
        proc.send_signal.assert_called_once_with(signal.SIGQUIT)
        signin.stop.assert_called_once()

    def test_stop_before_the_parts_are_made(self):
        proc, signin = mock.Mock(), mock.Mock()
        proc.poll.return_value = None
        ex.stop_parts(proc, signin, None, None)
        proc.send_signal.assert_called_once_with(signal.SIGQUIT)


class Dot(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, self.tmp, True)
        self.r = clientdns.Resolver(servers=['127.0.0.1'])
        self.r.sync({'address': '127.0.0.1', 'range': '127.0.0.0/8', 'names': {'nas.edge.internal': '172.29.160.1'}}, free_port())
        self.addCleanup(self.r.stop)
        self.r.service = 'dns.edge.internal'
        self.token = devicedns.make_token()
        exitdoh.ensure_cert(self.tmp / 'certs', 'dns.edge.internal')
        self.dot = free_port()
        env = mock.patch.dict('os.environ', {'STORAGEFORGE_EDGE_EXIT_DOH_PORT': str(free_port()), 'STORAGEFORGE_EDGE_EXIT_DOT_PORT': str(self.dot)})
        env.start()
        self.addCleanup(env.stop)
        self.svc = exitdoh.Service(self.r, self.tmp / 'certs', self.tmp / 'logs')
        self.addCleanup(self.svc.stop)
        self.cfg = doh_cfg(tokens={devicedns.token_hash(self.token): 'alex-phone'})
        self.assertIn('answers', self.svc.sync(self.cfg, {'address': '127.0.0.1', 'range': '127.0.0.0/8'}))

    def connect(self):
        ctx = ssl.create_default_context(cafile=str(self.tmp / 'certs' / exitdoh.CA_DIR / 'ca.pem'))
        raw = socket.create_connection(('127.0.0.1', self.dot), timeout=5)
        raw.sendall(b'PROXY TCP4 127.0.0.2 127.0.0.1 40000 853\r\n')
        return ctx.wrap_socket(raw, server_hostname=f'{self.token}.dns.edge.internal')

    @staticmethod
    def ask(t, packet):
        t.sendall(struct.pack('!H', len(packet)) + packet)
        head = t.recv(2)
        if len(head) < 2:
            return None
        n = struct.unpack('!H', head)[0]
        data = b''
        while len(data) < n:
            data += t.recv(n - len(data))
        return data

    def test_a_token_taken_away_ends_an_open_connection(self):
        with self.connect() as t:
            self.assertEqual(a_of(self.ask(t, query('nas.edge.internal'))), '172.29.160.1')
            self.svc.sync({**self.cfg, 'tokens': {}}, {'address': '127.0.0.1', 'range': '127.0.0.0/8'})
            try:
                got = self.ask(t, query('nas.edge.internal'))
            except (ssl.SSLError, ConnectionError):
                got = None
            self.assertIsNone(got)

    def test_a_thread_not_had_keeps_the_accept_loop(self):
        real = threading.Thread.start
        failed = []

        def start(th):
            if th.name != 'device-dot' and not failed and getattr(th, '_target', None) == self.svc._dot_conn:
                failed.append(th)
                raise RuntimeError("can't start new thread")
            return real(th)
        with mock.patch.object(threading.Thread, 'start', start):
            try:
                with socket.create_connection(('127.0.0.1', self.dot), timeout=5) as c:
                    c.settimeout(5)
                    self.assertEqual(c.recv(1), b'', 'closed')
            except ConnectionError:
                pass
            self.assertTrue(failed)
            with self.connect() as t:
                self.assertEqual(a_of(self.ask(t, query('nas.edge.internal'))), '172.29.160.1', 'the loop still accepts')

    def test_connections_past_the_cap_are_closed_before_any_handshake(self):
        with mock.patch.object(self.svc, 'slots', threading.BoundedSemaphore(1)):
            idle = socket.create_connection(('127.0.0.1', self.dot), timeout=5)       # holds the one slot, saying nothing
            self.addCleanup(idle.close)
            time.sleep(0.2)
            with socket.create_connection(('127.0.0.1', self.dot), timeout=5) as c:
                c.settimeout(5)
                try:
                    self.assertEqual(c.recv(1), b'', 'closed at once')
                except ConnectionError:
                    pass
            idle.close()
            time.sleep(0.3)
            with self.connect() as t:
                self.assertEqual(a_of(self.ask(t, query('nas.edge.internal'))), '172.29.160.1', 'its slot given back')


if __name__ == '__main__':
    unittest.main()
