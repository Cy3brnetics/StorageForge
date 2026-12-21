"""The devices' resolver: a truncated upstream reply asked again over TCP, UDP replies cut to the asker's buffer, and stop() freeing
its port."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import socket
import struct
import threading
import time
import unittest

from storageforge_edge import clientdns


def query(name: str, ident: int = 0x1234, edns: int | None = None) -> bytes:
    q = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\x00' + struct.pack('!HH', 16, 1)
    ar = b''
    if edns is not None:
        ar = b'\x00' + struct.pack('!HHIH', 41, edns, 0, 0)
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1 if ar else 0) + q + ar


def reply_for(packet: bytes, size: int, tc: bool = False) -> bytes:
    q = clientdns.parse(packet)
    flags = 0x8180 | (0x0200 if tc else 0)
    return struct.pack('!6H', q.ident, flags, 1, 0, 0, 0) + q.raw_question + b'x' * size


class Upstream:
    """A fake resolver on 127.0.0.1: UDP answers truncated (TC), TCP answers whole."""

    def __init__(self, size: int):
        self.size = size
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(('127.0.0.1', 0))
        self.tcp.listen(4)
        self.port = self.tcp.getsockname()[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(('127.0.0.1', self.port))
        self.tcp_asked = 0
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    def _udp(self):
        while True:
            try:
                p, src = self.udp.recvfrom(4096)
            except OSError:
                return
            if src is None:
                return
            self.udp.sendto(reply_for(p, 0, tc=True), src)

    def _tcp(self):
        while True:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            with c:
                n = struct.unpack('!H', clientdns._read(c, 2))[0]
                p = clientdns._read(c, n)
                self.tcp_asked += 1
                r = reply_for(p, self.size)
                c.sendall(struct.pack('!H', len(r)) + r)

    def close(self):
        for s in (self.udp, self.tcp):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


class TruncatedUpstream(unittest.TestCase):
    def test_tc_reply_asked_again_over_tcp(self):
        up = Upstream(1500)
        self.addCleanup(up.close)
        old = clientdns.UPSTREAM_PORT
        clientdns.UPSTREAM_PORT = up.port
        self.addCleanup(setattr, clientdns, 'UPSTREAM_PORT', old)
        p = query('big.example.com')
        got = clientdns.forward(p, ['127.0.0.1'], timeout=2)
        self.assertIsNotNone(got)
        self.assertEqual(got[:2], p[:2])
        self.assertFalse(got[2] & 0x02)
        self.assertGreater(len(got), 1500)
        self.assertEqual(up.tcp_asked, 1)


class UdpLimit(unittest.TestCase):
    def test_limit(self):
        self.assertEqual(clientdns.udp_limit(query('a.example.com')), 512)
        self.assertEqual(clientdns.udp_limit(query('a.example.com', edns=1232)), 1232)
        self.assertEqual(clientdns.udp_limit(query('a.example.com', edns=100)), 512)

    def test_fit_cuts_a_large_reply(self):
        p = query('a.example.com')
        big = reply_for(p, 600)
        cut = clientdns.fit(p, big)
        self.assertLessEqual(len(cut), 512)
        self.assertTrue(cut[2] & 0x02)
        self.assertEqual(struct.unpack('!6H', cut[:12])[3:], (0, 0, 0))
        self.assertEqual(clientdns.fit(query('a.example.com', edns=1232), big), big)
        small = reply_for(p, 10)
        self.assertEqual(clientdns.fit(p, small), small)

    def test_udp_listener_cuts_a_tls_upstream_reply(self):
        r = clientdns.Resolver(servers=[])
        r.range = __import__('ipaddress').ip_network('127.0.0.0/8')
        r.tls_upstreams = [{'address': '127.0.0.1', 'port': 1, 'name': 'x'}]
        orig = clientdns.forward_tls
        clientdns.forward_tls = lambda packet, servers, timeout=0: reply_for(packet, 2000)
        self.addCleanup(setattr, clientdns, 'forward_tls', orig)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(('127.0.0.1', 0))
        bind_port = probe.getsockname()[1]
        probe.close()
        r.start('127.0.0.1', bind_port)
        self.addCleanup(r.stop)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(3)
            c.sendto(query('big.example.com'), ('127.0.0.1', bind_port))
            data, _ = c.recvfrom(65535)
        self.assertLessEqual(len(data), 512)
        self.assertTrue(data[2] & 0x02)


class Stop(unittest.TestCase):
    def test_stop_frees_the_port(self):
        r = clientdns.Resolver(servers=[])
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(('127.0.0.1', 0))
        bind_port = probe.getsockname()[1]
        probe.close()
        r.start('127.0.0.1', bind_port)
        time.sleep(0.2)                         # the threads are in accept() and recvfrom()
        r.stop()
        time.sleep(0.1)
        r.start('127.0.0.1', bind_port)
        r.stop()


if __name__ == '__main__':
    unittest.main()
