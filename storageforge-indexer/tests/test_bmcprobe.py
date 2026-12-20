"""The BMC probe (bmcprobe.py) and what a BMC's checklist makes of it (mgmtgw.checklist): the IPMI packets against bytes OpenIPMI's
ipmi_sim answered, a fake BMC on loopback (IPMI over UDP, plain HTTP, TLS, Redfish's service root) in every shape the checklist cares
about, and the checklist's verdicts from those results.

No real BMC was probed. SimulatedBmc runs against DMTF's Redfish mockup server and ipmi_sim when SF_BMC_SIM names where they listen,
as `redfish=127.0.0.1:18000,redfish_tls=127.0.0.1:18443,ipmi=127.0.0.1:16230` (docs/infrastructure-map.md says how they were run).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import http.server
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import unittest.mock
import warnings
from pathlib import Path

from storageforge_index import bmcprobe as bp, mgmtgw

# What ipmi_sim (OpenIPMI 2.0, its stock lan.conf: IPMI 1.5 authentication none, MD2, MD5 and straight password, every cipher suite) sent
# back to these requests, byte for byte.
SIM_AUTH_CAPS = bytes.fromhex('0600ff0700000000000000000010811c6320003800019704030000000009')
SIM_CIPHERS = [bytes.fromhex(h) for h in (
    '0600ff0700000000000000000019811c632000540001c000004080c001014080c002014180c045',
    '0600ff0700000000000000000019811c63200054000103014181c004014182c005014183c006ed',
    '0600ff0700000000000000000019811c632000540001024080c007024280c008024281c00902e6',
    '0600ff0700000000000000000019811c6320005400014282c00a024283c00b024380c00c024395',
    '0600ff0700000000000000000014811c63200054000181c00d024382c00e024383e0')]


def reply(cmd, cc, data, seq=0) -> bytes:
    """A BMC's answer outside a session, as ipmi_sim writes one."""
    head = bytes([0x81, 0x07 << 2 | 0])
    body = bytes([0x20, seq << 2, cmd, cc]) + data
    msg = head + bytes([-sum(head) & 0xff]) + body + bytes([-sum(body) & 0xff])
    return bp.RMCP + b'\x00' + b'\x00' * 8 + bytes([len(msg)]) + msg


def cipher_records(ids) -> bytes:
    """Get Channel Cipher Suites' record data for these suites (each with RAKP-HMAC-SHA1, HMAC-SHA1-96, AES-CBC-128)."""
    return b''.join(bytes([0xC0, i, 0x01, 0x41, 0x81]) for i in ids)


class FakeIpmi:
    """A BMC's port 623 on loopback: the answers are given per command; a command it has none for gets no answer."""

    def __init__(self, caps=None, ciphers=None, refuse_v2=False):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(('127.0.0.1', 0))
        self.port = self.s.getsockname()[1]
        self.caps, self.ciphers, self.refuse_v2 = caps, ciphers, refuse_v2
        self.asked = []
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                pkt, peer = self.s.recvfrom(1024)
            except OSError:
                return
            msg = pkt[14:]
            cmd, data = msg[5], msg[6:-1]
            self.asked.append((cmd, bytes(data)))
            if cmd == bp.CMD_AUTH_CAPS and self.caps is not None:
                if self.refuse_v2 and data[0] & 0x80:
                    self.s.sendto(reply(cmd, 0xcc, b''), peer)
                else:
                    self.s.sendto(self.caps, peer)
            elif cmd == bp.CMD_CIPHERS and self.ciphers is not None:
                index = data[2] & 0x3f
                chunk = self.ciphers[index * 16:(index + 1) * 16]
                self.s.sendto(reply(cmd, 0, bytes([1]) + chunk), peer)

    def close(self):
        self.s.close()


def caps(types=0x80 | 0x04, status=0x04, ext=0x02) -> bytes:
    return reply(bp.CMD_AUTH_CAPS, 0, bytes([1, types, status, ext, 0, 0, 0, 0]))


class Http(http.server.BaseHTTPRequestHandler):
    """A BMC's web panel: a page, a redirect to HTTPS, or Redfish's service root, as the server's `mode` says."""
    def do_GET(self):
        mode = self.server.mode
        if mode == 'redirect' and self.path == '/':
            self.send_response(301)
            self.send_header('Location', 'https://192.168.88.20/')
            self.end_headers()
            return
        if self.path.startswith('/redfish/v1') and mode in ('redfish', 'redirect'):
            body = json.dumps({'@odata.id': '/redfish/v1/', 'RedfishVersion': '1.17.0', 'Vendor': 'Contoso\x07', 'Product': 'BMC ' + 'x' * 200,
                               'UUID': '92384634-2938-2342-8820-489239905423'}).encode()
        else:
            body = b'<html>login</html>'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json' if body.startswith(b'{') else 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve_http(mode, tls=None):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Http)
    srv.mode = mode
    srv.handle_error = lambda request, address: None     # the probe hangs up after a handshake, as it should
    if tls:
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def free_port(kind=socket.SOCK_STREAM) -> int:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Packets(unittest.TestCase):
    def test_the_request_is_the_well_known_rmcp_ping(self):
        self.assertEqual(bp.ipmi_request(bp.CMD_AUTH_CAPS, bytes([0x8e, 0x04])).hex(), '0600ff07000000000000000000092018c88100388e04b5')

    def test_what_ipmi_sim_answered(self):
        cc, data = bp.ipmi_reply(SIM_AUTH_CAPS, bp.CMD_AUTH_CAPS)
        self.assertEqual(cc, 0)
        got = bp.auth_caps(data)
        self.assertEqual({k: got[k] for k in ('v20', 'auth_none', 'auth_md2', 'auth_md5', 'auth_password', 'anonymous', 'null_users')},
                         {'v20': True, 'auth_none': True, 'auth_md2': True, 'auth_md5': True, 'auth_password': True, 'anonymous': False, 'null_users': False})
        records = b''.join(bp.ipmi_reply(p, bp.CMD_CIPHERS)[1][1:] for p in SIM_CIPHERS)
        self.assertEqual(bp.cipher_ids(records), list(range(15)), 'a record split across two answers is read whole')
        self.assertEqual(reply(bp.CMD_AUTH_CAPS, cc, data), SIM_AUTH_CAPS, 'the fake BMC below answers as ipmi_sim does')

    def test_what_is_no_answer(self):
        for bad in (b'', b'\x06\x00\xff\x07', SIM_AUTH_CAPS[:-1], SIM_AUTH_CAPS[:-1] + b'\x00', b'\x06\x00\xff\x06' + SIM_AUTH_CAPS[4:],
                    reply(0x01, 0, b'\x00' * 8)):
            self.assertIsNone(bp.ipmi_reply(bad, bp.CMD_AUTH_CAPS), bad.hex())
        self.assertIsNone(bp.auth_caps(b'\x01\x02'))
        self.assertEqual(bp.cipher_ids(b''), [])
        self.assertEqual(bp.cipher_ids(bytes([0xC1, 0x30, 0, 0, 0, 0x01, 0xC0])), [0x30], 'an OEM suite, and a marker with nothing after it')


class Probe(unittest.TestCase):
    """The probe against a fake BMC on loopback."""

    def ipmi(self, **kw):
        f = FakeIpmi(**kw)
        self.addCleanup(f.close)
        return f

    def http(self, mode, tls=None):
        srv = serve_http(mode, tls)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def tls_context(self, maximum=None):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [p.unlink() for p in d.iterdir()] and d.rmdir())
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', d / 'k', '-out', d / 'c', '-days', '1', '-subj', '/CN=bmc'],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / 'c', d / 'k')
        if maximum:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning)
                ctx.minimum_version = ctx.maximum_version = maximum
            ctx.set_ciphers('ALL:@SECLEVEL=0')
        return ctx

    def test_a_bmc_that_is_well_kept(self):
        f = self.ipmi(caps=caps(), ciphers=cipher_records([3, 17]))
        tls = self.http('redfish', self.tls_context())
        got = bp.probe('127.0.0.1', http_port=free_port(), https_port=tls, ipmi_port=f.port, timeout=1)
        self.assertTrue(got['reached'])
        self.assertIsNone(got['http'])
        self.assertEqual(got['tls']['version'], 'TLSv1.3')
        self.assertTrue(got['tls']['self_signed'])
        self.assertEqual(got['redfish']['over'], 'https')
        self.assertEqual(got['redfish']['vendor'], 'Contoso', 'a control character goes')
        self.assertEqual(len(got['redfish']['product']), 80, 'a long string is cut')
        self.assertEqual((got['ipmi']['ciphers'], got['ipmi']['cipher0'], got['ipmi']['anonymous']), ([3, 17], False, False))
        self.assertEqual(got['findings'], [])
        self.assertIn('Redfish 1.17.0 Contoso', bp.summary(got))

    def test_a_bmc_with_everything_wrong(self):
        f = self.ipmi(caps=caps(types=0x80 | 0x01 | 0x10, status=0x01 | 0x02), ciphers=cipher_records([0, 1, 2, 3]))
        plain = self.http('redfish')
        old = self.http('page', self.tls_context(ssl.TLSVersion.TLSv1_1)) if self._old_tls_works() else None
        got = bp.probe('127.0.0.1', http_port=plain, https_port=old or free_port(), ipmi_port=f.port, timeout=1)
        codes = {(x['item'], x['code']) for x in got['findings']}
        self.assertTrue({('https', 'http'), ('ipmi', 'cipher0'), ('ipmi', 'anonymous'), ('ipmi', 'auth')} <= codes, codes)
        self.assertEqual(got['redfish']['over'], 'http', 'Redfish over plain HTTP, when that is all it answers')
        if old and not got['tls'].get('error'):          # an OpenSSL built without TLS 1.1 refuses the handshake: no version seen, no finding
            self.assertIn(('https', 'tls'), codes)
            self.assertEqual(got['tls']['version'], 'TLSv1.1')

    def _old_tls_works(self) -> bool:
        """Whether this machine's OpenSSL still speaks TLS 1.1 at all, both ends: a distribution may have taken it out."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning)
                ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            ctx.set_ciphers('ALL:@SECLEVEL=0')
            return True
        except (ValueError, ssl.SSLError):
            return False

    def test_a_redirect_is_no_finding(self):
        got = bp.probe('127.0.0.1', http_port=self.http('redirect'), https_port=free_port(), ipmi_port=free_port(socket.SOCK_DGRAM), timeout=0.5)
        self.assertEqual(got['http'], 'redirect')
        self.assertEqual(got['findings'], [])
        self.assertIsNone(got['ipmi'])
        self.assertIn('IPMI over LAN does not answer', bp.summary(got))

    def test_an_ipmi_1_5_bmc_and_one_that_lists_no_suites(self):
        f = self.ipmi(caps=caps(types=0x04, ext=0x01), refuse_v2=True)
        got = bp.probe_ipmi('127.0.0.1', f.port, timeout=0.5)
        self.assertEqual([a[1][0] for a in f.asked if a[0] == bp.CMD_AUTH_CAPS], [0x8e, 0x0e], 'asked again without the IPMI 2.0 bit')
        self.assertFalse(got['v20'])
        self.assertIsNone(got['ciphers'])
        self.assertFalse(got['cipher0'])

    def test_ports_the_subnet_does_not_forward_are_not_asked(self):
        f = self.ipmi(caps=caps())
        got = bp.probe('127.0.0.1', tcp=(22,), udp=(), ipmi_port=f.port, timeout=0.5)
        self.assertEqual((got['asked'], got['reached'], f.asked), ([], False, []))
        self.assertIn('nothing answered', bp.summary(got))


class Checklist(unittest.TestCase):
    """What the checklist makes of a probe, a tick and the ports recorded, on a network where the subnet is carried."""

    def setUp(self):
        from test_mgmtgw import network
        self.n = network()
        self.rec = self.n['mgmt'][0]

    def items(self, bmc):
        with unittest.mock.patch.object(mgmtgw, 'lan_address', return_value=None), \
                unittest.mock.patch('storageforge_index.security.measurement', return_value=None):
            return {c['item']: c for c in mgmtgw.checklist(None, self.n, self.rec, {'address': '192.168.88.20', **bmc})}

    def test_no_probe_keeps_to_the_ports_and_the_ticks(self):
        got = self.items({'ports': [443, 623], 'checks': {'ipmi': {'by': 'gabe', 'at': 1}}})
        self.assertEqual((got['https']['ok'], got['probe']['ok'], got['ipmi']['ok'], got['ipmi']['seen']), (True, None, True, None))
        self.assertFalse(self.items({'ports': [80, 443]})['https']['ok'])

    def test_what_the_probe_saw_counts_against_a_tick(self):
        pr = {'at': 5, 'by': 'gabe', 'reached': True, 'asked': ['http', 'tls', 'ipmi'], 'http': 'plain', 'tls': {'version': 'TLSv1.3'},
              'ipmi': {'answers': True, 'cipher0': True, 'anonymous': False}}
        got = self.items({'ports': [443, 623], 'probe': pr, 'checks': {'ipmi': {'by': 'gabe', 'at': 1}, 'firmware': {'by': 'gabe', 'at': 1}}})
        self.assertFalse(got['https']['ok'])
        self.assertIn('plain HTTP', got['https']['text'])
        self.assertEqual((got['ipmi']['ok'], got['ipmi']['contradicted']), (False, True))
        self.assertIn('cipher suite 0', got['ipmi']['seen'])
        self.assertTrue(got['firmware']['ok'], 'what the probe cannot see stays the person\'s')
        self.assertTrue(got['probe']['ok'])

    def test_a_probe_that_saw_nothing_wrong_ticks_nothing(self):
        pr = {'at': 5, 'reached': True, 'asked': ['http', 'tls', 'ipmi'], 'http': None, 'tls': {'version': 'TLSv1.2'}, 'ipmi': None}
        got = self.items({'ports': [80, 443], 'probe': pr})
        self.assertTrue(got['https']['ok'], 'nothing answered on 80 when asked: the probe wins over the ports recorded')
        self.assertEqual((got['ipmi']['ok'], got['ipmi']['seen']), (False, 'IPMI over LAN did not answer the controller on 623'))
        self.assertFalse(got['ipmi']['contradicted'])

    def test_a_probe_that_reached_nothing(self):
        got = self.items({'ports': [443], 'probe': {'at': 5, 'reached': False, 'asked': ['tls'], 'tls': None}})
        self.assertFalse(got['probe']['ok'])
        self.assertIsNone(got['ipmi']['seen'], 'no answer from anything says nothing of IPMI')

    def test_records_that_are_not_what_this_release_writes(self):
        got = self.items({'ports': [443], 'probe': 'garbage', 'checks': {'ipmi': 'yes', 'nonsense': {'by': 'x'}}})
        self.assertEqual((got['probe']['ok'], got['ipmi']['ok']), (None, False))
        self.assertNotIn('nonsense', got)
        self.assertEqual(bp.findings({'ipmi': {'answers': False, 'cipher0': True}}), [], 'what did not answer is no finding')


SIM = dict(part.split('=', 1) for part in os.environ.get('SF_BMC_SIM', '').split(',') if '=' in part)


@unittest.skipUnless(SIM, 'set SF_BMC_SIM to where the Redfish mockup server and ipmi_sim listen')
class SimulatedBmc(unittest.TestCase):
    """DMTF's Redfish mockup server (its public-rackmount1 mockup, over HTTP and over TLS) and OpenIPMI's ipmi_sim, in containers."""

    def where(self, name):
        host, port = SIM[name].rsplit(':', 1)
        return host, int(port)

    def test_the_simulators(self):
        rf_host, rf_port = self.where('redfish')
        tls_host, tls_port = self.where('redfish_tls')
        ipmi_host, ipmi_port = self.where('ipmi')
        self.assertEqual(rf_host, tls_host)
        got = bp.probe(rf_host, http_port=rf_port, https_port=tls_port, ipmi_port=ipmi_port)
        self.assertEqual(got['http'], 'plain')
        self.assertEqual(got['redfish']['over'], 'https')
        self.assertTrue(got['redfish']['version'])
        self.assertIn(got['tls']['version'], ('TLSv1.2', 'TLSv1.3'))
        self.assertTrue(got['ipmi']['answers'])
        self.assertTrue(got['ipmi']['cipher0'], 'ipmi_sim\'s stock configuration lists every cipher suite')
        codes = {(x['item'], x['code']) for x in got['findings']}
        self.assertEqual(codes, {('https', 'http'), ('ipmi', 'cipher0'), ('ipmi', 'auth')})
        plain = bp.probe(rf_host, tcp=(80,), udp=(), http_port=rf_port)
        self.assertEqual(plain['redfish']['over'], 'http')


if __name__ == '__main__':
    unittest.main()
