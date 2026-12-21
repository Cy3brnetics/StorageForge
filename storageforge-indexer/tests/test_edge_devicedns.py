"""Encrypted DNS for remote devices (devicedns.py on the controller, exitdoh.py on the exit): the nginx and stream configuration, the
devices' tokens (hashed, compared in constant time, revoked with the device), the refusal of a public resolver without a token, the
firewall, the Apple profile and the other devices' lines, white-label, the plans, the logs, and the exit's DNS over HTTPS and over TLS
answering on loopback as nginx would hand them a question. The image's nginx and a real TLS client through it are
test_edge_doh_image.py's (the heavy block)."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import hmac
import ipaddress
import json
import plistlib
import re
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from test_edge_devices import DeviceCase, nft_namespace
from test_edge_sites import ALL

from storageforge_edge import clientdns, compile_nginx as cn, devicedns, edgedevices as ed, exit as ex, exitdoh, inventory, logship, plans

CLIENT = {'address': '172.29.160.1', 'range': '172.29.160.0/24'}
PRODUCT = re.compile(r'storageforge|sf[ -]?edge|sfproxy|sf[ -]?proxy', re.I)


def query(name, qtype=1, ident=0):
    q = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0'
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + q + struct.pack('!HH', qtype, 1)


def a_of(reply: bytes) -> str | None:
    an = struct.unpack('!H', reply[6:8])[0]
    return socket.inet_ntoa(reply[-4:]) if an else None


def free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


# ── the configuration nginx gets ───────────────────────────────────
class Compile(unittest.TestCase):
    DNS = {'name': 'dns.edge.internal', 'cert': 'dns.edge.internal', 'public': False, 'auth': 'token'}

    def test_doh_is_on_the_client_address_only_unless_published(self):
        text = cn.dns_http_conf(self.DNS, CLIENT)
        self.assertIn('listen 172.29.160.1:443 ssl;', text)
        self.assertNotRegex(text, r'listen 443 ssl', 'not published: nothing on the public address')
        self.assertIn('server_name dns.edge.internal;', text)
        self.assertIn('if ($sfe__dns_client = 0) { return 444; }', text, 'the client address answers the client network only')
        self.assertIn(f'proxy_pass http://127.0.0.1:{cn.DNS_DOH_LOCAL};', text)
        self.assertIn('proxy_set_header X-Sfe-Via client;', text)
        self.assertIn('location ~ "^/dns-query(/[a-z2-7]{32})?$" {', text)
        self.assertIn('limit_except GET POST { deny all; }', text)
        pub = cn.dns_http_conf({**self.DNS, 'public': True}, CLIENT)
        self.assertIn('    listen 443 ssl;', pub)
        self.assertIn('proxy_set_header X-Sfe-Via public;', pub)
        self.assertEqual(pub.count('if ($sfe__dns_client = 0)'), 1, 'only the client address\'s server has the guard')

    def test_nginx_writes_no_access_log_and_errors_at_crit_only_there(self):
        """The path holds the token: nginx's access log would keep it, and its error lines quote the request line."""
        text = cn.dns_http_conf({**self.DNS, 'public': True}, CLIENT)
        self.assertEqual(text.count('access_log off;'), 2)
        self.assertEqual(text.count('error_log @LOGS@/error.log crit;'), 2)
        self.assertIn('access_log off;', cn.dns_stream_conf(self.DNS, CLIENT))

    def test_dot_reads_the_name_only_and_closes_anything_else(self):
        text = cn.dns_stream_conf(self.DNS, CLIENT)
        self.assertIn('ssl_preread on;', text)
        self.assertIn(f'listen {cn.DNS_DOT_PORT};', text)
        self.assertIn('"~^[a-z2-7]{32}\\.dns\\.edge\\.internal$" 2;', text)
        self.assertIn('"~^dns\\.edge\\.internal$" 1;', text)
        self.assertIn('map "${sfe__dot_name}${sfe__dot_client}" $sfe__dot_pass', text)
        self.assertNotIn('    20 sfe__dot;', text, 'not published: the client network only')
        self.assertIn('proxy_protocol on;', text)
        self.assertIn(f'server 127.0.0.1:{cn.DNS_DOT_LOCAL}', text)
        self.assertIn('    20 sfe__dot;', cn.dns_stream_conf({**self.DNS, 'public': True}, CLIENT), 'published: <token>.<name> from anywhere')

    def test_a_public_resolver_without_a_token_is_refused_by_the_compiler(self):
        for f in (cn.dns_http_conf, cn.dns_stream_conf):
            with self.assertRaisesRegex(cn.CompileError, 'open resolver'):
                f({**self.DNS, 'public': True, 'auth': 'tunnel'}, CLIENT)
        cn.dns_http_conf({**self.DNS, 'auth': 'tunnel'}, CLIENT)          # the tunnel only, on the client address: fine


# ── tokens ──────────────────────────────────────────────────────────
class Tokens(unittest.TestCase):
    def test_a_token_is_160_random_bits_as_one_dns_label(self):
        seen = {devicedns.make_token() for _ in range(200)}
        self.assertEqual(len(seen), 200)
        for t in seen:
            self.assertRegex(t, r'^[a-z2-7]{32}$')
            self.assertEqual(len(base64.b32decode(t.upper())), 20)
        t = next(iter(seen))
        self.assertEqual(devicedns.token_hash(t), __import__('hashlib').sha256(t.encode()).hexdigest())
        self.assertNotIn(t, devicedns.token_hash(t))

    def test_match_finds_its_device_and_nothing_else(self):
        a, b = devicedns.make_token(), devicedns.make_token()
        hashes = {devicedns.token_hash(a): 'alex-phone', devicedns.token_hash(b): 'sam-laptop'}
        self.assertEqual(exitdoh.match(a, hashes), 'alex-phone')
        self.assertEqual(exitdoh.match(b, hashes), 'sam-laptop')
        self.assertIsNone(exitdoh.match(devicedns.make_token(), hashes), 'a token the exit does not have')
        self.assertIsNone(exitdoh.match(None, hashes), 'no token')
        self.assertIsNone(exitdoh.match('', hashes))
        self.assertIsNone(exitdoh.match(a.upper(), hashes), 'not the form a token has')
        self.assertIsNone(exitdoh.match(devicedns.token_hash(a), hashes), 'the hash itself is not the token')

    def test_every_hash_is_compared_in_constant_time_with_no_early_end(self):
        tokens = [devicedns.make_token() for _ in range(50)]
        hashes = {devicedns.token_hash(t): f'd{i}' for i, t in enumerate(tokens)}
        for t in (tokens[0], tokens[-1], devicedns.make_token()):
            with mock.patch.object(exitdoh.hmac, 'compare_digest', wraps=hmac.compare_digest) as cmp:
                exitdoh.match(t, hashes)
            self.assertEqual(cmp.call_count, 50, 'the first, the last and a wrong token: every hash, each with compare_digest')


# ── doh.json on the exit ────────────────────────────────────────────
def doh_cfg(**more) -> dict:
    cfg = {'version': 1, 'exit': 'exit1', 'name': 'dns.edge.internal', 'cert': {'folder': 'dns.edge.internal', 'kind': 'private'},
           'auth': 'token', 'public': False, 'tokens': {}, 'devices': {'127.0.0.2': 'alex-phone'},
           'log': {'names': False, 'keep_days': 7}, 'upstream': []}
    cfg.update(more)
    return cfg


class ExitConfig(unittest.TestCase):
    def test_the_exit_refuses_a_public_resolver_without_a_token(self):
        with self.assertRaisesRegex(exitdoh.DohError, 'open resolver'):
            exitdoh.parse(json.dumps(doh_cfg(public=True, auth='tunnel')))
        self.assertTrue(exitdoh.parse(json.dumps(doh_cfg(public=True)))['public'])

    def test_every_value_is_checked(self):
        for bad in (doh_cfg(name='example.org'), doh_cfg(tokens={'nothex': 'a'}), doh_cfg(log={'names': 'yes', 'keep_days': 7}),
                    doh_cfg(log={'names': False, 'keep_days': 30}), doh_cfg(upstream=[{'address': 'x', 'port': 853, 'name': 'a.b'}]),
                    {**doh_cfg(), 'extra': 1}):
            with self.assertRaises(exitdoh.DohError):
                exitdoh.parse(json.dumps(bad))
        with self.assertRaisesRegex(exitdoh.DohError, 'not exit2'):
            exitdoh.parse(json.dumps(doh_cfg()), 'exit2')

    def test_check_refuses_a_set_whose_doh_json_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            files = ex.sample_set()
            files[exitdoh.FILE] = json.dumps(doh_cfg(public=True, auth='tunnel'))
            base = Path(d) / 'set' / 'exit'
            for rel, text in files.items():
                (base / rel).parent.mkdir(parents=True, exist_ok=True)
                (base / rel).write_text(text)
            with mock.patch.dict('os.environ', {'STORAGEFORGE_EDGE_EXIT_RUN': str(Path(d) / 'run'), 'STORAGEFORGE_EDGE_EXIT_LOGS': str(Path(d) / 'logs')}):
                ok, said = ex.check(Path(d) / 'set', Path(d) / 'state', firewall_rights=False)
        self.assertFalse(ok)
        self.assertIn('open resolver', said)


# ── the firewall ────────────────────────────────────────────────────
class Firewall(unittest.TestCase):
    CLIENTS = {'iface': 'sfc-0123abcd', 'address': '172.29.160.1', 'range': '172.29.160.0/20', 'port': 51821, 'tcp': [853], 'udp': []}

    def ruleset(self, public: bool, gate=None):
        return cn.nft_ruleset({'iface': 'sfe-0123abcd', 'wg_port': 51820, 'gate': gate, 'stream': [], 'targets': [], 'controller': [],
                               'clients': self.CLIENTS, 'dns_public': public})

    def test_853_on_the_client_interface_and_to_everyone_only_when_published(self):
        text = self.ruleset(False, gate=([], []))
        self.assertRegex(text, r'iifname "sfc-0123abcd" ip daddr 172\.29\.160\.1 tcp dport \{[^}]*\b853\b')
        self.assertNotRegex(text, r'\n\t\ttcp dport 853 counter accept', 'not published: 853 is not open on the public address')
        pub = self.ruleset(True)
        self.assertRegex(pub, r'\n\t\ttcp dport 853 counter accept comment "the remote devices\' DNS over TLS, published')

    @unittest.skipUnless(nft_namespace(), 'needs nft and unprivileged network namespaces')
    def test_nft_takes_both(self):
        for public in (False, True):
            with tempfile.TemporaryDirectory() as d:
                Path(d, 'fw.nft').write_text(self.ruleset(public))
                p = subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', f'{d}/fw.nft'], capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)

    def test_the_dnat_step_forwards_853_only_when_asked(self):
        from storageforge_edge import composefiles
        self.assertNotIn('dport 853', composefiles.dnat_ruleset('vmbr0', '10.10.10.20', '51820'))
        self.assertIn('tcp dport 853 counter name "forwarded" dnat to 10.10.10.20:853', composefiles.dnat_ruleset('vmbr0', '10.10.10.20', '51820', dot=True))
        self.assertNotIn('853', composefiles.exit_compose('', 'storageforge-edgeexit:0.6.12', 51820))
        self.assertIn('"853:853/tcp"', composefiles.exit_compose('', 'storageforge-edgeexit:0.6.12', 51820, dot=True))


# ── the device's side: profile and lines ────────────────────────────
class Profile(unittest.TestCase):
    URL = 'https://dns.edge.internal/dns-query/abcdefghijklmnopqrstuvwxyz234567'

    def ca(self) -> str:
        with tempfile.TemporaryDirectory() as d:
            exitdoh.ensure_cert(Path(d), 'dns.edge.internal')
            return (Path(d) / exitdoh.CA_DIR / 'ca.pem').read_text()

    def test_the_apple_profile_is_dns_over_https_with_the_split_domains_and_the_authority(self):
        text = devicedns.mobileconfig('alex-phone', self.URL, ['172.29.160.1'], ['edge.internal', 'home.example.org'], self.ca())
        p = plistlib.loads(text.encode())
        self.assertEqual(p['PayloadType'], 'Configuration')
        kinds = {c['PayloadType']: c for c in p['PayloadContent']}
        dns = kinds['com.apple.dnsSettings.managed']['DNSSettings']
        self.assertEqual(dns['DNSProtocol'], 'HTTPS')
        self.assertEqual(dns['ServerURL'], self.URL)
        self.assertEqual(dns['ServerAddresses'], ['172.29.160.1'])
        self.assertEqual(dns['SupplementalMatchDomains'], ['edge.internal', 'home.example.org'],
                         'through the tunnel only: the other names stay with the device\'s own DNS')
        root = kinds['com.apple.security.root']
        from cryptography import x509
        cert = x509.load_der_x509_certificate(root['PayloadContent'])
        self.assertTrue(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual(len({c['PayloadUUID'] for c in p['PayloadContent']} | {p['PayloadUUID']}), 3)

    def test_published_it_takes_every_name_and_needs_no_authority_from_acme(self):
        p = plistlib.loads(devicedns.mobileconfig('alex-phone', self.URL, ['203.0.113.7'], [], None).encode())
        self.assertEqual([c['PayloadType'] for c in p['PayloadContent']], ['com.apple.dnsSettings.managed'])
        self.assertNotIn('SupplementalMatchDomains', p['PayloadContent'][0]['DNSSettings'])

    def test_nothing_a_device_sees_names_a_product(self):
        texts = [devicedns.mobileconfig('alex-phone', self.URL, ['172.29.160.1'], ['edge.internal'], self.ca()),
                 devicedns.android_text('t.dns.edge.internal', False, 'private'), devicedns.windows_text(self.URL, '172.29.160.1', '203.0.113.7'),
                 devicedns.linux_text('t.dns.edge.internal', '172.29.160.1', ['edge.internal'], 'private'),
                 cn.dns_http_conf(Compile.DNS, CLIENT)]
        for t in texts:
            self.assertIsNone(PRODUCT.search(t), t[:200])

    def test_the_lines_for_android_windows_and_linux(self):
        self.assertIn('    tok.dns.home.example.org', devicedns.android_text('tok.dns.home.example.org', True, 'acme'))
        self.assertIn('Always-on VPN', devicedns.android_text('tok.dns.edge.internal', False, 'acme'), 'tunnel only: said what happens when it is down')
        self.assertIn('authorities it ships with', devicedns.android_text('tok.dns.edge.internal', True, 'private'))
        w = devicedns.windows_text(self.URL, '172.29.160.1', None)
        self.assertIn(f'Add-DnsClientDohServerAddress -ServerAddress 172.29.160.1 -DohTemplate {self.URL} -AllowFallbackToUdp $False', w)
        lx = devicedns.linux_text('tok.dns.edge.internal', '172.29.160.1', ['edge.internal'], 'acme')
        self.assertIn('PostUp = resolvectl dns %i 172.29.160.1#tok.dns.edge.internal', lx)
        self.assertIn('PostUp = resolvectl dnsovertls %i yes', lx)
        self.assertIn('PostUp = resolvectl domain %i ~edge.internal', lx)


# ── the exit's own authority ────────────────────────────────────────
class Authority(unittest.TestCase):
    def test_name_constrained_and_signing_only_that_name(self):
        from cryptography import x509
        with tempfile.TemporaryDirectory() as d:
            certs = Path(d)
            self.assertIn('authority', exitdoh.ensure_cert(certs, 'dns.edge.internal'))
            self.assertIsNone(exitdoh.ensure_cert(certs, 'dns.edge.internal'), 'made once')
            ca = x509.load_pem_x509_certificate((certs / exitdoh.CA_DIR / 'ca.pem').read_bytes())
            nc = ca.extensions.get_extension_for_class(x509.NameConstraints)
            self.assertTrue(nc.critical)
            self.assertEqual(nc.value.permitted_subtrees, [x509.DNSName('dns.edge.internal')])
            self.assertEqual(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length, 0)
            chain = (certs / 'dns.edge.internal' / 'fullchain.pem').read_bytes()
            leaf = x509.load_pem_x509_certificates(chain)[0]
            leaf.verify_directly_issued_by(ca)
            self.assertEqual(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName),
                             ['dns.edge.internal', '*.dns.edge.internal'])
            self.assertEqual((certs / exitdoh.CA_DIR / 'ca.key').stat().st_mode & 0o777, 0o600)
            # another name: a new authority, limited to it
            exitdoh.ensure_cert(certs, 'dns.home.example.org')
            ca2 = x509.load_pem_x509_certificate((certs / exitdoh.CA_DIR / 'ca.pem').read_bytes())
            self.assertNotEqual(ca.serial_number, ca2.serial_number)
            self.assertIsNone(exitdoh.ca_pem(certs, 'dns.edge.internal'))
            self.assertTrue(exitdoh.ca_pem(certs, 'dns.home.example.org').startswith('-----BEGIN CERTIFICATE-----'))

    def test_a_client_trusting_the_authority_verifies_the_name_and_python_refuses_another(self):
        with tempfile.TemporaryDirectory() as d:
            certs = Path(d)
            exitdoh.ensure_cert(certs, 'dns.edge.internal')
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certs / 'dns.edge.internal' / 'fullchain.pem', certs / 'dns.edge.internal' / 'key.pem')
            cli = ssl.create_default_context(cafile=str(certs / exitdoh.CA_DIR / 'ca.pem'))
            for name, good in (('abcdefghijklmnopqrstuvwxyz234567.dns.edge.internal', True), ('dns.edge.internal', True), ('nas.edge.internal', False)):
                with socket.socket() as ls:
                    ls.bind(('127.0.0.1', 0))
                    ls.listen(1)
                    import threading

                    def serve():
                        c, _ = ls.accept()
                        try:
                            with ctx.wrap_socket(c, server_side=True):
                                pass
                        except (ssl.SSLError, OSError):
                            pass
                    threading.Thread(target=serve, daemon=True).start()
                    with socket.create_connection(ls.getsockname()) as raw:
                        if good:
                            with cli.wrap_socket(raw, server_hostname=name):
                                pass
                        else:
                            with self.assertRaises(ssl.SSLCertVerificationError):
                                cli.wrap_socket(raw, server_hostname=name)


# ── the exit's listeners, as nginx hands them questions ─────────────
class Listeners(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, self.tmp, True)
        self.r = clientdns.Resolver(servers=['127.0.0.1'])
        self.assertIn('answers', self.r.sync({'address': '127.0.0.1', 'range': '127.0.0.0/8',
                                              'names': {'nas.edge.internal': '172.29.160.1'}}, free_port()))
        self.addCleanup(self.r.stop)
        self.r.service = 'dns.edge.internal'
        self.token = devicedns.make_token()
        exitdoh.ensure_cert(self.tmp / 'certs', 'dns.edge.internal')
        self.doh, self.dot = free_port(), free_port()
        env = mock.patch.dict('os.environ', {'STORAGEFORGE_EDGE_EXIT_DOH_PORT': str(self.doh), 'STORAGEFORGE_EDGE_EXIT_DOT_PORT': str(self.dot)})
        env.start()
        self.addCleanup(env.stop)
        self.svc = exitdoh.Service(self.r, self.tmp / 'certs', self.tmp / 'logs')
        self.addCleanup(self.svc.stop)
        self.sync()

    def sync(self, **more):
        self.svc.cfg = None
        self.svc.stop()
        said = self.svc.sync(doh_cfg(tokens={devicedns.token_hash(self.token): 'alex-phone'}, **more), {'address': '127.0.0.1', 'range': '127.0.0.0/8'})
        self.assertIn('answers', said)

    def get(self, path, packet, via='client', src='127.0.0.2', post=False):
        url = f'http://127.0.0.1:{self.doh}{path}'
        if post:
            req = urllib.request.Request(url, data=packet, method='POST', headers={'Content-Type': 'application/dns-message'})
        else:
            req = urllib.request.Request(url + '?dns=' + base64.urlsafe_b64encode(packet).decode().rstrip('='))
        req.add_header('X-Real-IP', src)
        req.add_header('X-Sfe-Via', via)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.headers.get('Content-Type'), r.read()
        except urllib.error.HTTPError as e:
            return e.code, None, b''

    def dot_ask(self, sni, packet, src='127.0.0.2', dst='127.0.0.1'):
        ctx = ssl.create_default_context(cafile=str(self.tmp / 'certs' / exitdoh.CA_DIR / 'ca.pem'))
        with socket.create_connection(('127.0.0.1', self.dot), timeout=5) as raw:
            raw.sendall(f'PROXY TCP4 {src} {dst} 40000 853\r\n'.encode())
            with ctx.wrap_socket(raw, server_hostname=sni) as t:
                t.sendall(struct.pack('!H', len(packet)) + packet)
                head = t.recv(2)
                if len(head) < 2:
                    return None
                n = struct.unpack('!H', head)[0]
                data = b''
                while len(data) < n:
                    data += t.recv(n - len(data))
                return data, t.version()

    def test_doh_get_and_post_answer_with_the_devices_token(self):
        for post in (False, True):
            status, ctype, body = self.get(f'/dns-query/{self.token}', query('nas.edge.internal', ident=0), post=post)
            self.assertEqual((status, ctype), (200, 'application/dns-message'))
            self.assertEqual(a_of(body), '172.29.160.1')
        status, _, body = self.get(f'/dns-query/{self.token}', query(f'{self.token}.dns.edge.internal'))
        self.assertEqual(a_of(body), '127.0.0.1', 'its own name, and a token\'s label under it, are the exit\'s client address')

    def test_a_wrong_or_missing_token_is_refused(self):
        for path in ('/dns-query', f'/dns-query/{devicedns.make_token()}'):
            self.assertEqual(self.get(path, query('nas.edge.internal'))[0], 403)
        self.assertEqual(self.get('/dns-query/NOTATOKEN', query('nas.edge.internal'))[0], 404)
        self.assertEqual(self.get(f'/dns-query/{self.token}', query('nas.edge.internal'), src='10.9.9.9')[0], 403,
                         'the client address answers the client network only')

    def test_the_public_address_answers_only_when_published_and_only_with_a_token(self):
        self.assertEqual(self.get(f'/dns-query/{self.token}', query('nas.edge.internal'), via='public', src='198.51.100.4')[0], 403)
        self.sync(public=True)
        self.assertEqual(self.get(f'/dns-query/{self.token}', query('nas.edge.internal'), via='public', src='198.51.100.4')[0], 200)
        self.assertEqual(self.get('/dns-query', query('nas.edge.internal'), via='public', src='198.51.100.4')[0], 403)

    def test_tunnel_only_takes_the_devices_address_and_never_publishes(self):
        self.sync(auth='tunnel')
        status, _, body = self.get('/dns-query', query('nas.edge.internal'), src='127.0.0.2')
        self.assertEqual((status, a_of(body)), (200, '172.29.160.1'))
        self.assertEqual(self.get('/dns-query', query('nas.edge.internal'), src='127.0.0.9')[0], 403, 'no device has that address')

    def test_dot_answers_with_the_token_in_the_name_and_closes_without_it(self):
        got, version = self.dot_ask(f'{self.token}.dns.edge.internal', query('nas.edge.internal', ident=7))
        self.assertEqual(struct.unpack('!H', got[:2])[0], 7)
        self.assertEqual(a_of(got), '172.29.160.1')
        self.assertIn(version, ('TLSv1.3', 'TLSv1.2'))
        for sni, dst in (('dns.edge.internal', '127.0.0.1'), (f'{devicedns.make_token()}.dns.edge.internal', '127.0.0.1'),
                         (f'{self.token}.dns.edge.internal', '203.0.113.7')):          # the last: the public address, not published
            self.assertTrue(self.dot_refused(sni, query('nas.edge.internal'), dst=dst), (sni, dst))

    def dot_refused(self, sni, packet, dst) -> bool:
        """Closed without an answer: before or after the handshake, cleanly or with a reset."""
        try:
            return self.dot_ask(sni, packet, dst=dst) is None
        except (ssl.SSLError, ConnectionError):
            return True

    def test_counts_per_device_and_no_name_unless_asked(self):
        self.get(f'/dns-query/{self.token}', query('nas.edge.internal'))
        self.get(f'/dns-query/{self.token}', query('nope.edge.internal'))
        self.get('/dns-query', query('nas.edge.internal'))
        self.assertEqual(self.svc.flush(force=True), 2)
        lines = [json.loads(x) for x in (self.tmp / 'logs' / 'dns.json').read_text().splitlines()]
        by = {x['device']: x for x in lines}
        self.assertEqual((by['alex-phone']['queries'], by['alex-phone']['nxdomain']), (2, 1))
        self.assertEqual((by['-']['queries'], by['-']['refused']), (1, 1))
        text = (self.tmp / 'logs' / 'dns.json').read_text()
        self.assertNotIn('nas.edge.internal', text, 'counts only')
        self.assertNotIn(self.token, text)
        self.assertNotIn('127.0.0.2', text, 'never an address')
        self.sync(log={'names': True, 'keep_days': 3})
        self.get(f'/dns-query/{self.token}', query('nas.edge.internal'))
        self.svc.flush(force=True)
        names = [json.loads(x) for x in (self.tmp / 'logs' / 'dns.json').read_text().splitlines() if '"kind": "name"' in x]
        self.assertEqual([(n['device'], n['name'], n['rcode']) for n in names], [('alex-phone', 'nas.edge.internal', '0')])
        self.assertNotIn(self.token, (self.tmp / 'logs' / 'dns.json').read_text())
        for x in [json.loads(x) for x in (self.tmp / 'logs' / 'dns.json').read_text().splitlines()]:
            self.assertIsNotNone(logship.clean('dns', x))


class Rotation(unittest.TestCase):
    def test_the_dns_log_is_kept_its_own_days(self):
        import datetime as dt
        with tempfile.TemporaryDirectory() as d, mock.patch.dict('os.environ', {'STORAGEFORGE_EDGE_EXIT_LOGS': d,
                                                                                'STORAGEFORGE_EDGE_EXIT_RUN': str(Path(d) / 'run')}):
            today = dt.date(2026, 12, 12)
            for name in ('dns.json', 'access.json'):
                for back in (2, 5, 10):
                    Path(d, f'{name}.{(today - dt.timedelta(days=back)).isoformat()}').write_text('{}\n')
            ex.rotate_logs(today, dns_keep=3)
            left = sorted(p.name for p in Path(d).iterdir() if p.is_file())
        self.assertEqual([n for n in left if n.startswith('dns.json')], ['dns.json.2026-12-10'])
        self.assertEqual(len([n for n in left if n.startswith('access.json')]), 3, 'the other logs keep their 14 days')


# ── the controller: plans, the bundle, the logs ─────────────────────
class Plans(DeviceCase):
    def turn_on(self, **more):
        return self.plan('dns-client-set', exit='exit1', on=True, **more)

    def doh_json(self, node='exit1'):
        f = self.exit_files(node).get(f'exit/{devicedns.FILE}')
        return (json.loads(f['content']), f['mode']) if f else (None, None)

    def test_off_until_a_plan_turns_it_on(self):
        self.add()
        self.assertIsNone(self.doh_json()[0])
        self.refused('dns-client-set', 'changes nothing', exit='exit1', on=False)
        self.refused('dns-client-set', 'no client network', exit='exit2', on=True)
        done = self.turn_on()
        self.assertTrue(done['published'])
        cfg, mode = self.doh_json()
        self.assertEqual((cfg['name'], cfg['auth'], cfg['public'], cfg['cert']['kind']), ('dns.edge.internal', 'token', False, 'private'))
        self.assertEqual(mode, 0o600)
        files = self.exit_files()
        self.assertIn('exit/http/_dns.conf', files)
        self.assertIn('exit/stream/_dns.conf', files)
        fw = json.loads(files['exit/firewall.json']['content'])
        self.assertIn(853, fw['clients']['tcp'])
        self.assertFalse(fw['dns_public'])
        certs = json.loads(files['exit/certs.json']['content'])['domains']
        self.assertIn({'domain': 'dns.edge.internal', 'names': ['dns.edge.internal', '*.dns.edge.internal'], 'role': 'private', 'private': True,
                       'dns_ca': True}, certs)
        self.assertEqual(plans.PERMISSION['dns-client-set'], 'settings')
        self.assertIn(('authelia:alice', 'dns-client-set', 'ok'), self.e.audit())

    def test_a_device_added_gets_its_token_once_and_only_its_hash_is_kept(self):
        self.add(name='first')
        self.turn_on()
        done = self.add(make=True)
        d = done['shown_once']['device']['dns']
        token = re.fullmatch(r'https://dns\.edge\.internal/dns-query/([a-z2-7]{32})', d['doh_url'])[1]
        self.assertEqual(d['dot_host'], f'{token}.dns.edge.internal')
        self.assertTrue(d['token_included'])
        self.assertTrue(d['qr_svg'].startswith('<svg'))
        self.assertIn(token, d['mobileconfig'])
        dump = self.dump()
        self.assertNotIn(token, dump, 'never kept: not in the database, the audit log or the plan')
        self.assertIn(devicedns.token_hash(token), dump)
        self.assertNotIn(token, json.dumps(done['plan']))
        cfg, _ = self.doh_json()
        self.assertEqual(cfg['tokens'], {devicedns.token_hash(token): 'alex-phone'}, 'the device added before has no token until it is given one')
        self.assertNotIn(token, json.dumps(self.exit_files()))

    def test_a_new_token_replaces_the_old_and_revoking_the_device_takes_it_away(self):
        self.add()
        self.turn_on()
        t1 = re.search(r'/dns-query/(\w+)', self.plan('dns-client-token', device='alex-phone')['shown_once']['device_dns']['doh_url'])[1]
        t2 = re.search(r'/dns-query/(\w+)', self.plan('dns-client-token', device='alex-phone')['shown_once']['device_dns']['doh_url'])[1]
        self.assertNotEqual(t1, t2)
        self.assertEqual(self.doh_json()[0]['tokens'], {devicedns.token_hash(t2): 'alex-phone'}, 'the old token stops working')
        self.assertIn(('authelia:alice', 'dns-client-token', 'ok'), self.e.audit())
        audit = json.dumps(self.e.audit())
        self.assertNotIn(t2, audit)
        self.plan('device-revoke', name='alex-phone')
        self.assertEqual(self.doh_json()[0]['tokens'], {}, 'revoked with the device')
        with self.e.ctl.connect() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM edge_devices WHERE dns_token IS NOT NULL').fetchone()[0], 0)
        self.assertNotIn(devicedns.token_hash(t2), json.dumps(self.exit_files()), 'the bundles published before keep it: a hash nothing matches')
        self.refused('dns-client-token', 'no device', device='alex-phone')

    def test_publishing_needs_a_token_and_opens_853_and_443_to_everyone(self):
        self.add()
        self.refused('dns-client-set', 'open resolver', exit='exit1', on=True, publish=True, auth='tunnel')
        self.turn_on(auth='tunnel')
        self.refused('dns-client-set', 'open resolver', exit='exit1', publish=True)
        self.plan('dns-client-set', exit='exit1', publish=True, auth='token')
        fw = json.loads(self.exit_files()['exit/firewall.json']['content'])
        self.assertTrue(fw['dns_public'])
        self.assertIsNotNone(fw['gate'], 'the gate stays for the stream ports: nft_ruleset opens 443 and 853 by dns_public')
        self.assertIn('    listen 443 ssl;', self.exit_files()['exit/http/_dns.conf']['content'])
        self.assertTrue(self.doh_json()[0]['public'])

    def test_a_zone_kept_here_and_the_refusals(self):
        self.add()
        self.refused('dns-client-set', 'not a domain kept here', exit='exit1', on=True, zone='nowhere.example')
        self.refused('dns-client-set', 'keep_days', exit='exit1', on=True, keep_days=30)
        self.refused('dns-client-set', 'address#name', exit='exit1', on=True, upstream=['9.9.9.9'])
        done = self.turn_on(upstream=['9.9.9.9#dns.quad9.net', '[2620:fe::fe]:853#dns.quad9.net'])
        self.assertEqual(self.doh_json()[0]['upstream'], [{'address': '9.9.9.9', 'port': 853, 'name': 'dns.quad9.net'},
                                                          {'address': '2620:fe::fe', 'port': 853, 'name': 'dns.quad9.net'}])
        self.assertIn('over DNS over TLS', json.dumps(done['plan']['changes']))
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'devices\' DNS name'):
            plans.make(self.e.ctl, conn, 'resource-add', {'name': 'dns', 'domain': 'dns.example.org'}, 'authelia:alice', ALL)
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'DNS over TLS'):
            plans.make(self.e.ctl, conn, 'resource-add', {'name': 'tls', 'domain': 'tls.example.org', 'protocol': 'tcp', 'port': 853,
                                                          'audience': 'public'}, 'authelia:alice', ALL)

    def test_a_resource_named_dns_is_refused_only_while_it_would_take_the_devices_name(self):
        self.add()
        with self.e.ctl.connect() as conn:
            plans.make(self.e.ctl, conn, 'resource-add', {'name': 'dns', 'domain': 'dns.example.org'}, 'authelia:alice', ALL)
        self.turn_on()
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'devices\' DNS name'):
            plans.make(self.e.ctl, conn, 'resource-add', {'name': 'dns', 'domain': 'dns.example.org'}, 'authelia:alice', ALL)

    def test_an_internal_domain_under_an_external_one_gets_its_certificate_over_dns01(self):
        from storageforge_edge import edgedns
        self.add()
        with self.e.ctl.connect() as conn:
            conn.execute("INSERT INTO edge_domains (name, kind, hosting, created_at, created_by) VALUES ('example.org', 'external', 'provider', 0, 't')")
            conn.execute("INSERT INTO edge_domains (name, kind, hosting, created_at, created_by) VALUES ('home.example.org', 'internal', 'exits', 0, 't')")
            conn.commit()
        self.turn_on(zone='home.example.org')
        with self.e.ctl.connect() as conn:
            self.assertIn({'domain': 'dns.home.example.org', 'names': ['dns.home.example.org', '*.dns.home.example.org'], 'zone': 'example.org'},
                          edgedns.dns_certs(conn, 'exit1'))
        cfg, _ = self.doh_json()
        self.assertEqual(cfg['cert']['kind'], 'acme')
        certs = json.loads(self.exit_files()['exit/certs.json']['content'])['domains']
        self.assertTrue(any(c['domain'] == 'dns.home.example.org' and c.get('dns') for c in certs), 'issued over DNS-01')
        self.assertFalse(any(c.get('dns_ca') for c in certs))

    def test_logs_counts_and_names_only_where_names_are_on_and_deleted_when_turned_off(self):
        self.add()
        self.turn_on()
        now = int(time.time())
        lines = [{'kind': 'counts', 'at': now, 'device': 'alex-phone', 'queries': 5, 'nxdomain': 1, 'refused': 0, 'servfail': 0},
                 {'kind': 'name', 'at': now, 'device': 'alex-phone', 'name': 'nas.edge.internal', 'type': '1', 'rcode': '0'}]
        with self.e.ctl.connect() as conn:
            self.assertEqual(devicedns.take_logs(conn, 'exit1', lines, now), 1, 'names off: the name is not kept')
            self.assertEqual(devicedns.counts(conn)[0]['queries'], 5)
            conn.commit()
        self.plan('dns-client-set', exit='exit1', log_names=True)
        with self.e.ctl.connect() as conn:
            devicedns.take_logs(conn, 'exit1', lines, now)
            conn.commit()
            self.assertEqual(devicedns.names(conn)[0]['name'], 'nas.edge.internal')
            self.assertEqual(devicedns.counts(conn)[0]['queries'], 10)
        self.plan('dns-client-set', exit='exit1', log_names=False)
        with self.e.ctl.connect() as conn:
            self.assertEqual(devicedns.names(conn), [], 'turning names off deletes the names kept')
        data = self.e.browser('vera', 'viewer').get('/api/devices').get_json()
        self.assertEqual(data['dns']['exits'][0]['exit'], 'exit1')
        self.assertEqual(self.e.browser('vera', 'viewer').get('/api/dns-names').status_code, 403, 'names are for those who read the audit')

    def test_the_crypto_inventory_lists_it(self):
        self.add()
        self.turn_on()
        with self.e.ctl.connect() as conn:
            rows = {r['id']: r for r in inventory.inventory(self.e.ctl, conn)['rows']}
        self.assertEqual(rows['device-dns-tls']['status'], 'classical-exception')
        self.assertIn('exit1', rows['device-dns-tls']['detail'])
        self.assertIn('exit1', rows['device-dns-ca']['detail'])
        self.assertEqual(rows['device-dns-tokens']['status'], 'pq')


if __name__ == '__main__':
    unittest.main()
