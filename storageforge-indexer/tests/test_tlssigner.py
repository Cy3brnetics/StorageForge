"""tlssigner.py: the signer service that alone holds the web authority's key and the web certificate's, the deploy-time init that
makes them, the requests the app leaves for it, and what the app reads back (state.json, the authority's certificate)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import datetime
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from storageforge_index import tlssigner, webca

ENV = {'STORAGEFORGE_AUTH_DOMAIN': 'a.lan'}
HOST = {'short': 'box', 'fqdn': '', 'addresses': ['10.0.0.5']}
NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def self_signed(names=('box',), days=825):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'on box')])
    from cryptography.hazmat.primitives import hashes
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(NOW - DAY).not_valid_after(NOW + days * DAY)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sftlssigner-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.webca, self.tls, self.req = self.tmp / 'webca', self.tmp / 'tls', self.tmp / 'tlsreq'
        for d in (self.webca, self.tls, self.req):
            d.mkdir()

    def run_once(self, env=None, now=None, host=HOST):
        return tlssigner.run_once(self.webca, self.tls, self.req, env if env is not None else ENV, now=now, host=host)

    def leaf(self) -> bytes:
        return (self.tls / 'tls_cert').read_bytes()

    def ca(self) -> bytes:
        return (self.webca / 'ca.crt').read_bytes()

    def sans(self) -> set[str]:
        cert = x509.load_pem_x509_certificate(self.leaf())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return set(san.get_values_for_type(x509.DNSName)) | {str(i) for i in san.get_values_for_type(x509.IPAddress)}


class Signer(Base):
    def test_fresh_install_makes_authority_and_leaf(self):
        state = self.run_once()
        self.assertEqual(state['mode'], 'authority')
        self.assertEqual(stat.S_IMODE((self.tls / 'tls_key').stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.webca / 'ca.key').stat().st_mode), 0o600)
        self.assertTrue(webca.is_authority_signed(self.leaf(), self.ca()))
        self.assertEqual((self.req / 'public' / 'ca.crt').read_bytes(), self.ca())
        for where in (self.req, self.tls):
            self.assertEqual([p for p in where.rglob('*') if p.name.startswith('ca.key') or b'PRIVATE' in (p.read_bytes() if p.is_file() and p.name != 'tls_key' else b'')],
                             [], f'no authority key in {where.name}')
        self.assertEqual(state['ca_fingerprint'], webca.fingerprint(self.ca()))
        self.assertEqual(state['leaf_fingerprint'], webca.fingerprint(self.leaf()))
        self.assertEqual(state['uncovered'], [])
        self.assertIsNone(state['error'])
        self.assertEqual(self.sans(), {'a.lan', 'box', 'box.local', 'box.lan', '10.0.0.5'})
        self.assertEqual(json.loads((self.req / 'public' / 'state.json').read_text()), state)
        self.assertEqual(tlssigner.read_state(self.req), state)
        ca = x509.load_pem_x509_certificate(self.ca())
        self.assertEqual(ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, 'a.lan', 'the main sign-in name, no product name')
        # the next run changes nothing
        before = (self.leaf(), self.ca())
        again = self.run_once()
        self.assertEqual((self.leaf(), self.ca()), before)
        self.assertEqual(again['leaf_fingerprint'], state['leaf_fingerprint'])

    def test_existing_self_signed_leaf_is_kept_until_switch(self):
        cert, key = self_signed(('box', 'localhost'))
        (self.tls / 'tls_cert').write_bytes(cert)
        (self.tls / 'tls_key').write_bytes(key)
        for _ in range(2):
            state = self.run_once(env={**ENV, 'STORAGEFORGE_AUTH_DOMAINS': 'b.lan'})
            self.assertEqual(state['mode'], 'self-signed')
            self.assertEqual(((self.tls / 'tls_cert').read_bytes(), (self.tls / 'tls_key').read_bytes()), (cert, key), 'byte for byte')
            self.assertIsNone(state['ca_fingerprint'])
            self.assertEqual(state['leaf_fingerprint'], webca.fingerprint(cert))
            self.assertFalse((self.webca / 'ca.key').exists(), 'no authority is made unasked')
            self.assertFalse((self.req / 'public' / 'ca.crt').exists())
        self.assertEqual(state['uncovered'], ['a.lan', 'b.lan', 'box.local', 'box.lan', '10.0.0.5'], 'what the kept certificate lacks')
        # a reissue of a certificate the authority did not make is refused, and changes nothing
        rid = tlssigner.request(self.req, 'reissue', 'ann')
        state = self.run_once()
        self.assertEqual(self.leaf(), cert)
        self.assertIn('switch', state['error'])
        self.assertEqual(state['last_request'], {**state['last_request'], 'id': rid, 'kind': 'reissue', 'by': 'ann', 'ok': False})
        tlssigner.request(self.req, 'switch', 'ann', label='Acme Lab')
        state = self.run_once()
        self.assertEqual(state['mode'], 'authority')
        self.assertIsNone(state['error'])
        self.assertTrue(state['last_request']['ok'])
        self.assertTrue(webca.is_authority_signed(self.leaf(), self.ca()))
        self.assertNotIn('localhost', self.sans())
        self.assertEqual(x509.load_pem_x509_certificate(self.ca()).subject.rfc4514_string(), 'CN=Acme Lab', "the operator's display name")
        self.assertEqual(list((self.req / 'requests').iterdir()), [], 'done requests are deleted')

    def test_uncovered_name_is_reported_not_signed(self):
        self.run_once()
        leaf, ca_fp = self.leaf(), webca.fingerprint(self.ca())
        state = self.run_once(env={**ENV, 'STORAGEFORGE_AUTH_DOMAINS': 'b.lan'})
        self.assertEqual(self.leaf(), leaf, 'the old certificate keeps serving')
        self.assertEqual(state['uncovered'], ['b.lan'])
        self.assertEqual(state['mode'], 'authority')
        tlssigner.request(self.req, 'new-authority', 'ann')
        state = self.run_once(env={**ENV, 'STORAGEFORGE_AUTH_DOMAINS': 'b.lan'})
        self.assertEqual(state['uncovered'], [])
        self.assertNotEqual(state['ca_fingerprint'], ca_fp)
        self.assertIn('b.lan', self.sans())
        self.assertTrue(webca.is_authority_signed(self.leaf(), self.ca()))
        self.assertEqual((self.req / 'public' / 'ca.crt').read_bytes(), self.ca())

    def test_reissue_before_expiry(self):
        self.run_once()
        leaf = self.leaf()
        self.run_once(now=NOW + 200 * DAY)
        self.assertEqual(self.leaf(), leaf, '197 days left and every name on it: unchanged')
        state = self.run_once(now=NOW + 377 * DAY)
        self.assertNotEqual(self.leaf(), leaf, '20 days left: reissued')
        self.assertEqual(state['leaf_fingerprint'], webca.fingerprint(self.leaf()))
        # and a name the authority covers that the leaf lacks
        short, short_key = webca.sign_leaf(self.ca(), (self.webca / 'ca.key').read_bytes(), ['a.lan'], [])
        (self.tls / 'tls_key').write_bytes(short_key)
        (self.tls / 'tls_cert').write_bytes(short)
        self.run_once()
        self.assertNotEqual(self.leaf(), short)
        self.assertEqual(self.sans(), {'a.lan', 'box', 'box.local', 'box.lan', '10.0.0.5'})
        # a reissue asked for
        leaf = self.leaf()
        tlssigner.request(self.req, 'reissue', 'ann')
        state = self.run_once()
        self.assertNotEqual(self.leaf(), leaf)
        self.assertTrue(state['last_request']['ok'])

    def test_request_files_are_data(self):
        state = self.run_once()
        before = (self.leaf(), self.ca(), (self.tls / 'tls_key').read_bytes())
        reqs = self.req / 'requests'
        (reqs / 'a.json').write_text(json.dumps({'kind': 'rm -rf /', 'by': 'eve'}))
        (reqs / 'b.json').write_text(json.dumps({'kind': 'reissue', 'by': 'eve', 'pad': 'x' * 5000}))
        (reqs / 'c.json').write_text('not json')
        (reqs / 'd.json').write_text(json.dumps({'kind': 'reissue', 'by': 'eve', 'names': ['evil.example']}))
        state = self.run_once()
        self.assertEqual(list(reqs.iterdir()), [], 'each is deleted')
        self.assertEqual((self.leaf(), self.ca(), (self.tls / 'tls_key').read_bytes()), before, 'nothing else changes')
        self.assertIn('request', state['error'])
        self.assertFalse(state['last_request']['ok'])
        with self.assertRaises(ValueError):
            tlssigner.request(self.req, 'unknown', 'ann')

    def test_a_folder_a_link_or_a_fifo_is_refused_removed_and_renewal_goes_on(self):
        self.run_once()
        leaf = self.leaf()
        reqs = self.req / 'requests'
        (reqs / 'empty.json').mkdir()
        (reqs / 'full.json').mkdir()
        (reqs / 'full.json' / 'x').write_text('x')
        (reqs / 'link.json').symlink_to(self.webca / 'ca.key')
        os.mkfifo(reqs / 'fifo.json')
        state = self.run_once(now=NOW + 377 * DAY)
        self.assertEqual([p.name for p in reqs.iterdir() if not p.name.startswith('.refused-')], [], 'each is gone')
        self.assertTrue((self.webca / 'ca.key').exists(), 'the link, not what it points at')
        self.assertNotEqual(self.leaf(), leaf, 'the pass went on to the reissue that was due')
        self.assertEqual(state['leaf_fingerprint'], webca.fingerprint(self.leaf()))
        self.assertEqual(json.loads((self.req / 'public' / 'state.json').read_text()), state)
        self.assertIn('refused', state['error'])
        self.assertNotIn('PRIVATE', json.dumps(state))
        again = self.run_once()
        self.assertEqual(again['last_request'], state['last_request'], 'nothing is read again')

    def test_a_certificate_it_cannot_read_is_kept_and_said(self):
        (self.tls / 'tls_cert').write_text('cert')
        (self.tls / 'tls_key').write_text('key')
        state = self.run_once()
        self.assertEqual(state['mode'], 'self-signed')
        self.assertEqual(self.leaf(), b'cert')
        self.assertIsNone(state['leaf_fingerprint'])
        self.assertIn('could not be read', state['error'])

    def test_a_deleted_leaf_is_signed_again_by_the_same_authority(self):
        self.run_once()
        ca = self.ca()
        (self.tls / 'tls_cert').unlink()
        (self.tls / 'tls_key').unlink()
        state = self.run_once()
        self.assertEqual(self.ca(), ca)
        self.assertTrue(webca.is_authority_signed(self.leaf(), ca))
        self.assertEqual(state['mode'], 'authority')


class Names(unittest.TestCase):
    def test_server_names_follow_today_s_rules_without_localhost_or_the_tailnet(self):
        env = {'STORAGEFORGE_AUTH_DOMAIN': 'SF.home.lan', 'STORAGEFORGE_AUTH_DOMAINS': 'also.home.lan, forge.office.example',
               'STORAGEFORGE_TS_DOMAIN': 'box.tail1234.ts.net', 'STORAGEFORGE_TLS_NAMES': 'nas.home 10.0.0.9,*.home.lan,localhost,127.0.0.1,box.tail1234.ts.net'}
        names, addrs = tlssigner.server_names(env, {'short': 'box', 'fqdn': 'box.example.org', 'addresses': ['10.0.0.5', '::1', 'fe80::1', '2001:db8::5']})
        self.assertEqual(names, ['sf.home.lan', 'also.home.lan', 'forge.office.example', 'nas.home', 'box', 'box.local', 'box.lan', 'box.example.org'])
        self.assertEqual(addrs, ['10.0.0.9', '10.0.0.5', '2001:db8::5'])

    def host_info_seeing(self, v6: str, table: str | None):
        """host_info() on a host whose default routes leave from 192.0.2.50 and v6, with this /proc/net/if_inet6 (None: there is none)."""
        class Probe:
            def __init__(self, family, kind):
                self.family = family
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def connect(self, where):
                pass
            def getsockname(self):
                return ('192.0.2.50', 1) if self.family == tlssigner.socket.AF_INET else (v6, 1, 0, 0)
        tmp = Path(tempfile.mkdtemp(prefix='sfinet6-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / 'if_inet6'
        if table is not None:
            path.write_text(table)
        with mock.patch.object(tlssigner.socket, 'socket', Probe):
            return tlssigner.host_info('box', '', if_inet6=path)['addresses']

    # /proc/net/if_inet6 as a host with IPv6 privacy extensions has it (use_tempaddr=2, as Ubuntu sets): on eth0 a temporary address
    # (flags 0x01), the stable one it was made from (mngtmpaddr, 0x100), an older temporary one now deprecated (0x21), a link-local one
    IF_INET6 = (
        '20010db8000000010000000000aaaa01 02 40 00 01     eth0\n'
        '20010db8000000010000000000000005 02 40 00 100     eth0\n'
        '20010db800000001000000000000dead 02 40 00 21     eth0\n'
        '20010db800000002000000000000000b 03 40 00 00     eth1\n'
        'fe800000000000000000000000000005 02 40 20 80     eth0\n'
        '00000000000000000000000000000001 01 80 10 80       lo\n')

    def test_a_temporary_or_deprecated_ipv6_address_is_left_out_for_the_stable_one_beside_it(self):
        # a temporary address changes every day: an authority made for it would be 'not covered' on the next deploy, every day
        self.assertEqual(self.host_info_seeing('2001:db8:0:1::aa:aa01', self.IF_INET6), ['192.0.2.50', '2001:db8:0:1::5'])
        self.assertEqual(self.host_info_seeing('2001:db8:0:1::dead', self.IF_INET6), ['192.0.2.50', '2001:db8:0:1::5'], 'deprecated too')
        self.assertEqual(self.host_info_seeing('2001:db8:0:1::5', self.IF_INET6), ['192.0.2.50', '2001:db8:0:1::5'], 'a stable one stays')
        only_temp = '20010db8000000010000000000aaaa01 02 40 00 01     eth0\n'
        self.assertEqual(self.host_info_seeing('2001:db8:0:1::aa:aa01', only_temp), ['192.0.2.50'], 'no stable one there: no IPv6 address')
        self.assertEqual(self.host_info_seeing('2001:db8:0:1::aa:aa01', None), ['192.0.2.50', '2001:db8:0:1::aa:aa01'],
                         'no table to tell by: as before')

    def test_label_is_the_operator_s_then_the_sign_in_name_then_the_host(self):
        self.assertEqual(tlssigner.label({'STORAGEFORGE_AUTH_DOMAIN': 'sf.home.lan'}, HOST, 'Acme'), 'Acme')
        self.assertEqual(tlssigner.label({'STORAGEFORGE_AUTH_DOMAIN': 'sf.home.lan'}, HOST, None), 'sf.home.lan')
        self.assertEqual(tlssigner.label({}, HOST, ''), 'box')
        self.assertEqual(len(tlssigner.label({}, HOST, 'x' * 200)), 64)


class Init(Base):
    def test_init_keeps_a_seeded_leaf_and_remembers_the_host(self):
        cert, key = self_signed()
        (self.tls / 'tls_cert').write_bytes(cert)
        (self.tls / 'tls_key').write_bytes(key)
        state = tlssigner.init(self.webca, self.tls, self.req, ENV, host=HOST)
        self.assertEqual(state['mode'], 'self-signed')
        self.assertEqual(self.leaf(), cert)
        self.assertEqual(json.loads((self.webca / 'host.json').read_text()), HOST)
        # the signer, with no network of its own, names the host as init saw it
        tlssigner.request(self.req, 'switch', 'ann')
        tlssigner.run_once(self.webca, self.tls, self.req, ENV)
        self.assertIn('10.0.0.5', self.sans())

    def test_cli_init_and_state(self):
        env = {**os.environ, 'STORAGEFORGE_AUTH_DOMAIN': 'a.lan'}
        for k in ('STORAGEFORGE_AUTH_DOMAINS', 'STORAGEFORGE_TLS_NAMES', 'STORAGEFORGE_TS_DOMAIN'):
            env.pop(k, None)
        r = subprocess.run([os.environ.get('PYTHON', __import__('sys').executable), '-m', 'storageforge_index', 'tls', 'init', '--webca', str(self.webca),
                            '--tls', str(self.tls), '--req', str(self.req), '--hostname', 'box'], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        fp = webca.fingerprint(self.ca())
        self.assertIn(fp, r.stderr)
        self.assertIn('install the authority from Setup or https://a.lan:8443/ca', r.stderr)
        r = subprocess.run([__import__('sys').executable, '-m', 'storageforge_index', 'tls', 'state', '--req', str(self.req)],
                           capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)['ca_fingerprint'], fp)


class App(Base):
    """What the app reads back: the state, the authority for hosts' reports, and the live certificate's end for the alert."""

    def test_read_state_without_a_signer(self):
        self.assertEqual(tlssigner.read_state(self.tmp / 'nowhere'), {})

    def test_reports_trust_the_authority_once_there_is_one(self):
        from storageforge_index import jobs
        cert, key = self_signed()
        (self.tls / 'tls_cert').write_bytes(cert)
        (self.tls / 'tls_key').write_bytes(key)
        pinned = self.tmp / 'pinned.pem'
        pinned.write_bytes(cert)
        env = {'STORAGEFORGE_REPORT_CA_FILE': str(pinned), 'STORAGEFORGE_TLSREQ_DIR': str(self.req)}
        self.run_once()
        with mock.patch.dict(os.environ, env):
            self.assertEqual(jobs.report_ca('https://a.lan:8443'), cert.decode().strip() + '\n', 'self-signed: the certificate itself')
            tlssigner.request(self.req, 'switch', 'ann')
            self.run_once()
            self.assertEqual(jobs.report_ca('https://a.lan:8443'), self.ca().decode().strip() + '\n', 'then the authority, at once')

    def test_the_expiry_alert_watches_the_served_certificate(self):
        from storageforge_index import alerts
        self.run_once()
        ca = self.tmp / 'ca.pem'
        ca.write_bytes(self.ca())       # what init-secrets copies for hosts: ten years
        with mock.patch.dict(os.environ, {'STORAGEFORGE_REPORT_CA_FILE': str(ca), 'STORAGEFORGE_TLSREQ_DIR': str(self.req)}):
            self.assertEqual(alerts.cert_problems(), {})
            state = json.loads((self.req / 'public' / 'state.json').read_text())
            state['leaf_not_after'] = (NOW + 3 * DAY).isoformat()
            (self.req / 'public' / 'state.json').write_text(json.dumps(state))
            self.assertIn('cert-crit', alerts.cert_problems())



@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class ProxyEntrypoint(unittest.TestCase):
    """docker/proxy-entrypoint.c, built here as the image builds it, in front of a stand-in for nginx: a SIGHUP when the certificate
    changes, signals passed on, and nginx's exit status as its own."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfproxyentry-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        src = Path(__file__).resolve().parents[1] / 'docker' / 'proxy-entrypoint.c'
        r = subprocess.run(['cc', '-O2', '-Wall', '-Wextra', '-Werror', '-o', str(self.tmp / 'entry'), str(src)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.cert = self.tmp / 'tls_cert'
        self.cert.write_text('one')
        self.log = self.tmp / 'got'
        fake = self.tmp / 'nginx'
        fake.write_text(f"""#!{__import__('sys').executable}
import signal, sys, time
log = open({str(self.log)!r}, 'a', buffering=1)
signal.signal(signal.SIGHUP, lambda *_: log.write('hup\\n'))
signal.signal(signal.SIGQUIT, lambda *_: sys.exit(3))
log.write('args ' + ' '.join(sys.argv[1:]) + '\\n')
while True:
    time.sleep(0.1)
""")
        fake.chmod(0o755)
        self.fake = fake

    def lines(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def wait(self, cond, timeout=10):
        import time
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if cond():
                return True
            time.sleep(0.1)
        return False

    def test_a_new_certificate_reloads_nginx_and_a_stop_is_passed_on(self):
        import signal
        env = {**os.environ, 'SF_PROXY_WATCH': str(self.cert), 'SF_PROXY_WATCH_SECONDS': '1'}
        p = subprocess.Popen([str(self.tmp / 'entry'), str(self.fake), '-e', '/dev/stderr', '-g', 'daemon off;'], env=env,
                             stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: p.poll() is None and (p.kill(), p.wait(), p.stderr.close()))
        self.assertTrue(self.wait(lambda: self.lines()[:1] == ['args -e /dev/stderr -g daemon off;']), self.lines())
        import time
        time.sleep(2.5)
        self.assertNotIn('hup', self.lines(), 'nothing changed: no reload')
        new = self.tmp / 'new'
        new.write_text('two')
        os.replace(new, self.cert)         # as the signer writes it
        self.assertTrue(self.wait(lambda: self.lines().count('hup') == 1), self.lines())
        time.sleep(2.5)
        self.assertEqual(self.lines().count('hup'), 1, 'once per change')
        p.send_signal(signal.SIGQUIT)
        self.assertEqual(p.wait(10), 3, "nginx's own exit status")
        with p.stderr as err:
            self.assertIn('changed: nginx reloads', err.read())


if __name__ == '__main__':
    unittest.main()
