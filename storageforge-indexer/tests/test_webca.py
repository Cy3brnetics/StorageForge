"""webca.py: the name-constrained web authority, the leaf it signs, and what a device downloads to trust it."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import datetime
import ipaddress
import plistlib
import shutil
import subprocess
import tempfile
from pathlib import Path
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from storageforge_index import webca

NAMES = ['sf.home.lan', 'nas']
ADDRS = ['10.42.0.185']
DAY = datetime.timedelta(days=1)


def make():
    return webca.make_authority(NAMES, ADDRS, 'Home')


class WebCaTests(unittest.TestCase):
    def test_authority_constrains_exact_names(self):
        ca_pem, key_pem = make()
        ca = x509.load_pem_x509_certificate(ca_pem)
        nc = ca.extensions.get_extension_for_class(x509.NameConstraints)
        self.assertTrue(nc.critical)
        self.assertEqual(set(nc.value.permitted_subtrees), {x509.DNSName('sf.home.lan'), x509.DNSName('nas'),
                                                            x509.IPAddress(ipaddress.ip_network('10.42.0.185/32'))})
        self.assertEqual(set(nc.value.excluded_subtrees), {x509.DNSName('.sf.home.lan'), x509.DNSName('.nas')})
        bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        self.assertTrue(bc.ca)
        self.assertEqual(bc.path_length, 0)
        ku = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(ku.key_cert_sign and ku.crl_sign)
        self.assertEqual(ca.subject.rfc4514_string(), 'CN=Home')
        self.assertGreaterEqual(ca.not_valid_after_utc - ca.not_valid_before_utc, 3650 * DAY)
        self.assertIn(b'PRIVATE KEY', key_pem)

    def test_leaf_signed_and_verifies(self):
        ca_pem, key_pem = make()
        leaf_pem, leaf_key = webca.sign_leaf(ca_pem, key_pem, NAMES + ['localhost'], ADDRS + ['127.0.0.1', '::1'])
        self.assertTrue(webca.is_authority_signed(leaf_pem, ca_pem))
        other_ca, _ = webca.make_authority(NAMES, ADDRS, 'Other')
        self.assertFalse(webca.is_authority_signed(leaf_pem, other_ca))
        leaf = x509.load_pem_x509_certificate(leaf_pem)
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(set(san.get_values_for_type(x509.DNSName)), set(NAMES))
        self.assertEqual(set(map(str, san.get_values_for_type(x509.IPAddress))), set(ADDRS))
        self.assertLessEqual(leaf.not_valid_after_utc - leaf.not_valid_before_utc, 398 * DAY)
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        self.assertEqual(list(eku), [ExtendedKeyUsageOID.SERVER_AUTH])
        self.assertFalse(leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertIsNotNone(serialization.load_pem_private_key(leaf_key, None))

    def test_outside_name_raises_not_covered(self):
        ca_pem, key_pem = make()
        with self.assertRaises(webca.NotCovered) as cm:
            webca.sign_leaf(ca_pem, key_pem, ['other.lan'], [])
        self.assertEqual(cm.exception.missing, ['other.lan'])
        self.assertEqual(webca.uncovered(ca_pem, ['other.lan', 'SF.home.lan'], ['10.42.0.186', '10.42.0.185']),
                         ['other.lan', '10.42.0.186'])

    def test_sub_name_is_not_covered(self):
        ca_pem, key_pem = make()
        self.assertEqual(webca.uncovered(ca_pem, ['x.sf.home.lan'], []), ['x.sf.home.lan'])
        with self.assertRaises(webca.NotCovered):
            webca.sign_leaf(ca_pem, key_pem, ['x.sf.home.lan'], [])

    def test_lifetime_is_capped_from_not_before(self):
        ca_pem, key_pem = make()
        leaf = x509.load_pem_x509_certificate(webca.sign_leaf(ca_pem, key_pem, NAMES, ADDRS, days=999)[0])
        self.assertLessEqual(leaf.not_valid_after_utc - leaf.not_valid_before_utc, 398 * DAY)

    def _verifies(self, ca_pem, leaf_pem, name):
        """openssl's own chain check with the authority as the only trust anchor (cryptography's verifier refuses the leading-dot
        constraint form that excludes subdomains, so it cannot judge this authority at all)."""
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'ca.pem').write_bytes(ca_pem)
            Path(d, 'leaf.pem').write_bytes(leaf_pem)
            r = subprocess.run(['openssl', 'verify', '-no-CApath', '-no-CAstore', '-CAfile', f'{d}/ca.pem', '-purpose', 'sslserver',
                                '-verify_hostname', name, f'{d}/leaf.pem'], capture_output=True, text=True)
        return r.returncode == 0

    @unittest.skipUnless(shutil.which('openssl'), 'openssl is needed for a real chain check')
    def test_real_verification_accepts_exact_and_rejects_sub_names(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        ca_pem, key_pem = make()
        good, _ = webca.sign_leaf(ca_pem, key_pem, ['sf.home.lan'], [])
        self.assertTrue(self._verifies(ca_pem, good, 'sf.home.lan'))
        # a stolen authority key signing straight past sign_leaf, for a name under a permitted one
        ca = x509.load_pem_x509_certificate(ca_pem)
        ca_key = serialization.load_pem_private_key(key_pem, None)
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        bad = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'x.sf.home.lan')]))
               .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - DAY).not_valid_after(now + 30 * DAY)
               .add_extension(x509.SubjectAlternativeName([x509.DNSName('x.sf.home.lan')]), critical=False)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
               .sign(ca_key, hashes.SHA256()))
        self.assertFalse(self._verifies(ca_pem, bad.public_bytes(serialization.Encoding.PEM), 'x.sf.home.lan'))

    def test_needs_reissue(self):
        ca_pem, key_pem = make()
        leaf_pem, _ = webca.sign_leaf(ca_pem, key_pem, NAMES, ADDRS, days=90)
        end = x509.load_pem_x509_certificate(leaf_pem).not_valid_after_utc
        self.assertFalse(webca.needs_reissue(leaf_pem, NAMES, ADDRS, now=end - 31 * DAY))
        self.assertTrue(webca.needs_reissue(leaf_pem, NAMES, ADDRS, now=end - 30 * DAY))
        self.assertTrue(webca.needs_reissue(leaf_pem, NAMES, ADDRS, now=end + DAY))
        fresh = end - 80 * DAY
        self.assertFalse(webca.needs_reissue(leaf_pem, NAMES + ['localhost'], ADDRS + ['::1'], now=fresh))
        self.assertTrue(webca.needs_reissue(leaf_pem, NAMES + ['sf.other.lan'], ADDRS, now=fresh))
        self.assertTrue(webca.needs_reissue(leaf_pem, NAMES, ADDRS + ['10.42.0.9'], now=fresh))

    def test_fingerprint(self):
        ca_pem, _ = make()
        fp = webca.fingerprint(ca_pem)
        self.assertRegex(fp, r'^([0-9A-F]{2}:){31}[0-9A-F]{2}$')

    def test_exports(self):
        ca_pem, _ = make()
        out = webca.exports(ca_pem, 'Home')
        der = x509.load_pem_x509_certificate(ca_pem).public_bytes(serialization.Encoding.DER)
        self.assertEqual({k: v[0] for k, v in out.items()},
                         {'crt': 'application/x-x509-ca-cert', 'cer': 'application/pkix-cert',
                          'mobileconfig': 'application/x-apple-aspen-config'})
        self.assertEqual(out['crt'][1], ca_pem)
        self.assertEqual(out['cer'][1], der)
        self.assertEqual(x509.load_der_x509_certificate(out['cer'][1]).subject.rfc4514_string(), 'CN=Home')
        profile = plistlib.loads(out['mobileconfig'][1])
        inner = profile['PayloadContent'][0]
        self.assertEqual(inner['PayloadType'], 'com.apple.security.root')
        self.assertEqual(inner['PayloadContent'], der)
        for _, data in out.values():
            self.assertNotIn(b'storageforge', data.lower())


if __name__ == '__main__':
    unittest.main()
