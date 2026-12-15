"""The web authority: a certificate authority made once for this server, constrained to the names and addresses the server goes by,
and the web certificate (the leaf) it signs. A device that trusts the authority trusts it for those names and nothing else: a
browser refuses a certificate it signs for any other name.

Classical on purpose (ECDSA P-256): browsers accept no post-quantum certificates. A recorded exception in cryptoinventory.py
(web-authority). Pure functions over PEM bytes: whoever calls them holds the keys. The app never does; the signer service does.

Names are matched exactly (DNS case-insensitively, addresses by value): a name inside a covered name is not covered.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import plistlib
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

AUTHORITY_DAYS = 3650
LEAF_DAYS = 397
LEAF_MAX_DAYS = 398
RENEW_DAYS = 30
_SKEW = datetime.timedelta(minutes=5)
_DROPPED = {'localhost'}


class NotCovered(Exception):
    """A name or address outside the authority's constraints. .missing lists them, as the caller gave them."""

    def __init__(self, missing: list[str]):
        super().__init__('not covered by the authority: ' + ', '.join(missing))
        self.missing = list(missing)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _clean(names, addresses) -> tuple[list[str], list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    """The names and addresses a certificate may carry: localhost and loopback are dropped, repeats too. Order is kept."""
    dns: list[str] = []
    for n in names or ():
        n = str(n).strip().rstrip('.')
        if n and n.lower() not in _DROPPED and n.lower() not in (d.lower() for d in dns):
            dns.append(n)
    ips = []
    for a in addresses or ():
        ip = ipaddress.ip_address(str(a).strip())
        if not ip.is_loopback and ip not in ips:
            ips.append(ip)
    return dns, ips


def _ec_key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def make_authority(names: list[str], addresses: list[str], label: str) -> tuple[bytes, bytes]:
    """(certificate PEM, key PEM) of a self-signed authority, ten years, that may sign only for exactly these names and addresses."""
    dns, ips = _clean(names, addresses)
    if not dns and not ips:
        raise ValueError('an authority needs at least one name or address')
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    permitted = [x509.DNSName(n) for n in dns] + [x509.IPAddress(ipaddress.ip_network(f'{ip}/{ip.max_prefixlen}')) for ip in ips]
    # a permitted DNS name also permits every name under it; the leading-dot form excludes exactly those, so a stolen authority key
    # can vouch for these names and for nothing else
    excluded = [x509.DNSName('.' + n) for n in dns]
    now = _now()
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - _SKEW)
            .not_valid_after(now - _SKEW + datetime.timedelta(days=AUTHORITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
                           critical=True)
            .add_extension(x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=excluded or None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM), _ec_key_pem(key)


def uncovered(ca_cert_pem: bytes, names, addresses) -> list[str]:
    """What the authority would not sign for: names then addresses, as strings, in the order given. localhost and loopback are
    not asked about."""
    ca = x509.load_pem_x509_certificate(ca_cert_pem)
    nc = ca.extensions.get_extension_for_class(x509.NameConstraints).value
    allowed_dns = {s.value.lower() for s in nc.permitted_subtrees if isinstance(s, x509.DNSName)}
    allowed_ip = [s.value for s in nc.permitted_subtrees if isinstance(s, x509.IPAddress)]
    dns, ips = _clean(names, addresses)
    out = [n for n in dns if n.lower() not in allowed_dns]
    out += [str(ip) for ip in ips if not any(ip.version == net.version and ip in net for net in allowed_ip)]
    return out


def sign_leaf(ca_cert_pem: bytes, ca_key_pem: bytes, names: list[str], addresses: list[str], days: int = LEAF_DAYS) -> tuple[bytes, bytes]:
    """(certificate PEM, key PEM) of a web certificate for these names and addresses. NotCovered when the authority does not cover them."""
    dns, ips = _clean(names, addresses)
    if not dns and not ips:
        raise ValueError('a certificate needs at least one name or address')
    missing = uncovered(ca_cert_pem, dns, [str(i) for i in ips])
    if missing:
        raise NotCovered(missing)
    days = min(int(days), LEAF_MAX_DAYS)
    ca = x509.load_pem_x509_certificate(ca_cert_pem)
    ca_key = serialization.load_pem_private_key(ca_key_pem, None)
    key = ec.generate_private_key(ec.SECP256R1())
    now = _now()
    cn = dns[0] if dns else str(ips[0])
    san = [x509.DNSName(n) for n in dns] + [x509.IPAddress(ip) for ip in ips]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - _SKEW)
            .not_valid_after(now - _SKEW + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
                           critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM), _ec_key_pem(key)


def needs_reissue(leaf_pem: bytes, names, addresses, now=None) -> bool:
    """True when the leaf has 30 days or less left, or lacks a name or address that should be on it."""
    leaf = x509.load_pem_x509_certificate(leaf_pem)
    now = now or _now()
    if leaf.not_valid_after_utc - now <= datetime.timedelta(days=RENEW_DAYS):
        return True
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return True
    have_dns = {n.lower() for n in san.get_values_for_type(x509.DNSName)}
    have_ip = set(san.get_values_for_type(x509.IPAddress))
    dns, ips = _clean(names, addresses)
    return any(n.lower() not in have_dns for n in dns) or any(ip not in have_ip for ip in ips)


def fingerprint(cert_pem: bytes) -> str:
    """SHA-256 of the certificate's DER, as colon-separated upper-case hex."""
    der = x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)
    h = hashlib.sha256(der).hexdigest().upper()
    return ':'.join(h[i:i + 2] for i in range(0, len(h), 2))


def exports(ca_cert_pem: bytes, label: str) -> dict[str, tuple[str, bytes]]:
    """What a device downloads to trust the authority: crt (PEM), cer (DER) and an unsigned Apple profile, each with its content type."""
    cert = x509.load_pem_x509_certificate(ca_cert_pem)
    der = cert.public_bytes(serialization.Encoding.DER)
    fp = hashlib.sha256(der).hexdigest()
    ident = f'local.webauthority.{fp[:16]}'
    profile = {
        'PayloadType': 'Configuration', 'PayloadVersion': 1, 'PayloadIdentifier': ident, 'PayloadUUID': str(uuid.uuid5(uuid.NAMESPACE_X500, fp)),
        'PayloadDisplayName': label, 'PayloadDescription': f'Trusts the certificate authority of {label}.', 'PayloadScope': 'System',
        'PayloadContent': [{
            'PayloadType': 'com.apple.security.root', 'PayloadVersion': 1, 'PayloadIdentifier': f'{ident}.root',
            'PayloadUUID': str(uuid.uuid5(uuid.NAMESPACE_X500, fp + 'root')), 'PayloadDisplayName': label, 'PayloadContent': der}],
    }
    return {'crt': ('application/x-x509-ca-cert', ca_cert_pem),
            'cer': ('application/pkix-cert', der),
            'mobileconfig': ('application/x-apple-aspen-config', plistlib.dumps(profile))}


def is_authority_signed(leaf_pem: bytes, ca_cert_pem: bytes) -> bool:
    """True when the authority's key signed this certificate."""
    leaf = x509.load_pem_x509_certificate(leaf_pem)
    ca = x509.load_pem_x509_certificate(ca_cert_pem)
    try:
        leaf.verify_directly_issued_by(ca)
    except Exception:
        return False
    return True
