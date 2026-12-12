"""TLS for the edge controller's web page and API: its certificate, the server that speaks it, and what nodes pin.

    <tls>/tls.crt        the certificate browsers and nodes see, PEM. Made at init (self-signed), or yours (storageforge-edge tls use)
    <tls>/tls.key        its private key, PEM, 0600
    <tls>/internal.crt   the certificate of the services behind the reverse proxy (compose: the controller and Authelia), and the
    <tls>/internal.key   only one the proxy and the controller trust for them, so every hop inside is TLS 1.3 with the same
                         hybrid groups too, never plain HTTP

<tls> is $STORAGEFORGE_EDGE_TLS_DIR, the data folder by default; the compose file gives it a volume of its own, which the proxy
reads and nothing else of the data folder is in.

**The key exchange** is the part a quantum computer would break later from a recording, so it is the part that is post-quantum, as
the main controller's proxy is (docker/nginx.conf): hybrid groups first, X25519MLKEM768 then SecP384r1MLKEM1024 and
SecP256r1MLKEM768, with the classical groups after them for a client that has none. A Python whose ssl module can set the list
(SSLContext.set_groups, Python 3.15) is given it; the image's Python 3.14 and the tests' 3.13 cannot, and keep OpenSSL 3.5's
defaults, which put X25519MLKEM768 first. TLS 1.3 only: no hybrid group exists for 1.2, so 1.2 could only ever be classical.
`storageforge-edge tls check` (and serve, once it is up) asks openssl what the server negotiates when offered what StorageForge's
clients offer, and keeps the answer for the crypto inventory (inventory.py).

**The certificate** is ECDSA P-256, self-signed, as the main controller's is (docker/init-volumes.sh): no browser accepts a
post-quantum certificate yet. That is a listed classical-no-pq row of the inventory. Nodes do not trust it on its own: the
controller signs a statement naming the certificate's SHA-256 with its hybrid key (Ed25519 with ML-DSA-87), and a node that holds
the token knows that key's fingerprint, so it pins the certificate only when the statement verifies (node.py). A certificate that
changes is pinned again the same way, never on trust.

**The server** is the standard library's WSGI server with a thread per connection, behind ssl. The handshake runs in the
connection's thread with a time limit, so a client that never finishes it holds one thread, not the listener. It is meant for a
management page and a handful of nodes, not for public traffic: the exits' nginx carries that.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import socket
import socketserver
import ssl
import sys
import threading
import time
from pathlib import Path
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import keys

CERT, KEY = 'tls.crt', 'tls.key'
INTERNAL_CERT, INTERNAL_KEY = 'internal.crt', 'internal.key'
INTERNAL_NAMES = ('edge', 'authelia', 'localhost', '127.0.0.1')   # the compose file's service names
DAYS = 825                                  # as the main controller's self-signed certificate
HYBRIDS = ('X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768')
# the server's order, as docker/nginx.conf has it: the hybrids are one tuple and the classical groups a second, so a client that
# offers a hybrid gets it
SERVER_GROUPS = ':'.join(HYBRIDS) + '/X25519:secp384r1:secp256r1'
HANDSHAKE_TIMEOUT = 10
REQUEST_TIMEOUT = 30
MAX_CONNECTIONS = 32
NS_TLS = keys.NS_TLS
PAGE_NAME = 'edge-admin.edge.internal'      # authelia.PAGE_NAME


class TlsError(ValueError):
    pass


# ── the certificate ─────────────────────────────────────────────────
def names_here(extra=()) -> list[str]:
    """The names and addresses a self-signed certificate is made for: loopback, this host's name, extra (STORAGEFORGE_EDGE_TLS_NAMES,
    --tls-name), which is how the address a browser uses gets in when the controller runs in a container, and PAGE_NAME, the name
    remote devices reach the page by through an exit (edgedevices.ADMIN)."""
    short = socket.gethostname().split('.')[0] or 'localhost'
    out = ['localhost', '127.0.0.1', '::1', short]
    for n in [*extra, *os.environ.get('STORAGEFORGE_EDGE_TLS_NAMES', '').replace(',', ' ').split(), PAGE_NAME]:
        n = n.strip()
        if n and n not in out:
            out.append(n)
    return out


def _san(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name.strip('[]')))
    except ValueError:
        if not all(part and len(part) <= 63 for part in name.split('.')) or len(name) > 253:
            raise TlsError(f'{name[:80]!r} is not a host name or an address') from None
        return x509.DNSName(name)


def tls_dir(data_dir) -> Path:
    return Path(os.environ.get('STORAGEFORGE_EDGE_TLS_DIR') or data_dir)


def make_self_signed(folder, names=None, now: float | None = None, cert_name: str = CERT, key_name: str = KEY) -> str:
    """A new self-signed certificate and key in folder (both replaced when there). Returns the certificate's SHA-256."""
    folder = Path(folder)
    names = names or names_here()
    key = ec.generate_private_key(ec.SECP256R1())
    start = dt.datetime.fromtimestamp(now if now is not None else time.time(), dt.timezone.utc) - dt.timedelta(minutes=5)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, (names[3] if len(names) > 3 else names[0])[:64])])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(start + dt.timedelta(days=DAYS))
            .add_extension(x509.SubjectAlternativeName([_san(n) for n in names]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    _replace(folder / key_name, key_pem)
    _replace(folder / cert_name, cert.public_bytes(serialization.Encoding.PEM))
    return fingerprint_of(cert)


def _replace(path: Path, data: bytes) -> None:
    tmp = path.with_name(f'.{path.name}.{os.urandom(4).hex()}')
    keys.write_private(tmp, data)
    os.replace(tmp, path)


def load_cert(path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(Path(path).read_bytes())
    except ValueError as exc:
        raise TlsError(f'{path} is not a PEM certificate: {exc}') from None


def fingerprint_of(cert: x509.Certificate) -> str:
    """SHA-256 of the certificate's DER, lower-case hex: what a node pins and what `openssl x509 -fingerprint -sha256` shows."""
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def colons(fp: str) -> str:
    """The fingerprint as openssl and browsers print it: AB:CD:..."""
    return ':'.join(fp[i:i + 2] for i in range(0, len(fp), 2)).upper()


def use(folder, cert_path, key_path) -> str:
    """Your own certificate and key, copied into the data folder once they are checked to belong together."""
    folder = Path(folder)
    cert = load_cert(cert_path)
    try:
        key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    except (ValueError, TypeError) as exc:
        raise TlsError(f'{key_path} is not an unencrypted PEM private key: {exc}') from None
    pub = serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(serialization.Encoding.DER, pub) != cert.public_key().public_bytes(serialization.Encoding.DER, pub):
        raise TlsError('that key is not the certificate\'s')
    _replace(folder / KEY, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    _replace(folder / CERT, Path(cert_path).read_bytes())
    return fingerprint_of(cert)


def info(folder) -> dict:
    """What the certificate is, for a page, the CLI and the inventory."""
    cert = load_cert(Path(folder) / CERT)
    pub = cert.public_key()
    algorithm = (f'ECDSA {pub.curve.name}' if isinstance(pub, ec.EllipticCurvePublicKey)
                 else f'RSA {pub.key_size}' if hasattr(pub, 'key_size') else type(pub).__name__.replace('PublicKey', ''))
    try:
        names = [str(n.value) for n in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    except x509.ExtensionNotFound:
        names = []
    issuer, subject = cert.issuer.rfc4514_string(), cert.subject.rfc4514_string()
    return {'sha256': fingerprint_of(cert), 'sha256_colons': colons(fingerprint_of(cert)), 'algorithm': algorithm,
            'subject': subject, 'self_signed': issuer == subject, 'names': names,
            'not_after': int(cert.not_valid_after_utc.timestamp()), 'not_before': int(cert.not_valid_before_utc.timestamp())}


# ── the statement nodes pin it by ───────────────────────────────────
def statement(key: keys.HybridKey, cert_fp: str) -> dict:
    """{public, statement, signature}: the certificate's SHA-256, signed with the controller's hybrid key."""
    st = {'purpose': 'tls', 'controller': key.fingerprint, 'sha256': cert_fp}
    return {'public': key.public, 'statement': st, 'signature': key.sign(NS_TLS, keys.canonical(st))}


def check_statement(answer, controller_fp: str, seen_fp: str) -> dict:
    """The controller's public key from a statement, when it is the key controller_fp names, its signature verifies, and the
    certificate it names is seen_fp, the one this connection was made with. TlsError otherwise."""
    if not isinstance(answer, dict) or not isinstance(answer.get('statement'), dict):
        raise TlsError('the controller sent no certificate statement')
    st, public = answer['statement'], answer.get('public')
    try:
        if keys.fingerprint(public) != controller_fp:
            raise TlsError('the certificate statement is signed by another key than the controller\'s')
        keys.verify(public, NS_TLS, keys.canonical(st), answer.get('signature'))
    except keys.EdgeSignError as exc:
        raise TlsError(f'the certificate statement does not verify: {exc}') from None
    if st != {'purpose': 'tls', 'controller': controller_fp, 'sha256': seen_fp}:
        raise TlsError('the certificate this connection met is not the one the controller signed for: someone is in between')
    return public


# ── the server ──────────────────────────────────────────────────────
def server_context(folder, internal: bool = False) -> ssl.SSLContext:
    folder = Path(folder)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(*((folder / INTERNAL_CERT, folder / INTERNAL_KEY) if internal else (folder / CERT, folder / KEY)))
    setter = getattr(ctx, 'set_groups', None)
    if callable(setter):
        try:
            setter(SERVER_GROUPS)
        except (ssl.SSLError, ValueError):
            pass                          # an OpenSSL without the hybrids keeps its own list; the check says what it negotiates
    return ctx


class _Handler(WSGIRequestHandler):
    timeout = REQUEST_TIMEOUT

    def setup(self):
        self.request.settimeout(HANDSHAKE_TIMEOUT)
        self.request.do_handshake()
        super().setup()

    def get_environ(self):
        env = super().get_environ()
        env['HTTPS'] = 'on'                       # wsgiref's ServerHandler reads it for wsgi.url_scheme
        return env

    def log_message(self, fmt, *args):            # a change or a failure, one line: what the main controller logs by default
        try:
            code = str(args[1]) if fmt.startswith('"') and len(args) > 1 else ''
            if getattr(self, 'command', None) in ('GET', 'HEAD') and code.startswith(('2', '3')):
                return
            sys.stderr.write(f'{self.client_address[0]} {getattr(self, "command", "-")} {str(getattr(self, "path", "")).split("?")[0][:200]} {code}\n')
        except Exception:
            pass


class TlsServer(socketserver.ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, ctx: ssl.SSLContext, app):
        self.address_family = socket.AF_INET6 if ':' in address[0] else socket.AF_INET
        self._ctx = ctx
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, _Handler)
        self.set_app(app)

    def get_request(self):
        sock, addr = self.socket.accept()
        return self._ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def process_request(self, request, client_address):
        self._slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, OSError)):
            return                                # a client that left, or spoke no TLS: nothing to say
        super().handle_error(request, client_address)


def make_server(host: str, port: int, folder, app, internal: bool = False) -> TlsServer:
    return TlsServer((host, port), server_context(folder, internal), app)


# ── what it negotiates ──────────────────────────────────────────────
def check(address: str) -> dict:
    """What the server at address negotiates when offered what StorageForge's clients offer: {hybrid, group, note, at}. Asked of
    openssl, as the main controller asks it of the endpoints it reaches (tlspeers.probe)."""
    from storageforge_index import tlspeers
    hybrid, group, note = tlspeers.probe(address)
    return {'hybrid': hybrid, 'group': group, 'note': note, 'address': address, 'at': int(time.time())}


def keep_check(conn, result: dict) -> None:
    from . import store
    store.set_setting(conn, 'tls_check', json.dumps(result, sort_keys=True))
