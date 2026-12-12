"""TLS for a service's own web page and API: its certificate and the server that speaks it.

    <tls>/tls.crt        the certificate browsers see, PEM. Made self-signed by the service's init, or the operator's (use())
    <tls>/tls.key        its private key, PEM, 0600
    <tls>/internal.crt   the certificate of the services behind the reverse proxy (compose: the service and Authelia), and the
    <tls>/internal.key   only one the proxy and the service trust for them, so every hop inside is TLS 1.3 with the same hybrid
                         groups too, never plain HTTP

<tls> is the service's to choose (an environment variable of its own, its data folder by default).

**The key exchange** is the part a quantum computer would break later from a recording, so it is the part that is post-quantum, as
the main controller's proxy is (docker/nginx.conf): hybrid groups first, X25519MLKEM768 then SecP384r1MLKEM1024 and
SecP256r1MLKEM768, with the classical groups after them for a client that has none. A Python whose ssl module can set the list
(SSLContext.set_groups, Python 3.15) is given it; older ones keep OpenSSL 3.5's defaults, which put X25519MLKEM768 first. TLS 1.3
only: no hybrid group exists for 1.2. check() asks openssl what a server negotiates when offered what StorageForge's clients offer.

**The certificate** is ECDSA P-256, self-signed, as the main controller's is (docker/init-volumes.sh): no browser accepts a
post-quantum certificate yet.

**The server** is the standard library's WSGI server with a thread per connection, behind ssl. The handshake runs in the
connection's thread with a time limit, so a client that never finishes it holds one thread, not the listener. It is meant for a
management page behind its own reverse proxy, not for public traffic.

Written from SF Edge's tls.py (proxy branch); what the edge adds there (the certificate statement nodes pin, signed with its hybrid
key) stays the edge's.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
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

from . import keyfiles

CERT, KEY = 'tls.crt', 'tls.key'
INTERNAL_CERT, INTERNAL_KEY = 'internal.crt', 'internal.key'
DAYS = 825                                  # as the main controller's self-signed certificate
HYBRIDS = ('X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768')
# the server's order, as docker/nginx.conf has it: the hybrids are one tuple and the classical groups a second, so a client that
# offers a hybrid gets it
SERVER_GROUPS = ':'.join(HYBRIDS) + '/X25519:secp384r1:secp256r1'
HANDSHAKE_TIMEOUT = 10
REQUEST_TIMEOUT = 30
MAX_CONNECTIONS = 32


class TlsError(ValueError):
    pass


# ── the certificate ─────────────────────────────────────────────────
def names_here(extra=(), env: str | None = None) -> list[str]:
    """The names and addresses a self-signed certificate is made for: loopback, this host's name, extra, and the service's
    environment variable env (space- or comma-separated), which is how the address a browser uses gets in when it runs in a container."""
    short = socket.gethostname().split('.')[0] or 'localhost'
    out = ['localhost', '127.0.0.1', '::1', short]
    for n in [*extra, *((os.environ.get(env, '') if env else '').replace(',', ' ').split())]:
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


def tls_dir(data_dir, env: str | None = None) -> Path:
    return Path((os.environ.get(env) if env else None) or data_dir)


def make_self_signed(folder, names, now: float | None = None, cert_name: str = CERT, key_name: str = KEY) -> str:
    """A new self-signed certificate and key in folder (both replaced when there). Returns the certificate's SHA-256."""
    folder = Path(folder)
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
    keyfiles.write_private(tmp, data)
    os.replace(tmp, path)


def load_cert(path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(Path(path).read_bytes())
    except ValueError as exc:
        raise TlsError(f'{path} is not a PEM certificate: {exc}') from None


def fingerprint_of(cert: x509.Certificate) -> str:
    """SHA-256 of the certificate's DER, lower-case hex: what `openssl x509 -fingerprint -sha256` shows."""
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
