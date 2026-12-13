"""The exit's side of encrypted DNS for remote devices (devicedns.py on the controller): DNS over HTTPS (RFC 8484) and DNS over TLS
(RFC 7858) answered as the exit's client DNS answers (clientdns.py: edge.internal, the internal domains, other names passed on).

    DNS over HTTPS   nginx terminates TLS on 443 (http/_dns.conf) and passes /dns-query[/<token>] to the listener here, on 127.0.0.1
                     only, with the device's address (X-Real-IP) and which address it came to (X-Sfe-Via: client or public). GET
                     ?dns=<base64url> and POST application/dns-message, a question of at most 4096 bytes
    DNS over TLS     nginx reads only the server name on 853 (stream/_dns.conf, ssl_preread) and passes the connection, still
                     encrypted, with the PROXY protocol, to the listener here on 127.0.0.1, which terminates TLS (hybrid groups first)
                     and takes the token from the server name's first label (<token>.dns.<zone>)

Who is answered (who()): on the client address, an address of the client network, and either a device's token or, with auth
tunnel, the address itself (WireGuard ties it to the device's key); on the public address, only with public on, and only with a
device's token. A token is hashed (SHA-256) and compared against every hash the exit has in constant time (match()); a wrong or
missing one is refused (403, or the TLS connection closed) and counted as refused. A token is never written anywhere here.

What is written (logs/dns.json, shipped as logship's kind dns): every minute, per device, how many questions, NXDOMAIN, REFUSED and
SERVFAIL answers; and only with log names on, one line per question with its name, type and answer code. Never an address or a
token. Kept for the exit's keep_days (exit.rotate_logs).

The certificate: from the ACME authority over DNS-01 when the controller says so (certs.json, edgedns.dns_certs); otherwise the
exit's own authority (ensure_cert): a CA made here once per name, ECDSA P-384, name-constrained to dns.<zone> and limited to signing
certificates (path length 0), whose key never leaves the exit; it signs the name's certificate (397 days, made again 30 days before
the end). The CA's certificate goes to the controller with the status, for the devices' profile.

front='direct' is the same service in a site connector (sitedns.py, site.py), with no nginx in front: it terminates TLS itself for
DNS over HTTPS too (HTTP/1.1, RFC 8484), takes the asker's address from the socket (no PROXY line, X-Real-IP never read), binds
where the container listens, caps its own connections (max_conns each for DoT and DoH, the rest closed before any handshake), and
prefers SecP384r1MLKEM1024 (DIRECT_GROUPS). Who is answered there: an address of the site's LAN ranges, or, only with
any_with_token, a listed outside source with a token of the site's (sitedns.py), checked again at every question.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import clientdns, compile_nginx as cn

FILE = 'doh.json'
TOKEN = re.compile(cn.DNS_TOKEN)
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]')
MAX_QUESTION = 4096
FLUSH_EVERY = 60
MAX_NAMES = 20000                     # name lines held between flushes; past that they are counted, not kept
MAX_PER_CONNECTION = 1000
MAX_DOT = 64                          # DNS over TLS connections handled at once; past that one is closed as it comes
CA_NAME = 'Encrypted DNS authority for '
CA_DIR = '_dns-ca'
CA_DAYS, LEAF_DAYS, RENEW_DAYS = 3650, 397, 30
NOERROR, SERVFAIL, NXDOMAIN, REFUSED = 0, 2, 3, 5
FRONTS = ('nginx', 'direct')
# a site's own listeners (front direct): ML-KEM-1024 first, then the other hybrids, then classical for clients without one. Each
# '/' starts a tuple the server prefers over the next, even when the client's key share is for a later one (a HelloRetryRequest), so
# ML-KEM-1024 stands alone: a client offering it beside X25519MLKEM768 gets it. Python before 3.15 cannot set this list
# (SSLContext.set_groups): the edgesite image sets it for the whole process from docker/edge-site/openssl.cnf (OPENSSL_CONF)
DIRECT_GROUPS = 'SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768/X25519:secp384r1:secp256r1'
LAN = 'lan'                           # who a site's LAN asker is in the counts, when it gave no token


class DohError(ValueError):
    pass


def doh_port() -> int:
    return int(os.environ.get('STORAGEFORGE_EDGE_EXIT_DOH_PORT') or cn.DNS_DOH_LOCAL)


def dot_port() -> int:
    return int(os.environ.get('STORAGEFORGE_EDGE_EXIT_DOT_PORT') or cn.DNS_DOT_LOCAL)


# ── doh.json ────────────────────────────────────────────────────────
def parse(text: str | None, node: str | None = None) -> dict | None:
    """A doh.json the exit may take, None for none, or DohError. Public without a token would be an open resolver: refused here too."""
    if not text:
        return None
    try:
        cfg = json.loads(text)
    except ValueError:
        raise DohError('doh.json is not JSON') from None
    want = {'version', 'exit', 'name', 'cert', 'auth', 'public', 'tokens', 'devices', 'log', 'upstream'}
    if not isinstance(cfg, dict) or set(cfg) != want or cfg['version'] != 1:
        raise DohError(f'doh.json has exactly {", ".join(sorted(want))} (version 1)')
    if node is not None and cfg['exit'] != node:
        raise DohError(f'doh.json is for {cfg["exit"]!r}, not {node}')
    if not isinstance(cfg['name'], str) or not DOMAIN.fullmatch(cfg['name']) or not cfg['name'].startswith('dns.'):
        raise DohError('the encrypted DNS\'s name is dns.<zone>')
    c = cfg['cert']
    if not isinstance(c, dict) or c.get('kind') not in ('acme', 'private') or c.get('folder') != cfg['name']:
        raise DohError('its certificate is acme or private, in the folder of its name')
    if cfg['auth'] not in ('token', 'tunnel') or not isinstance(cfg['public'], bool):
        raise DohError('auth is token or tunnel, public true or false')
    if cfg['public'] and cfg['auth'] != 'token':
        raise DohError('published without a device token, it would be an open resolver: refused')
    if not isinstance(cfg['tokens'], dict) or len(cfg['tokens']) > 1000 or \
            any(not re.fullmatch(r'[0-9a-f]{64}', str(h)) or not isinstance(d, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', d)
                for h, d in cfg['tokens'].items()):
        raise DohError('tokens is {sha-256 hex: device}')
    if not isinstance(cfg['devices'], dict) or len(cfg['devices']) > 1000:
        raise DohError('devices is {address: device}')
    for a, d in cfg['devices'].items():
        try:
            ipaddress.IPv4Address(a)
        except ValueError:
            raise DohError(f'{str(a)[:40]!r} is not a device\'s address') from None
        if not isinstance(d, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', d):
            raise DohError('a device is named by lower-case letters, digits and -')
    lg = cfg['log']
    if not isinstance(lg, dict) or not isinstance(lg.get('names'), bool) or type(lg.get('keep_days')) is not int or not 1 <= lg['keep_days'] <= 14:
        raise DohError('log is {names: true or false, keep_days: 1 to 14}')
    if not isinstance(cfg['upstream'], list) or len(cfg['upstream']) > 3:
        raise DohError('upstream is at most 3 servers')
    for u in cfg['upstream']:
        try:
            ipaddress.ip_address(u['address'])
            ok = type(u['port']) is int and 1 <= u['port'] <= 65535 and DOMAIN.fullmatch(u['name'])
        except (ValueError, KeyError, TypeError):
            ok = False
        if not ok:
            raise DohError('an upstream is {address, port, name}')
    return cfg


def keep_days(files: dict) -> int | None:
    try:
        cfg = parse(files.get(FILE))
    except DohError:
        return None
    return cfg['log']['keep_days'] if cfg else None


# ── who may ask ─────────────────────────────────────────────────────
def match(token: str | None, hashes: dict) -> str | None:
    """The device whose token this is, or None. The token's SHA-256 is compared with every hash the exit has, each in constant time,
    with no early end: how long it takes says nothing of which hash came close."""
    digest = hashlib.sha256(str(token or '').encode('ascii', 'replace')).hexdigest()
    found = None
    for h, device in hashes.items():
        if hmac.compare_digest(h, digest):
            found = device
    return found if token and TOKEN.fullmatch(token) else None


# ── its own authority, when no public one can be used ───────────────
def _write(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(f'.{path.name}.{os.urandom(4).hex()}')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.replace(tmp, path)


def ensure_cert(certs: Path, name: str, now: float | None = None) -> str | None:
    """dns.<zone>'s certificate from the exit's own authority, in certs/<name>/ (fullchain.pem: the name's certificate, then the
    CA's; key.pem), made when there is none, when the authority was made for another name, or 30 days before it ends. Returns what
    was made, or None."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now_dt = dt.datetime.fromtimestamp(now if now is not None else time.time(), dt.timezone.utc)
    ca_dir, leaf_dir = certs / CA_DIR, certs / name
    made = []
    # the name only, and no address: a constraint on DNS names alone leaves IP addresses open (RFC 5280)
    limits = x509.NameConstraints(permitted_subtrees=[x509.DNSName(name)],
                                  excluded_subtrees=[x509.IPAddress(ipaddress.ip_network('0.0.0.0/0')),
                                                     x509.IPAddress(ipaddress.ip_network('::/0'))])
    try:
        ca = x509.load_pem_x509_certificate((ca_dir / 'ca.pem').read_bytes())
        ca_key = serialization.load_pem_private_key((ca_dir / 'ca.key').read_bytes(), None)
        if (ca_dir / 'name').read_text().strip() != name or ca.not_valid_after_utc - now_dt < dt.timedelta(days=RENEW_DAYS):
            raise ValueError('another name, or ending')
        if ca.extensions.get_extension_for_class(x509.NameConstraints).value != limits:
            raise ValueError('made without the address limit')
    except (OSError, ValueError, x509.ExtensionNotFound):
        ca_key = ec.generate_private_key(ec.SECP384R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'{CA_NAME}{name}'[:64])])
        ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(ca_key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now_dt - dt.timedelta(minutes=5))
              .not_valid_after(now_dt + dt.timedelta(days=CA_DAYS))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                           key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
                             critical=True)
              .add_extension(limits, critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA384()))
        ca_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _write(ca_dir / 'ca.key', ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()), 0o600)
        _write(ca_dir / 'ca.pem', ca.public_bytes(serialization.Encoding.PEM), 0o644)
        _write(ca_dir / 'name', (name + '\n').encode(), 0o644)
        made.append('its authority')
        (leaf_dir / 'fullchain.pem').unlink(missing_ok=True)
    try:
        leaf = x509.load_pem_x509_certificate((leaf_dir / 'fullchain.pem').read_bytes())
        if leaf.issuer != ca.subject or leaf.not_valid_after_utc - now_dt < dt.timedelta(days=RENEW_DAYS) or not (leaf_dir / 'key.pem').exists():
            raise ValueError('another authority, or ending')
    except (OSError, ValueError):
        key = ec.generate_private_key(ec.SECP384R1())
        leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now_dt - dt.timedelta(minutes=5)).not_valid_after(now_dt + dt.timedelta(days=LEAF_DAYS))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name), x509.DNSName(f'*.{name}')]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
                               critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA384()))
        leaf_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _write(leaf_dir / 'key.pem', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()), 0o600)
        _write(leaf_dir / 'fullchain.pem', leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM), 0o644)
        (leaf_dir / 'placeholder').unlink(missing_ok=True)
        made.append(f'the certificate of {name}')
    return ' and '.join(made) + ' made' if made else None


def own_issued(certs: Path, name: str) -> bool:
    """Whether certs/<name>/'s certificate is from the exit's own authority (ensure_cert): one the ACME authority must replace when
    the name has a public one now."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    try:
        leaf = x509.load_pem_x509_certificate((certs / name / 'fullchain.pem').read_bytes())
    except (OSError, ValueError):
        return False
    try:
        if leaf.issuer == x509.load_pem_x509_certificate((certs / CA_DIR / 'ca.pem').read_bytes()).subject:
            return True
    except (OSError, ValueError):
        pass
    return any(str(a.value).startswith(CA_NAME) for a in leaf.issuer.get_attributes_for_oid(NameOID.COMMON_NAME))


def ca_pem(certs: Path, name: str) -> str | None:
    try:
        if (certs / CA_DIR / 'name').read_text().strip() == name:
            return (certs / CA_DIR / 'ca.pem').read_text()
    except OSError:
        pass
    return None


# ── the listeners ───────────────────────────────────────────────────
def _iso(t: float) -> str:
    return dt.datetime.fromtimestamp(int(t), dt.timezone.utc).isoformat()


class Service:
    """DNS over HTTPS and over TLS behind the exit's nginx, both on 127.0.0.1, answering with resolver (the exit's clientdns.Resolver,
    so the same names). sync() takes doh.json and the client network in use; flush() writes the counts.

    front='direct': a site connector's, with no nginx (the module's text): bind is the address it listens on, ports (DoT, DoH)."""

    def __init__(self, resolver: clientdns.Resolver, certs: Path, logs: Path | None, out=sys.stderr, front: str = 'nginx',
                 bind: str = '127.0.0.1', ports: tuple[int, int] | None = None, label: str = 'the devices\' encrypted DNS',
                 max_conns: int = MAX_DOT):
        if front not in FRONTS:
            raise ValueError(f'front is one of {", ".join(FRONTS)}')
        self.resolver, self.certs, self.logs, self.out = resolver, Path(certs), Path(logs) if logs else None, out
        self.front, self.bind, self.ports, self.label = front, bind, ports, label
        self.cfg: dict | None = None
        self.range = None
        self.ranges: list = []
        self.outside: list = []           # direct: the outside sources a token is taken from (any_with_token)
        self.address: str | None = None
        self.http_slots = threading.BoundedSemaphore(max_conns)
        self.lock = threading.Lock()
        self.counts: dict[str, list[int]] = {}
        self.names: list[dict] = []
        self.names_lost = 0
        self.last_flush = time.time()
        self.http: ThreadingHTTPServer | None = None
        self.dot: socket.socket | None = None
        self.stopping = threading.Event()
        self.slots = threading.BoundedSemaphore(max_conns)
        self._ctx: ssl.SSLContext | None = None
        self._ctx_stamp = None

    # who
    def who(self, via: str, src: str, token: str | None) -> str | None:
        cfg = self.cfg
        if cfg is None:
            return None
        try:
            a = ipaddress.ip_address(str(src))
        except ValueError:
            return None
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        if self.front == 'direct':
            lan = any(a in r for r in self.ranges)
            if token:
                device = match(token, cfg['tokens'])
                outside = cfg.get('any_with_token') and any(a in r for r in self.outside)
                return device if device and (lan or outside) else None
            return LAN if lan else None
        if via == 'client':
            if self.range is None or a not in self.range:
                return None
        elif via != 'public' or not cfg['public']:
            return None
        if token:
            return match(token, cfg['tokens'])
        if via == 'client' and cfg['auth'] == 'tunnel':
            return cfg['devices'].get(str(a))
        return None

    def count(self, device: str | None, rcode: int, name: str | None = None, qtype: int | None = None) -> None:
        with self.lock:
            c = self.counts.setdefault(device or '-', [0, 0, 0, 0])
            c[0] += 1
            c[1] += rcode == NXDOMAIN
            c[2] += rcode == REFUSED
            c[3] += rcode == SERVFAIL
            if name is not None and self.cfg and self.cfg['log']['names']:
                if len(self.names) < MAX_NAMES:
                    self.names.append({'kind': 'name', 'time': _iso(time.time()), 'at': int(time.time()), 'device': device or '-',
                                       'name': name[:253], 'type': str(qtype), 'rcode': str(rcode)})
                else:
                    self.names_lost += 1

    def answer(self, packet: bytes, device: str) -> bytes | None:
        q = clientdns.parse(packet)
        if q is None:
            return None
        got = self.resolver.reply(packet)
        if got is None or len(got) < 12:
            return None
        self.count(device, got[3] & 0xF, q.name, q.qtype)
        return got

    def flush(self, now: float | None = None, force: bool = False, wait: bool = True) -> int:
        """The counts since the last flush (and the names, with log names on) appended to logs/dns.json. Returns how many lines.
        wait=False (a signal handler, which may have stopped this thread inside the lock) gives up when the lock is held."""
        now = now if now is not None else time.time()
        if not force and now - self.last_flush < FLUSH_EVERY:
            return 0
        if not self.lock.acquire(blocking=wait):
            return 0
        try:
            counts, names, lost = self.counts, self.names, self.names_lost
            self.counts, self.names, self.names_lost, self.last_flush = {}, [], 0, now
        finally:
            self.lock.release()
        lines = [{'kind': 'counts', 'time': _iso(now), 'at': int(now), 'device': d, 'queries': c[0], 'nxdomain': c[1], 'refused': c[2],
                  'servfail': c[3]} for d, c in sorted(counts.items())] + names
        if lost:
            print(f'{self.label}: {lost} name(s) not logged (more than {MAX_NAMES} in a minute)', file=self.out)
        if lines and self.logs:
            self.logs.mkdir(parents=True, exist_ok=True)
            with open(self.logs / 'dns.json', 'a', encoding='utf-8') as f:
                for x in lines:
                    f.write(json.dumps(x, sort_keys=True) + '\n')
        return len(lines)

    # TLS for DNS over TLS
    def context(self) -> ssl.SSLContext | None:
        folder = self.certs / (self.cfg['name'] if self.cfg else '')
        try:
            stamp = (str(folder), (folder / 'fullchain.pem').stat().st_mtime_ns, (folder / 'key.pem').stat().st_mtime_ns)
        except OSError:
            return None
        if self._ctx is not None and stamp == self._ctx_stamp:
            return self._ctx
        from . import tls
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(folder / 'fullchain.pem', folder / 'key.pem')
        setter = getattr(ctx, 'set_groups', None)
        if callable(setter):
            try:
                setter(DIRECT_GROUPS if self.front == 'direct' else tls.SERVER_GROUPS)
            except (ssl.SSLError, ValueError):
                pass                      # an OpenSSL without the hybrids keeps its own list (OpenSSL 3.5's puts them first)
        if self.front == 'direct':
            ctx.set_alpn_protocols(['http/1.1', 'dot'])
        ctx.sni_callback = _keep_sni
        self._ctx, self._ctx_stamp = ctx, stamp
        return ctx

    # starting and stopping
    def _wants(self) -> tuple[bool, bool]:
        """(DoH, DoT): both behind nginx; a site's as its dns.json has them."""
        cfg = self.cfg or {}
        return (cfg.get('doh', True), cfg.get('dot', True)) if self.front == 'direct' else (True, True)

    def sync(self, cfg: dict | None, clients: dict | None) -> str | None:
        if not cfg or not clients:
            self.cfg = None
            if self.http or self.dot:
                self.stop()
                return f'{self.label} stopped'
            return None
        was = self._wants() if self.cfg else None
        self.cfg, self.address = cfg, clients['address']
        self.ranges = [ipaddress.ip_network(r) for r in (clients['ranges'] if 'ranges' in clients else [clients['range']])]
        self.range = self.ranges[0] if self.ranges else None
        self.outside = [ipaddress.ip_network(r) for r in cfg.get('token_sources') or []] if self.front == 'direct' else []
        doh, dot = self._wants()
        if (self.http or self.dot) and was == (doh, dot):
            return None
        self.stop()
        try:
            self.start()
        except OSError as exc:
            self.stop()
            return f'{self.label} could not listen yet: {exc}'
        how = ' and '.join(w for w, on in (('DNS over HTTPS', doh), ('DNS over TLS', dot)) if on) or 'nothing: DNS over HTTPS and over TLS are off'
        return f'{self.label} answers as {cfg["name"]} ({how})' + (', published' if cfg.get('public') else '')

    def start(self) -> None:
        self.stopping.clear()
        svc = self
        doh, dot = self._wants()
        port_dot, port_doh = self.ports if self.ports else (dot_port(), doh_port())

        class Handler(_DohHandler):
            service = svc
        if doh:
            self.http = (_TlsHttpServer if self.front == 'direct' else ThreadingHTTPServer)((self.bind, port_doh), Handler)
            self.http.daemon_threads = True
            if self.front == 'direct':
                self.http.service = self
            threading.Thread(target=self.http.serve_forever, daemon=True, name='device-doh').start()
        if dot:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.bind, port_dot))
            s.listen(64)
            self.dot = s
            threading.Thread(target=self._dot_loop, args=(s,), daemon=True, name='device-dot').start()

    def stop(self) -> None:
        self.stopping.set()
        if self.http:
            self.http.shutdown()
            self.http.server_close()
            self.http = None
        if self.dot:
            try:
                self.dot.shutdown(socket.SHUT_RDWR)     # wakes the accept() blocked on it: a close alone leaves the port held
            except OSError:
                pass
            try:
                self.dot.close()
            except OSError:
                pass
            self.dot = None

    def _dot_loop(self, s: socket.socket) -> None:
        while not self.stopping.is_set():
            try:
                c, _ = s.accept()
            except OSError:
                return
            if not self.slots.acquire(blocking=False):
                _close(c)                 # as many as it takes at once: no thread for more, before any handshake
                continue
            try:
                threading.Thread(target=self._dot_conn, args=(c,), daemon=True).start()
            except Exception:             # no thread to be had (RuntimeError): this one closed, the loop kept
                self.slots.release()
                _close(c)

    def _dot_conn(self, c: socket.socket) -> None:
        try:
            self._dot_one(c)
        finally:
            self.slots.release()

    def _dot_one(self, c: socket.socket) -> None:
        with c:
            c.settimeout(10)
            try:
                if self.front == 'direct':
                    src, dst = c.getpeername()[0], None             # no nginx in front: the socket's own peer
                else:
                    src, dst = _proxy_line(c)
                ctx = self.context()
                cfg = self.cfg
                if ctx is None or cfg is None:
                    return
                with ctx.wrap_socket(c, server_side=True) as t:
                    sni = (getattr(t, 'sfe_sni', None) or '').lower()
                    token = sni[:-len(cfg['name']) - 1] if sni.endswith('.' + cfg['name']) else None
                    via = 'client' if self.front == 'direct' or dst == self.address else 'public'
                    device = self.who(via, src, token)
                    if device is None:
                        self.count(None, REFUSED)
                        return
                    t.settimeout(30)
                    for _ in range(MAX_PER_CONNECTION):
                        head = clientdns._read(t, 2)
                        if not head:
                            return
                        if self.who(via, src, token) != device:
                            return                # its token taken away, or no longer answered there: asked again each time
                        n = struct.unpack('!H', head)[0]
                        if n > MAX_QUESTION:
                            return
                        got = self.answer(clientdns._read(t, n), device)
                        if not got:
                            return
                        t.sendall(struct.pack('!H', len(got)) + got)
            except (OSError, ssl.SSLError, ValueError, struct.error):
                return


class _TlsHttpServer(ThreadingHTTPServer):
    """A site's DNS over HTTPS with no nginx in front: each connection's TLS handshake in its own thread (a slow one holds up no
    other), at most MAX_DOT at once, the rest closed before any handshake."""
    service: Service

    def process_request(self, request, client_address):
        if not self.service.http_slots.acquire(blocking=False):
            _close(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:                 # no thread to be had: this one closed, the server kept
            self.service.http_slots.release()
            _close(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.service.http_slots.release()

    def finish_request(self, request, client_address):
        ctx = self.service.context()
        if ctx is None or self.service.cfg is None:
            return
        request.settimeout(10)
        try:
            t = ctx.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            return
        try:
            t.settimeout(30)
            self.RequestHandlerClass(t, client_address, self)
        except (OSError, ssl.SSLError):
            pass
        finally:
            _close(t)


def _close(c: socket.socket) -> None:
    try:
        c.close()
    except OSError:
        pass


def _keep_sni(sock, name, _ctx):
    """The TLS hello's server name, kept on the connection for _dot_conn (the token is its first label)."""
    try:
        sock.sfe_sni = name
    except AttributeError:
        pass
    return None


def _proxy_line(c: socket.socket) -> tuple[str, str]:
    """The PROXY protocol's first line (version 1, as nginx sends it): (source address, destination address)."""
    line = b''
    while not line.endswith(b'\r\n'):
        got = c.recv(1)
        if not got or len(line) > 107:
            raise ValueError('no PROXY line')
        line += got
    parts = line.decode('ascii', 'replace').split()
    if len(parts) != 6 or parts[0] != 'PROXY' or parts[1] not in ('TCP4', 'TCP6'):
        raise ValueError('not a PROXY line')
    return str(ipaddress.ip_address(parts[2])), str(ipaddress.ip_address(parts[3]))


class _DohHandler(BaseHTTPRequestHandler):
    service: Service
    protocol_version = 'HTTP/1.1'
    server_version = 'dns'
    sys_version = ''

    def log_message(self, *_a):          # never: the path holds a token
        return

    def _send(self, code: int, body: bytes = b'', ctype: str = 'text/plain') -> None:
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _handle(self, packet: bytes | None, token: str | None) -> None:
        svc = self.service
        if svc.front == 'direct':                    # the socket's peer: no header is trusted with nothing in front
            device = svc.who('client', self.client_address[0], token)
        else:
            device = svc.who(self.headers.get('X-Sfe-Via', ''), self.headers.get('X-Real-IP', ''), token)
        if device is None:
            svc.count(None, REFUSED)
            return self._send(403)
        if not packet or len(packet) > MAX_QUESTION:
            return self._send(400)
        got = svc.answer(packet, device)
        if got is None:
            return self._send(400)
        self._send(200, got, 'application/dns-message')

    def _path(self) -> tuple[bool, str | None, str]:
        u = urllib.parse.urlsplit(self.path)
        m = re.fullmatch(r'/dns-query(?:/(' + cn.DNS_TOKEN + r'))?', u.path)
        return (m is not None), (m[1] if m else None), u.query

    def do_GET(self):
        ok, token, query = self._path()
        if not ok:
            return self._send(404)
        values = urllib.parse.parse_qs(query).get('dns') or ['']
        try:
            v = values[0]
            packet = base64.urlsafe_b64decode(v + '=' * (-len(v) % 4)) if v and len(v) <= MAX_QUESTION * 2 else None
        except (ValueError, TypeError):
            packet = None
        self._handle(packet, token)

    def do_POST(self):
        ok, token, _q = self._path()
        if not ok:
            return self._send(404)
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = -1
        if not 0 < n <= MAX_QUESTION:
            return self._send(413 if n > MAX_QUESTION else 400)
        body = self.rfile.read(n)
        if (self.headers.get('Content-Type') or '').split(';')[0].strip().lower() != 'application/dns-message':
            return self._send(415)
        self._handle(body, token)


def status(certs: Path, files: dict) -> dict | None:
    """What the exit says of its encrypted DNS with its status: on, its name, published, and its own authority's certificate."""
    try:
        cfg = parse(files.get(FILE))
    except DohError as exc:
        return {'on': False, 'error': str(exc)[:200]}
    if not cfg:
        return None
    return {'on': True, 'name': cfg['name'], 'public': cfg['public'], 'certificate': cfg['cert']['kind'],
            'ca': ca_pem(Path(certs), cfg['name']) if cfg['cert']['kind'] == 'private' else None}
