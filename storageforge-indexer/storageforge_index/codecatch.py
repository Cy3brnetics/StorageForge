"""The code receiver: the one-time codes the sign-in service mails, caught on the compose network and kept in memory for a few minutes.

When a person registers a second factor, Authelia first confirms it is them with a one-time code it mails to the account's address. There
is no mail server: Authelia's notifier mails the app instead (authelia.notifier: submission://storageforge:2525, STARTTLS, TLS 1.3, this
receiver's certificate checked for the name storageforge against the internal one). This module takes that mail, reads the code out of
Authelia 4.39's own template, and keeps it by the recipient's address, so the person's invite page can show it (routes_setup.py), and an
admin on Setup.

    Server(host, port, cert, key, store)   the receiver: EHLO, STARTTLS (before anything else is taken), MAIL, RCPT, DATA, RSET, NOOP,
                                           QUIT; a message of at most 64 KB; only from the sign-in service's address (its name, looked
                                           up again as containers come and go); a few connections at once, each with a time limit
    parse(message)                         (recipient, code) from Authelia's identity-verification mail, else None
    CodeStore / STORE                      the codes by address: the newest, for Authelia's own 5 minutes or 10 after it was first shown
    Seen / SELF_SEEN                       which code a person was last shown on their own page, as an HMAC, for at most TTL
    Local / local_codes                    the live codes for `storageforge-index authelia codes` on the machine: a Unix socket in
                                           /run/storageforge (0700, this account's), 0600, only this account's processes; for a
                                           person added from the shell, who has no invite page
    start()                                the receiver, from the environment, when STORAGEFORGE_CODECATCH=1 (the compose stack)

It listens on this container's address on its compose network (the one its name resolves to), never on every interface: the tailscale
container shares this network namespace, and nothing on the tailnet has any business here. No port is published.

A code is never written anywhere: not to a log line, an audit row, an exception's text or the database. Nothing is forwarded."""
from __future__ import annotations

import email
import hashlib
import hmac
import json
import email.policy
import email.utils
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
from pathlib import Path

from . import errlog

MAX_MESSAGE = 64 * 1024              # Authelia's plain-text mail is under 2 KB
MAX_DISCARD = 1024 * 1024            # past MAX_MESSAGE, read on to the end of the message up to this, then hang up
MAX_COMMAND = 512                    # RFC 5321 4.5.3.1.4, with its CRLF
MAX_TEXT_LINE = 1000                 # RFC 5321 4.5.3.1.6
MAX_RCPT = 10
MAX_CONNECTIONS = 8
MAX_ERRORS = 10
TIMEOUT = 30                         # seconds a connection may sit idle
TTL = 300                            # Authelia's own expiry of a one-time code (identity_validation.elevated_session.code_lifespan)
SHOWN_FOR = 600                      # and no longer than this after it was first shown
MAX_CODES = 1000
POLL_PER_MINUTE = 30                 # the invite page asks for its code every few seconds (routes_setup.py): a limit of its own
ADMIN_PER_MINUTE = 20
PEER = 'authelia'                    # the sign-in service's name on the compose network: the only sender taken
PEER_LOOKUP_SECS = 2.0
ENV, LISTEN_ENV, PEER_ENV = 'STORAGEFORGE_CODECATCH', 'STORAGEFORGE_CODECATCH_LISTEN', 'STORAGEFORGE_CODECATCH_PEER'
SOCKET_ENV, SOCKET = 'STORAGEFORGE_CODECATCH_SOCKET', '/run/storageforge/codes.sock'
HOSTNAME = 'storageforge'

# Authelia 4.39's IdentityVerificationOTC.txt: the code alone on its line, between the line that says what it is for and two rules of
# 40 dashes (captured from the pinned image: tests/fixtures/authelia_otc_4.39.eml). Its codes are 8 upper-case letters and digits.
_TEMPLATE = re.compile(r'^The following one-time code should only be used in the prompt displayed in your browser\.\n\n'
                       r'-{40}\n\n([A-Z0-9]{8})\n\n-{40}$', re.M)


def parse(message: bytes) -> tuple[str, str] | None:
    """(the one recipient's address, the code) from Authelia's identity-verification mail, or None for anything else: another of its
    mails, more or fewer than one recipient, the template not found exactly once. Never raises; never says what it read."""
    try:
        if not isinstance(message, (bytes, bytearray)) or len(message) > MAX_MESSAGE:
            return None
        msg = email.message_from_bytes(bytes(message), policy=email.policy.default)
        to = [a for _n, a in email.utils.getaddresses([str(v) for v in msg.get_all('To', [])]) if a]
        if len(to) != 1 or to[0].count('@') != 1:
            return None
        part = msg.get_body(preferencelist=('plain',))
        if part is None:
            return None
        found = _TEMPLATE.findall(part.get_content().replace('\r\n', '\n'))
        if len(found) != 1:
            return None
        return to[0].strip().lower(), found[0]
    except Exception:                                    # what a stranger's mail could raise says nothing here, and could hold a code
        return None


class CodeStore:
    """The codes by address, in memory: the newest for each, until Authelia's own expiry (ttl) or shown_for after it was first shown,
    whichever comes first. take does not delete, so a reload shows it again. Bounded: the oldest go first."""

    def __init__(self, ttl: int = TTL, shown_for: int = SHOWN_FOR):
        self.ttl, self.shown_for = ttl, shown_for
        self._lock = threading.Lock()
        self._codes: dict[str, list] = {}                # address: [code, received at, first shown at or None]

    def _live(self, entry, now: float) -> bool:
        return now - entry[1] < self.ttl and (entry[2] is None or now - entry[2] < self.shown_for)

    def put(self, address: str, code: str, now: float) -> None:
        with self._lock:
            for k in [k for k, e in self._codes.items() if not self._live(e, now)]:
                del self._codes[k]
            self._codes.pop((address or '').lower(), None)
            self._codes[(address or '').lower()] = [code, now, None]
            while len(self._codes) > MAX_CODES:
                del self._codes[next(iter(self._codes))]

    def take_with_first(self, address: str, now: float) -> tuple[str | None, bool]:
        """(the code for this address or None, whether this is the first time it is shown)."""
        with self._lock:
            entry = self._codes.get((address or '').lower())
            if entry is None or not self._live(entry, now):
                return None, False
            first = entry[2] is None
            if first:
                entry[2] = now
            return entry[0], first

    def take(self, address: str, now: float) -> str | None:
        return self.take_with_first(address, now)[0]

    def live(self, now: float) -> list[dict]:
        """Every live code, newest first, each now shown: [{address, code, age}]."""
        with self._lock:
            out = []
            for address, e in self._codes.items():
                if self._live(e, now):
                    e[2] = now if e[2] is None else e[2]
                    out.append({'address': address, 'code': e[0], 'age': int(now - e[1])})
            return sorted(out, key=lambda r: r['age'])

    def clear(self) -> None:
        with self._lock:
            self._codes.clear()

    def __len__(self) -> int:
        return len(self._codes)


STORE = CodeStore()                  # the one the server and its routes share


class Seen:
    """Which code each person was last shown (a person's own page, routes_setup.py), so each is audited once: an HMAC of the code under
    a key of this process, never the code, forgotten TTL after it was first shown, by when no code is alive any more. Bounded."""

    def __init__(self, ttl: int = TTL):
        self.ttl = ttl
        self._key = os.urandom(32)
        self._lock = threading.Lock()
        self._seen: dict[str, tuple[bytes, float]] = {}    # who: (HMAC of the code, forgotten at)

    def forget(self, now: float) -> int:
        """Drop what has outlived any code; how many."""
        with self._lock:
            gone = [k for k, (_, until) in self._seen.items() if until <= now]
            for k in gone:
                del self._seen[k]
            return len(gone)

    def first(self, who: str, code: str, now: float) -> bool:
        """Whether this is the first time who is shown this code (and remember it)."""
        self.forget(now)
        digest = hmac.new(self._key, code.encode(), hashlib.sha256).digest()
        key = (who or '').lower()
        with self._lock:
            if self._seen.get(key, (None,))[0] == digest:
                return False
            self._seen.pop(key, None)
            self._seen[key] = (digest, now + self.ttl)
            while len(self._seen) > MAX_CODES:
                del self._seen[next(iter(self._seen))]
            return True

    def __len__(self) -> int:
        return len(self._seen)


SELF_SEEN = Seen()                   # a person's own page: one audit row for each code shown there


# ── who may send ────────────────────────────────────────────────────
def _plain(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip.split('%')[0])
        return (a.ipv4_mapped or a).compressed if isinstance(a, ipaddress.IPv6Address) else a.compressed
    except ValueError:
        return ''


class _Peers:
    """The sign-in service's addresses, by its name: looked up at the first connection, again every 30 seconds, and at most every 5
    for an address not known (a recreated container has a new one). In the connection's own thread: no request waits on it."""

    def __init__(self, name: str):
        self.name, self.addrs, self.at = name, frozenset(), -1e9
        self._lock = threading.Lock()

    def allowed(self, peer: str) -> bool:
        peer = _plain(peer)
        with self._lock:
            now = time.monotonic()
            if now - self.at > 30 or (peer not in self.addrs and now - self.at > 5):
                from .vault import resolve_ips
                self.addrs = frozenset(_plain(str(a)) for a in resolve_ips(self.name, timeout=PEER_LOOKUP_SECS))
                self.at = now
            return bool(peer) and peer in self.addrs


# ── the receiver ────────────────────────────────────────────────────
class _Hangup(Exception):
    """The connection ends here (the reply, if any, was sent)."""


class _Lines:
    """Lines off a socket, each at most limit bytes, with its own buffer: whatever a client sent ahead of STARTTLS is seen, not taken
    into the encrypted part (the STARTTLS command injection of CVE-2011-0411)."""

    def __init__(self, sock):
        self.sock, self.buf = sock, b''

    def line(self, limit: int) -> bytes | None:
        while b'\n' not in self.buf[:limit]:
            if len(self.buf) >= limit:
                raise ValueError('line too long')
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        i = self.buf.index(b'\n') + 1
        line, self.buf = self.buf[:i], self.buf[i:]
        return line


class Server:
    """The SMTP receiver on host:port (port 0: any free one, then self.port), TLS from cert and key, codes into store; only peer
    (a name or address) may send."""

    def __init__(self, host: str = '0.0.0.0', port: int = 2525, cert: Path | None = None, key: Path | None = None,
                 store: CodeStore | None = None, peer: str = PEER):
        self.host, self.port, self.store = host, int(port), store if store is not None else STORE
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3     # the key exchange is OpenSSL's default: hybrid ML-KEM first where it has it
        self.ctx.load_cert_chain(str(cert), str(key))
        self.peers = _Peers(peer)
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> 'Server':
        family = socket.AF_INET6 if ':' in self.host else socket.AF_INET
        self._sock = socket.create_server((self.host, self.port), family=family)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, name='codecatch', daemon=True)
        self._thread.start()
        return self

    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
        if self._thread is not None:
            self._thread.join(5)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if not self.slots.acquire(blocking=False):
                with _quiet():
                    conn.sendall(b'421 4.3.2 busy, try again later\r\n')
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(conn, addr[0]), name='codecatch-conn', daemon=True).start()

    def _handle(self, conn: socket.socket, peer: str) -> None:
        session = None
        try:
            conn.settimeout(TIMEOUT)
            if not self.peers.allowed(peer):
                errlog.say(f'codecatch: refused a connection from {_plain(peer) or "an unknown address"}: only the sign-in service sends here')
                with _quiet():
                    conn.sendall(b'554 5.7.1 not taken from this address\r\n')
                return
            session = _Session(self, conn)
            session.run()
        except _Hangup:
            pass
        except (OSError, ValueError):
            pass                                         # a dropped or broken connection, a failed handshake: nothing worth a line
        except Exception as exc:                         # never the text or the traceback: either could hold what was read
            errlog.say(f'codecatch: a connection ended on {exc.__class__.__name__}')
        finally:
            with _quiet():
                (session.sock if session is not None else conn).close()
            self.slots.release()

    def took(self, message: bytes, rcpts: list[str]) -> None:
        try:
            got = parse(message)
        except Exception:
            errlog.say('codecatch: a mail could not be read')            # never the exception's text: it could hold what it read
            return
        if got is not None and got[0] in rcpts:
            self.store.put(got[0], got[1], time.time())


class _quiet:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return exc[0] is not None and issubclass(exc[0], OSError)


class _Session:
    def __init__(self, server: Server, sock: socket.socket):
        self.server, self.sock = server, sock
        self.lines = _Lines(sock)
        self.tls = False
        self.errors = 0
        self.reset()

    def reset(self):
        self.mail, self.rcpts = False, []

    def say(self, text: str):
        self.sock.sendall(text.encode() + b'\r\n')

    def bad(self, text: str):
        self.errors += 1
        self.say(text)
        if self.errors >= MAX_ERRORS:
            self.say('421 4.7.0 too many errors')
            raise _Hangup()

    def run(self) -> None:
        self.say(f'220 {HOSTNAME} ESMTP')
        while True:
            try:
                raw = self.lines.line(MAX_COMMAND)
            except ValueError:
                self.say('500 5.5.2 line too long')
                raise _Hangup() from None
            if raw is None:
                return
            line = raw.rstrip(b'\r\n').decode('ascii', 'replace')
            verb, _, arg = line.partition(' ')
            verb = verb.upper()
            handler = getattr(self, f'do_{verb}', None) if verb.isalpha() else None
            if handler is None:
                self.bad('502 5.5.1 not here')
                continue
            if handler(arg.strip()) is False:
                return

    def do_EHLO(self, _arg):
        self.reset()
        self.sock.sendall((f'250-{HOSTNAME}\r\n' + ('' if self.tls else '250-STARTTLS\r\n')
                           + f'250-SIZE {MAX_MESSAGE}\r\n250-8BITMIME\r\n250 ENHANCEDSTATUSCODES\r\n').encode())

    def do_HELO(self, _arg):
        self.reset()
        self.say(f'250 {HOSTNAME}')

    def do_STARTTLS(self, _arg):
        if self.tls:
            return self.bad('503 5.5.1 TLS already')
        if self.lines.buf:
            self.say('501 5.5.4 nothing may follow STARTTLS before the handshake')
            raise _Hangup()
        self.say('220 2.0.0 ready for TLS')
        self.sock = self.server.ctx.wrap_socket(self.sock, server_side=True)
        self.lines = _Lines(self.sock)
        self.tls = True
        self.reset()

    def _need_tls(self) -> bool:
        if not self.tls:
            self.bad('530 5.7.0 must issue a STARTTLS command first')
            return False
        return True

    def do_MAIL(self, arg):
        if not self._need_tls():
            return
        if self.mail:
            return self.bad('503 5.5.1 sender already given')
        m = re.fullmatch(r'(?i)FROM:\s*<[^<>\s]*>((?:\s+[A-Za-z0-9-]+(?:=\S*)?)*)', arg)
        if not m:
            return self.bad('501 5.5.4 MAIL FROM:<address>')
        size = re.search(r'(?i)\bSIZE=(\d{1,12})\b', m[1])
        if size and int(size[1]) > MAX_MESSAGE:
            return self.bad(f'552 5.3.4 at most {MAX_MESSAGE} bytes')
        self.mail = True
        self.say('250 2.1.0 OK')

    def do_RCPT(self, arg):
        if not self._need_tls():
            return
        if not self.mail:
            return self.bad('503 5.5.1 MAIL first')
        m = re.fullmatch(r'(?i)TO:\s*<([^<>\s@]{1,64}@[^<>\s@]{1,255})>(?:\s+\S+)*', arg)
        if not m:
            return self.bad('501 5.5.4 RCPT TO:<address>')
        if len(self.rcpts) >= MAX_RCPT:
            return self.bad('452 4.5.3 too many recipients')
        self.rcpts.append(m[1].lower())
        self.say('250 2.1.5 OK')

    def do_DATA(self, _arg):
        if not self._need_tls():
            return
        if not self.rcpts:
            return self.bad('503 5.5.1 RCPT first')
        self.say('354 end with <CRLF>.<CRLF>')
        parts, size = [], 0
        while True:
            try:
                line = self.lines.line(MAX_TEXT_LINE + 2)
            except ValueError:
                self.say('500 5.5.2 line too long')
                raise _Hangup() from None
            if line is None:
                raise _Hangup()
            if line in (b'.\r\n', b'.\n'):
                break
            size += len(line)
            if size > MAX_DISCARD:
                self.say('552 5.3.4 message too big')
                raise _Hangup()
            if size <= MAX_MESSAGE:
                parts.append(line[1:] if line.startswith(b'..') else line)
        rcpts = self.rcpts
        self.reset()
        if size > MAX_MESSAGE:
            return self.bad(f'552 5.3.4 at most {MAX_MESSAGE} bytes')
        self.server.took(b''.join(parts), rcpts)
        self.say('250 2.0.0 OK')

    def do_RSET(self, _arg):
        self.reset()
        self.say('250 2.0.0 OK')

    def do_NOOP(self, _arg):
        self.say('250 2.0.0 OK')

    def do_QUIT(self, _arg):
        self.say('221 2.0.0 bye')
        return False


# ── the shell's view ────────────────────────────────────────────────
class Local:
    """The live codes on a Unix socket, for `storageforge-index authelia codes` run on the machine: mode 0600, in a folder that is
    this account's and closed to others (refused otherwise), and only for a peer of this same account (SO_PEERCRED). Whoever can run
    a command in this container can read the sign-in service's own files already; nobody else can open it."""

    def __init__(self, path, store: CodeStore | None = None):
        self.path, self.store = Path(path), store if store is not None else STORE
        self._sock: socket.socket | None = None
        self._stop = threading.Event()

    def start(self) -> 'Local':
        st = os.stat(self.path.parent)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise PermissionError(f'{self.path.parent} must be this account\'s and closed to others (mode 0700)')
        if self.path.is_socket():
            self.path.unlink()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            sock.bind(str(self.path))
        finally:
            os.umask(old)
        os.chmod(self.path, 0o600)
        sock.listen(4)
        sock.settimeout(0.5)
        self._sock = sock
        threading.Thread(target=self._serve, name='codecatch-local', daemon=True).start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
        with _quiet():
            self.path.unlink()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn, _quiet():
                conn.settimeout(5)
                uid = _peer_uid(conn)
                if uid is not None and uid != os.geteuid():
                    continue
                conn.sendall(json.dumps(self.store.live(time.time())).encode())


def _peer_uid(conn: socket.socket) -> int | None:
    import struct
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
        return struct.unpack('3i', raw)[1]
    except (AttributeError, OSError):
        return None


def local_codes(path=None) -> list[dict]:
    """The running server's live codes: [{address, code, age}]. OSError when no server answers here."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(path or os.environ.get(SOCKET_ENV) or SOCKET))
        buf = b''
        while chunk := s.recv(65536):
            buf += chunk
            if len(buf) > 1 << 20:
                raise OSError('too long an answer')
    try:
        return json.loads(buf or b'[]')
    except ValueError:
        raise OSError('not an answer') from None


# ── from the environment ────────────────────────────────────────────
def enabled(env=None) -> bool:
    env = os.environ if env is None else env
    return (env.get(ENV) or '').strip() == '1'


def listen_address(env=None) -> str | None:
    """Where the receiver listens: STORAGEFORGE_CODECATCH_LISTEN (an address), or the address this container's own name resolves to,
    its address on the compose network, which is what the sign-in service reaches by the name storageforge. Never every interface
    (0.0.0.0, ::) and never loopback: None then."""
    env = os.environ if env is None else env
    given = (env.get(LISTEN_ENV) or '').strip()
    if given:
        try:
            a = ipaddress.ip_address(given)
        except ValueError:
            return None
        return None if a.is_unspecified else a.compressed
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, type=socket.SOCK_STREAM)
    except OSError:
        return None
    for family in (socket.AF_INET, socket.AF_INET6):
        for fam, *_rest, sa in infos:
            if fam != family:
                continue
            try:
                a = ipaddress.ip_address(sa[0].split('%')[0])
            except ValueError:
                continue
            if not (a.is_loopback or a.is_unspecified or a.is_link_local):
                return a.compressed
    return None


RUNNING: Server | None = None       # the one start() started in this process, for status()


def status(env=None) -> str:
    """For the Setup page: 'off' (not asked for), 'running', or 'down' (asked for, and not taking mail: codes do not arrive, though
    sign-in itself works, as the sign-in service does not check its mail server when it starts)."""
    if not enabled(env):
        return 'off'
    return 'running' if RUNNING is not None and RUNNING.alive() else 'down'


def start(store: CodeStore | None = None, env=None) -> Server | None:
    """The receiver, when STORAGEFORGE_CODECATCH=1, with the certificate `authelia init` made for it (smtp.crt, smtp.key). None, said
    once, when it is off or cannot start: the sign-in service then cannot mail its codes, and says so in its own log."""
    from . import authelia
    env = os.environ if env is None else env
    if not enabled(env):
        return None
    host = listen_address(env)
    if host is None:
        errlog.say('codecatch: no address on the compose network to listen on (set STORAGEFORGE_CODECATCH_LISTEN): confirmation codes '
                   'are not caught')
        return None
    tls = authelia.tls_folder(authelia.folder())
    try:
        server = Server(host, authelia.SMTP_PORT, tls / 'smtp.crt', tls / 'smtp.key', store, peer=(env.get(PEER_ENV) or PEER).strip())
        server.start()
    except (OSError, ssl.SSLError) as exc:
        errlog.say(f'codecatch: not started ({exc.__class__.__name__}: {getattr(exc, "strerror", None) or "see storageforge-index authelia init"}): '
                   'confirmation codes are not caught')
        return None
    global RUNNING
    RUNNING = server
    errlog.say(f'codecatch: taking the sign-in service\'s confirmation codes on {host}:{server.port}')
    try:
        server.local = Local(env.get(SOCKET_ENV) or SOCKET, server.store).start()
    except OSError as exc:
        errlog.say(f'codecatch: no socket for `authelia codes` ({exc.__class__.__name__}): codes show on invite pages and on Setup only')
    return server
