"""Per-resource PIN / password gate on an exit (exit/pinauth.json, loopback HTTP service behind nginx auth_request).

Each HTTP resource with login='pin' keeps a salted scrypt hash and a version token (rotated whenever the PIN or password changes)
in exit/pinauth.json (0600, never plaintext). nginx asks this service on 127.0.0.1:PIN_PORT (/check) via auth_request:

    valid signed cookie (bound to resource, host, hash version and expiry)  -> 200 OK
    missing, expired or rotated cookie                                       -> 401 with Location: https://<host>/.sfe-pin?rd=<path>
    unknown resource or missing hash                                         -> 403 (fail closed)

Visitors sign in at /.sfe-pin (proxied to /form), which serves a plain white-labelled page (never names any product), verifies a
CSRF token and per-client brute-force lockout, checks the PIN/password with scrypt in constant time, and issues an HttpOnly,
SameSite=Lax (and Secure over HTTPS) HMAC-signed cookie. Changing or clearing the resource's PIN changes its version token and
invalidates every existing cookie at once.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.server
import ipaddress
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from pathlib import Path

FILE = 'pinauth.json'
DEFAULT_PORT = 9474
MIN_LEN = 4
MAX_LEN = 128
MIN_TTL = 300
MAX_TTL = 30 * 86400
DEFAULT_TTL = 12 * 3600
MAX_LABEL = 120
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LEN = 32
RESOURCE_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
HASH_RE = re.compile(r'^scrypt\$(\d{4,6})\$(\d{1,2})\$(\d{1,2})\$([A-Za-z0-9+/=]{16,64})\$([A-Za-z0-9+/=]{32,128})$')
FAIL_WINDOW = 900
LOCK_5 = 60
LOCK_10 = 300
MAX_TRACKED = 10000
CSRF_BUCKET = 900
MAX_BODY = 4096


class PinError(ValueError):
    """A PIN/password value or pinauth.json that cannot be accepted."""


def pin_port() -> int:
    try:
        p = int(os.environ.get('STORAGEFORGE_EDGE_EXIT_PIN_PORT') or DEFAULT_PORT)
    except ValueError:
        return DEFAULT_PORT
    return p if 1 <= p <= 65535 else DEFAULT_PORT


def check_secret(secret) -> str:
    if not isinstance(secret, str):
        raise PinError('the PIN or password must be text')
    if not MIN_LEN <= len(secret) <= MAX_LEN:
        raise PinError(f'a PIN or password is {MIN_LEN} to {MAX_LEN} characters')
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in secret):
        raise PinError('a PIN or password cannot contain control characters')
    return secret


def check_ttl(ttl) -> int:
    if ttl is None or ttl == '':
        return DEFAULT_TTL
    if isinstance(ttl, bool):
        raise PinError(f'session duration is {MIN_TTL} to {MAX_TTL} seconds')
    try:
        n = int(ttl)
    except (TypeError, ValueError):
        raise PinError(f'session duration is {MIN_TTL} to {MAX_TTL} seconds') from None
    if not MIN_TTL <= n <= MAX_TTL:
        raise PinError(f'session duration is {MIN_TTL} to {MAX_TTL} seconds')
    return n


def check_label(label) -> str:
    if label is None:
        return ''
    text = ' '.join(str(label).split())
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in text):
        raise PinError('the prompt note cannot contain control characters')
    return text[:MAX_LABEL]


def hash_pin(secret: str) -> str:
    """Salted scrypt hash of a PIN or password. Never stores plaintext."""
    s = check_secret(secret)
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(s.encode('utf-8'), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_LEN)
    return f'scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}'


def valid_hash(stored) -> bool:
    if not isinstance(stored, str):
        return False
    m = HASH_RE.fullmatch(stored)
    if not m:
        return False
    n, r, p = int(m[1]), int(m[2]), int(m[3])
    if n < 1024 or n > 65536 or (n & (n - 1)) != 0 or not 1 <= r <= 16 or not 1 <= p <= 4:
        return False
    try:
        salt = base64.b64decode(m[4], validate=True)
        dk = base64.b64decode(m[5], validate=True)
    except ValueError:
        return False
    return len(salt) >= 8 and len(dk) >= 16


def pin_version(stored: str) -> str:
    """Short version fingerprint derived from the salted hash: changes on every rotation, invalidating old cookies."""
    return hashlib.sha256(str(stored).encode('ascii')).hexdigest()[:16]


def verify_pin(secret: str, stored: str) -> bool:
    if not isinstance(secret, str) or not valid_hash(stored):
        return False
    m = HASH_RE.fullmatch(stored)
    if not m:
        return False
    n, r, p = int(m[1]), int(m[2]), int(m[3])
    salt = base64.b64decode(m[4])
    want = base64.b64decode(m[5])
    got = hashlib.scrypt(secret.encode('utf-8'), salt=salt, n=n, r=r, p=p, dklen=len(want))
    return hmac.compare_digest(got, want)


def parse(text: str | None) -> dict | None:
    """Strictly parse and validate exit/pinauth.json, or return None when absent."""
    if not text:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        raise PinError('pinauth.json is not valid JSON') from None
    if not isinstance(doc, dict) or doc.get('version') != 1:
        raise PinError('pinauth.json must have version 1')
    brand = check_label(doc.get('brand') or '')
    raw = doc.get('resources')
    if not isinstance(raw, dict):
        raise PinError('pinauth.json resources must be an object')
    resources = {}
    for name, rec in raw.items():
        if not isinstance(name, str) or not RESOURCE_RE.fullmatch(name):
            raise PinError(f'pinauth.json: invalid resource name {str(name)[:40]!r}')
        if not isinstance(rec, dict) or not valid_hash(rec.get('hash')):
            raise PinError(f'pinauth.json: {name} has an invalid PIN hash')
        ver = str(rec.get('ver') or '')
        if not re.fullmatch(r'[0-9a-f]{16}', ver):
            raise PinError(f'pinauth.json: {name} has an invalid version')
        resources[name] = {'hash': rec['hash'], 'ver': ver, 'ttl': check_ttl(rec.get('ttl')), 'label': check_label(rec.get('label'))}
    return {'version': 1, 'brand': brand, 'resources': resources}


def config_text(resources: dict[str, dict], brand: str = '') -> str:
    return json.dumps({'version': 1, 'brand': check_label(brand), 'resources': resources}, sort_keys=True)


def safe_redirect(rd: str | None) -> str:
    """Only same-origin relative paths: blocks open redirects."""
    if not isinstance(rd, str):
        return '/'
    s = rd.strip()
    if not s or not s.startswith('/') or s.startswith('//') or '\\' in s or len(s) > 1024 \
            or any(ord(c) < 0x21 or ord(c) > 0x7e for c in s):       # a browser drops a tab in a URL: "/<tab>/host" is "//host" to it
        return '/'
    if s.startswith('/.sfe-pin'):
        return '/'
    return s


def cookie_name(resource: str) -> str:
    return 'sfe_pin_' + resource.replace('-', '_')


def _sign(key: bytes, payload: str) -> str:
    mac = hmac.new(key, payload.encode('utf-8'), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode('ascii').rstrip('=')


def make_cookie_value(key: bytes, resource: str, host: str, ver: str, exp: int) -> str:
    sig = _sign(key, f'pin-cookie\n{resource}\n{host.lower()}\n{ver}\n{exp}')
    return f'{exp}.{ver}.{sig}'


def verify_cookie_value(key: bytes, resource: str, host: str, ver: str, token: str, now: float | None = None) -> bool:
    if not isinstance(token, str) or token.count('.') != 2:
        return False
    exp_s, got_ver, got_sig = token.split('.', 2)
    if not exp_s.isdigit() or not hmac.compare_digest(got_ver, ver):
        return False
    exp = int(exp_s)
    if exp <= int(now if now is not None else time.time()):
        return False
    want = _sign(key, f'pin-cookie\n{resource}\n{host.lower()}\n{ver}\n{exp}')
    return hmac.compare_digest(got_sig, want)


def _csrf_token(key: bytes, resource: str, host: str, bucket: int) -> str:
    return _sign(key, f'pin-csrf\n{resource}\n{host.lower()}\n{bucket}')


def verify_csrf(key: bytes, resource: str, host: str, token: str, now: float | None = None) -> bool:
    if not isinstance(token, str) or not token:
        return False
    cur = int((now if now is not None else time.time()) // CSRF_BUCKET)
    return any(hmac.compare_digest(token, _csrf_token(key, resource, host, b)) for b in (cur, cur - 1))


def load_key(state: Path | None) -> bytes:
    """32-byte HMAC key for signing PIN session cookies, persisted under state/ (0600) or ephemeral in tests."""
    if state is None:
        return secrets.token_bytes(32)
    path = Path(state) / 'pin_cookie.key'
    try:
        raw = path.read_bytes()
        if len(raw) == 32:
            return raw
    except OSError:
        pass
    key = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name('.pin_cookie.key.new')
    tmp.write_bytes(key)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return key


def render_form(host: str, rd: str, csrf: str, brand: str = '', label: str = '', error: str = '') -> bytes:
    """White-labelled PIN / password prompt page (no product name anywhere)."""
    title = f'Access required · {brand}' if brand else 'Access required'
    h_title = html.escape(title)
    h_brand = html.escape(brand) if brand else ''
    h_host = html.escape(host)
    h_label = html.escape(label) if label else ''
    h_err = html.escape(error) if error else ''
    h_rd = html.escape(rd, quote=True)
    h_csrf = html.escape(csrf, quote=True)
    body = (
        '<!doctype html>\n'
        '<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{h_title}</title>'
        '<style>'
        ':root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--fg:#181b20;--muted:#5b6270;--bd:#d8dde6;--acc:#2563eb;--err:#b91c1c;--errbg:#fef2f2}'
        '@media(prefers-color-scheme:dark){:root{--bg:#0f1217;--card:#171c24;--fg:#edf0f5;--muted:#9aa3b2;--bd:#2a3240;--acc:#3b82f6;--err:#fca5a5;--errbg:#3b1518}}'
        '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.25rem;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,sans-serif}'
        'main{width:100%;max-width:24rem;background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:1.5rem;box-shadow:0 8px 24px rgba(0,0,0,.08)}'
        'h1{margin:0 0 .25rem;font-size:1.2rem}p{margin:.25rem 0 1rem;color:var(--muted);font-size:.92rem}'
        '.brand{font-weight:600;font-size:.85rem;color:var(--muted);margin-bottom:.5rem}'
        '.err{background:var(--errbg);color:var(--err);border:1px solid currentColor;border-radius:8px;padding:.6rem .75rem;margin-bottom:1rem;font-size:.9rem}'
        'label{display:block;font-size:.88rem;font-weight:500;margin-bottom:.35rem}'
        'input[type=password]{width:100%;padding:.65rem .75rem;border:1px solid var(--bd);border-radius:8px;background:transparent;color:var(--fg);font:inherit;margin-bottom:1rem}'
        'button{width:100%;padding:.65rem 1rem;border:0;border-radius:8px;background:var(--acc);color:#fff;font:600 15px/1.2 system-ui,sans-serif;cursor:pointer}'
        '</style></head><body><main>'
        + (f'<div class="brand">{h_brand}</div>' if h_brand else '')
        + f'<h1>Access required</h1><p>{h_label or ("Enter the PIN or password for " + h_host + ".")}</p>'
        + (f'<div class="err" role="alert">{h_err}</div>' if h_err else '')
        + '<form method="post" action="/.sfe-pin">'
        + f'<input type="hidden" name="rd" value="{h_rd}">'
        + f'<input type="hidden" name="csrf" value="{h_csrf}">'
        + '<label for="pin">PIN or password</label>'
        + '<input id="pin" name="pin" type="password" autocomplete="current-password" required autofocus maxlength="128">'
        + '<button type="submit">Continue</button></form></main></body></html>\n'
    )
    return body.encode('utf-8')


def client_key(client: str) -> str:
    """Who the limit counts: an IPv4 address, or an IPv6 /64, since one subscriber has a whole /64 to send from."""
    try:
        ip = ipaddress.ip_address(client)
    except ValueError:
        return client
    if ip.version == 6:
        return str(ip.ipv4_mapped) if ip.ipv4_mapped else str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


class Limiter:
    """Per-(client, resource) brute-force backoff for failed PIN attempts."""

    def __init__(self):
        self._lock = threading.Lock()
        self._state: dict[tuple[str, str], tuple[int, float, float]] = {}  # (fails, first_at, locked_until)

    def blocked_for(self, client: str, resource: str, now: float | None = None) -> int:
        t = now if now is not None else time.time()
        with self._lock:
            rec = self._state.get((client, resource))
            if not rec:
                return 0
            fails, first, until = rec
            if until > t:
                return int(until - t) + 1
            if t - first > FAIL_WINDOW:
                self._state.pop((client, resource), None)
            return 0

    def fail(self, client: str, resource: str, now: float | None = None) -> int:
        t = now if now is not None else time.time()
        with self._lock:
            if len(self._state) >= MAX_TRACKED:
                self._state = {k: v for k, v in self._state.items() if t - v[1] <= FAIL_WINDOW or v[2] > t}
                if len(self._state) >= MAX_TRACKED:
                    self._state.clear()
            fails, first, _ = self._state.get((client, resource), (0, t, 0.0))
            if t - first > FAIL_WINDOW:
                fails, first = 0, t
            fails += 1
            wait = LOCK_10 if fails >= 10 else LOCK_5 if fails >= 5 else 0
            self._state[(client, resource)] = (fails, first, t + wait if wait else 0.0)
            return wait

    def clear(self, client: str, resource: str) -> None:
        with self._lock:
            self._state.pop((client, resource), None)


class PinAuth:
    """Loopback HTTP server for nginx auth_request (/check) and the PIN entry page (/form, /logout)."""

    def __init__(self, state: Path | None = None, port: int | None = None, cfg: dict | None = None):
        self.key = load_key(state)
        self.limiter = Limiter()
        self._asking = threading.Lock()      # one guess at a time: a burst cannot pass the limit before its failures count
        self._lock = threading.Lock()
        self._cfg: dict = cfg or {'version': 1, 'brand': '', 'resources': {}}
        self._port = pin_port() if port is None else int(port)
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def sync(self, cfg: dict | None) -> None:
        with self._lock:
            self._cfg = cfg or {'version': 1, 'brand': '', 'resources': {}}

    def sync_files(self, files: dict[str, str] | None) -> None:
        text = (files or {}).get(FILE)
        self.sync(parse(text) if text else None)

    def _resource(self, name: str) -> tuple[dict | None, str]:
        with self._lock:
            return self._cfg.get('resources', {}).get(name), self._cfg.get('brand', '')

    def start(self) -> int:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def _send(self, code: int, body: bytes = b'', content_type: str = 'text/plain; charset=utf-8',
                      extra: dict[str, str] | None = None) -> None:
                self.send_response(code)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('Referrer-Policy', 'no-referrer')
                self.send_header('X-Frame-Options', 'DENY')
                self.send_header('Content-Security-Policy',
                                 "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body and self.command != 'HEAD':
                    self.wfile.write(body)

            def _ctx(self) -> tuple[str, str, str, str]:
                res = (self.headers.get('X-Sfe-Resource') or '').strip()
                host = (self.headers.get('X-Forwarded-Host') or self.headers.get('Host') or '').strip().lower()
                proto = (self.headers.get('X-Forwarded-Proto') or 'https').strip().lower()
                client = (self.headers.get('X-Real-IP') or self.client_address[0] or '').strip()
                return res, host, proto, client_key(client)

            def _cookie(self, name: str) -> str:
                raw = self.headers.get('Cookie') or ''
                if not raw:
                    return ''
                # by hand: SimpleCookie drops every cookie when the service behind sets one it cannot read (JSON, say)
                for part in raw.split(';'):
                    k, _, v = part.strip().partition('=')
                    if k == name:
                        return v
                return ''

            def do_GET(self):
                parts = urllib.parse.urlsplit(self.path)
                res_name, host, proto, _client = self._ctx()
                rec, brand = outer._resource(res_name)
                if parts.path == '/check':
                    if not rec or not host:
                        return self._send(403, b'denied')
                    tok = self._cookie(cookie_name(res_name))
                    if verify_cookie_value(outer.key, res_name, host, rec['ver'], tok):
                        return self._send(200, b'ok', extra={'X-Sfe-Pin-Auth': 'ok'})
                    rd = safe_redirect(self.headers.get('X-Original-URI') or '/')
                    # a full URL: nginx's error_page takes a path as an internal redirect, and the browser would get a 302 to nowhere
                    loc = f'{"http" if proto == "http" else "https"}://{host}/.sfe-pin?rd=' + urllib.parse.quote(rd, safe='/')
                    return self._send(401, b'pin required', extra={'Location': loc})
                if parts.path == '/form':
                    if not rec or not host:
                        return self._send(403, b'access denied')
                    qs = urllib.parse.parse_qs(parts.query)
                    rd = safe_redirect((qs.get('rd') or ['/'])[0])
                    if (qs.get('logout') or [''])[0] == '1':
                        c = f'{cookie_name(res_name)}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'
                        return self._send(303, b'', extra={'Set-Cookie': c, 'Location': '/.sfe-pin'})
                    csrf = _csrf_token(outer.key, res_name, host, int(time.time() // CSRF_BUCKET))
                    page = render_form(host, rd, csrf, brand=brand, label=rec.get('label', ''))
                    return self._send(200, page, 'text/html; charset=utf-8')
                return self._send(404, b'not found')

            def do_HEAD(self):
                return self.do_GET()

            def do_POST(self):
                parts = urllib.parse.urlsplit(self.path)
                if parts.path != '/form':
                    return self._send(404, b'not found')
                res_name, host, proto, client = self._ctx()
                rec, brand = outer._resource(res_name)
                if not rec or not host:
                    return self._send(403, b'access denied')
                try:
                    n = int(self.headers.get('Content-Length') or 0)
                except ValueError:
                    return self._send(400, b'bad request')
                if n <= 0 or n > MAX_BODY:
                    return self._send(413 if n > MAX_BODY else 400, b'bad request')
                raw = self.rfile.read(n).decode('utf-8', 'replace')
                form = urllib.parse.parse_qs(raw, keep_blank_values=True)
                rd = safe_redirect((form.get('rd') or ['/'])[0])
                csrf = (form.get('csrf') or [''])[0]
                secret = (form.get('pin') or [''])[0]
                new_csrf = _csrf_token(outer.key, res_name, host, int(time.time() // CSRF_BUCKET))
                if not verify_csrf(outer.key, res_name, host, csrf):
                    page = render_form(host, rd, new_csrf, brand=brand, label=rec.get('label', ''),
                                       error='Session expired. Please try again.')
                    return self._send(400, page, 'text/html; charset=utf-8')
                with outer._asking:
                    wait = outer.limiter.blocked_for(client, res_name)
                    good = not wait and verify_pin(secret, rec['hash'])
                    lock = 0 if wait or good else outer.limiter.fail(client, res_name)
                    if good:
                        outer.limiter.clear(client, res_name)
                if wait:
                    page = render_form(host, rd, new_csrf, brand=brand, label=rec.get('label', ''),
                                       error=f'Too many failed attempts. Try again in {wait} seconds.')
                    return self._send(429, page, 'text/html; charset=utf-8', extra={'Retry-After': str(wait)})
                if good:
                    exp = int(time.time()) + rec['ttl']
                    val = make_cookie_value(outer.key, res_name, host, rec['ver'], exp)
                    sec = '; Secure' if proto == 'https' else ''
                    cookie = f'{cookie_name(res_name)}={val}; Path=/; HttpOnly; SameSite=Lax; Max-Age={rec["ttl"]}{sec}'
                    return self._send(303, b'', extra={'Set-Cookie': cookie, 'Location': rd})
                msg = (f'Too many failed attempts. Try again in {lock} seconds.' if lock else 'Incorrect PIN or password.')
                page = render_form(host, rd, new_csrf, brand=brand, label=rec.get('label', ''), error=msg)
                return self._send(429 if lock else 401, page, 'text/html; charset=utf-8',
                                  extra={'Retry-After': str(lock)} if lock else None)

            def log_message(self, *a):
                pass

        self._server = http.server.ThreadingHTTPServer(('127.0.0.1', self._port), Handler)
        self._port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, name='pin-auth', daemon=True)
        self._thread.start()
        return self._port

    @property
    def port(self) -> int:
        return self._port

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
