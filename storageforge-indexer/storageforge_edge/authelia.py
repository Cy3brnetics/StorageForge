"""Authelia beside the edge controller: its generated configuration, its users file, and the fresh second factor a plan's apply asks
for (the owner's decision of 2026-12-12: Authelia is the sign-in for everything).

    <authelia>/                 $STORAGEFORGE_EDGE_AUTHELIA_DIR, <data>/authelia by default; /config in the authelia container
        configuration.yml       written by init, again on each init (it holds no secret): file users, SQLite, default_policy: deny,
                                two_factor for the edge controller's domain and only for the mapped groups; the same for
                                PAGE_NAME, the name remote devices reach the page by through an exit (edgedevices.ADMIN), with
                                a session cookie of its own
        users_database.yml      the users, argon2id hashes; `storageforge-edge authelia user add|passwd|remove|list` edits it,
                                and Authelia reads it again when it changes (watch: true)
        secrets/                jwt, session, storage_key: 64 random characters each, 0600, made once
        assets/                 logo.png and favicon.ico for the portal (brand.py): the operator's, or transparent ones
        db.sqlite3              Authelia's own: the users' TOTP and WebAuthn registrations
        notification.txt        where Authelia writes the one-time codes that confirm a user's identity (no mail server)

**The re-confirm before a plan is applied.** Authelia 4.39 has elevated sessions only for its own settings pages (a one-time code
by its notifier), and its forward-auth answer carries no time of authentication, so neither can say "this person proved it is them
a moment ago" to an application. What the controller does instead: the apply request carries a fresh second factor, a TOTP code or
a WebAuthn assertion, and the controller hands it to Authelia's own second-factor API with the user's Authelia session cookie
(POST /api/secondfactor/totp, or GET then POST /api/secondfactor/webauthn). Authelia checks it against the user's own registered
device, refuses a TOTP code used before, and counts failures in its regulation; only its OK lets the plan apply. The password is
not asked again: Authelia's portal is the only place a password is typed.

**How long a sign-in lasts.** 8 hours at most (expiration), and 30 minutes without a request (inactivity). Authelia's "remember me"
is turned off (remember_me: -1): a session it remembers lasts a month and is never ended for inactivity, so it would undo both. Each
request through the proxy's forward-auth counts as use, a status poll from an open page too, so the page itself stops polling after a
few minutes without input and signs out after IDLE_MINUTES (a setting, IDLE_RANGE) without input (shell.js, Shell.idle): the
inactivity limit here is what ends a session when the page is not open at all.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import ssl
import urllib.error
import urllib.request
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from . import access, keys, store

USER = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
MIN_PASSWORD = 12
# Authelia's own defaults for argon2id: what `authelia crypto hash generate argon2` makes
ARGON2 = {'iterations': 3, 'memory': 65536, 'parallelism': 4, 'key_length': 32, 'salt_length': 16}
SECRETS = ('jwt', 'session', 'storage_key')
COOKIE = 'edge_session'
CONTAINER_DIR = '/config'
TLS_IN_CONTAINER = '/tls'          # the TLS volume, read-only in the authelia container
ELEVATE_TIMEOUT = 10
PAGE_NAME, PAGE_PORT = 'edge-admin.edge.internal', 8443     # edgedevices.private_name(ADMIN), ADMIN_PORT


class AutheliaError(ValueError):
    pass


def folder(data_dir) -> Path:
    return Path(os.environ.get('STORAGEFORGE_EDGE_AUTHELIA_DIR') or Path(data_dir) / 'authelia')


def _write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f'.{path.name}.{os.urandom(4).hex()}')
    keys.write_private(tmp, data)
    os.replace(tmp, path)


# ── passwords ───────────────────────────────────────────────────────
def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode().rstrip('=')


def hash_password(password: str) -> str:
    """An argon2id hash in the PHC form Authelia reads: $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>."""
    if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= 1024:
        raise AutheliaError(f'a password is {MIN_PASSWORD} to 1024 characters')
    salt = os.urandom(ARGON2['salt_length'])
    digest = Argon2id(salt=salt, length=ARGON2['key_length'], iterations=ARGON2['iterations'], lanes=ARGON2['parallelism'],
                      memory_cost=ARGON2['memory']).derive(password.encode())
    return f'$argon2id$v=19$m={ARGON2["memory"]},t={ARGON2["iterations"]},p={ARGON2["parallelism"]}${_b64(salt)}${_b64(digest)}'


def check_hash(password: str, phc: str) -> bool:
    m = re.fullmatch(r'\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)', phc or '')
    if not m:
        return False
    unb = lambda s: base64.b64decode(s + '=' * (-len(s) % 4))  # noqa: E731
    want = unb(m[5])
    try:
        Argon2id(salt=unb(m[4]), length=len(want), iterations=int(m[2]), lanes=int(m[3]), memory_cost=int(m[1])).verify(password.encode(), want)
        return True
    except Exception:
        return False


# ── the configuration ───────────────────────────────────────────────
SESSION_EXPIRATION, SESSION_INACTIVITY = '8h', '30m'
IDLE_SETTING, IDLE_MINUTES, IDLE_RANGE = 'idle_signout_minutes', 15, (5, 30)


def idle_minutes(conn) -> int:
    """The minutes without input after which the open page signs out (IDLE_MINUTES unless set; never outside IDLE_RANGE)."""
    try:
        n = int(store.get_setting(conn, IDLE_SETTING) or IDLE_MINUTES)
    except ValueError:
        n = IDLE_MINUTES
    return min(max(n, IDLE_RANGE[0]), IDLE_RANGE[1])


def set_idle_minutes(conn, minutes: int) -> int:
    lo, hi = IDLE_RANGE
    if not isinstance(minutes, int) or isinstance(minutes, bool) or not lo <= minutes <= hi:
        raise AutheliaError(f'the idle sign-out is {lo} to {hi} minutes (the sign-in service ends a session after {SESSION_INACTIVITY} '
                            'without use anyway)')
    store.set_setting(conn, IDLE_SETTING, str(minutes))
    return minutes


def config(domain: str, port: int, groups_to_roles: dict[str, str], display_name: str = '', tls_dir: str | None = TLS_IN_CONTAINER) -> dict:
    """Authelia's configuration for the edge controller at https://<domain>:<port>/, its portal at /authelia. With tls_dir, it
    listens with TLS too, on the internal certificate there: Go's TLS offers X25519MLKEM768 first, so the proxy's and the
    controller's hop to it is hybrid as well."""
    if not re.fullmatch(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?', domain or ''):
        raise AutheliaError(f'{domain!r} is not a domain name: the sign-in cookie needs a name with a dot in it, not an address')
    url = f'https://{domain}' + ('' if port == 443 else f':{port}')
    page = f'https://{PAGE_NAME}:{PAGE_PORT}'
    subject = [f'group:{g}' for g in sorted(groups_to_roles)]
    return {
        'theme': 'auto',
        'server': {'address': 'tcp://:9091/authelia', 'asset_path': f'{CONTAINER_DIR}/assets/',
                   **({'tls': {'certificate': f'{tls_dir}/internal.crt', 'key': f'{tls_dir}/internal.key'}} if tls_dir else {})},
        'log': {'level': 'info'},
        'totp': {'issuer': display_name or domain, 'disable_reuse_security_policy': False},
        'webauthn': {'disable': False, 'display_name': display_name or domain, 'selection_criteria': {'user_verification': 'preferred'}},
        'authentication_backend': {
            'password_reset': {'disable': True},
            'file': {'path': f'{CONTAINER_DIR}/users_database.yml', 'watch': True,
                     'password': {'algorithm': 'argon2', 'argon2': {'variant': 'argon2id', **ARGON2}}}},
        'access_control': {
            'default_policy': 'deny',
            'rules': [{'domain': domain, 'policy': 'two_factor', 'subject': subject},
                      {'domain': PAGE_NAME, 'policy': 'two_factor', 'subject': subject}]},
        'session': {'name': COOKIE, 'expiration': SESSION_EXPIRATION, 'inactivity': SESSION_INACTIVITY, 'remember_me': -1,
                    'cookies': [{'domain': domain, 'authelia_url': f'{url}/authelia', 'default_redirection_url': f'{url}/'},
                                {'domain': PAGE_NAME, 'authelia_url': f'{page}/authelia', 'default_redirection_url': f'{page}/'}]},
        'regulation': {'max_retries': 5, 'find_time': '2m', 'ban_time': '15m'},
        'storage': {'local': {'path': f'{CONTAINER_DIR}/db.sqlite3'}},
        'notifier': {'filesystem': {'filename': f'{CONTAINER_DIR}/notification.txt'}},
    }


def write(where, domain: str, port: int, groups_to_roles: dict[str, str], display_name: str = '', tls_dir: str | None = TLS_IN_CONTAINER) -> dict:
    """configuration.yml (again), and what is missing: the secrets and an empty users file. Returns what was made."""
    where = Path(where)
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(where, 0o700)
    (where / 'secrets').mkdir(mode=0o700, exist_ok=True)
    made = []
    for name in SECRETS:
        if not (where / 'secrets' / name).exists():
            keys.write_private(where / 'secrets' / name, secrets.token_hex(32).encode())
            made.append(f'secrets/{name}')
    if not (where / 'users_database.yml').exists():
        _write(where / 'users_database.yml', b'users: {}\n')
        made.append('users_database.yml')
    body = ('# Made by the edge controller at each init: change its settings, not this file.\n'
            + yaml.safe_dump(config(domain, port, groups_to_roles, display_name, tls_dir), sort_keys=False))
    _write(where / 'configuration.yml', body.encode())
    return {'made': made}


def env_for_container() -> dict:
    """The environment the authelia container reads its secrets from (docker-compose.edge.yml has the same)."""
    return {'AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE': f'{CONTAINER_DIR}/secrets/jwt',
            'AUTHELIA_SESSION_SECRET_FILE': f'{CONTAINER_DIR}/secrets/session',
            'AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE': f'{CONTAINER_DIR}/secrets/storage_key'}


# ── the users file ──────────────────────────────────────────────────
def _users(where) -> dict:
    path = Path(where) / 'users_database.yml'
    try:
        data = yaml.safe_load(keys.read_private(path, 4 * 1024 * 1024)) or {}
    except FileNotFoundError:
        raise AutheliaError(f'{path} is not there: run storageforge-edge init') from None
    return data.get('users') or {}


def _save_users(where, users: dict) -> None:
    _write(Path(where) / 'users_database.yml', yaml.safe_dump({'users': users}, sort_keys=True).encode())


def list_users(where) -> list[dict]:
    return [{'username': n, 'displayname': u.get('displayname', ''), 'email': u.get('email', ''), 'groups': u.get('groups', []),
             'disabled': bool(u.get('disabled'))} for n, u in sorted(_users(where).items())]


def add_user(where, username: str, password: str, groups, email: str = '', display_name: str = '') -> None:
    if not USER.fullmatch(username or ''):
        raise AutheliaError('a username is lower-case letters, digits and . _ -, at most 64')
    groups = list(groups)
    if not groups or not all(access.GROUP.fullmatch(g) for g in groups):
        raise AutheliaError('give the user at least one group (edge-admins, edge-operators or edge-viewers by default)')
    users = _users(where)
    if username in users:
        raise AutheliaError(f'there is a user {username} already')
    users[username] = {'disabled': False, 'displayname': display_name or username, 'email': email or f'{username}@localhost.invalid',
                       'groups': groups, 'password': hash_password(password)}
    _save_users(where, users)


def set_password(where, username: str, password: str) -> None:
    users = _users(where)
    if username not in users:
        raise AutheliaError(f'no user {username!r}')
    users[username]['password'] = hash_password(password)
    _save_users(where, users)


def remove_user(where, username: str) -> None:
    users = _users(where)
    if users.pop(username, None) is None:
        raise AutheliaError(f'no user {username!r}')
    _save_users(where, users)


def codes(where, lines: int = 40) -> str:
    """The end of notification.txt: the one-time codes that confirm a user's identity when they register a second factor."""
    path = Path(where) / 'notification.txt'
    if not path.exists():
        return ''
    return '\n'.join(path.read_text(errors='replace').splitlines()[-lines:])


# ── the fresh second factor at apply ────────────────────────────────
class Elevation:
    """Hands a second factor to Authelia's own API, with the user's Authelia session, and says whether Authelia took it.

    base is Authelia's address as the controller reaches it (STORAGEFORGE_EDGE_AUTHELIA_URL, https://authelia:9091/authelia by
    default, as in the compose file), its certificate checked against cafile (the internal one) and nothing else; public is the
    edge controller's own https://domain:port, which Authelia checks its session cookie against. send(method, url, headers, body)
    -> (status, answer[, Set-Cookie values]) is how it talks, so tests need no Authelia.

    Authelia gives the session a new id when a second factor is taken (against session fixation), in a Set-Cookie for its cookie:
    set_cookies keeps those of the last call, for the controller to hand on to the browser, which is otherwise signed out."""

    def __init__(self, base: str | None = None, public: str = '', send=None, cafile=None):
        self.base = (base or os.environ.get('STORAGEFORGE_EDGE_AUTHELIA_URL') or 'https://authelia:9091/authelia').rstrip('/')
        self.public = public.rstrip('/')
        self.send = send or (lambda *a: _send(*a, cafile=cafile))
        self.set_cookies: list[str] = []

    def _call(self, method: str, path: str, cookie: str, client: str, body) -> tuple[int, dict]:
        got = self.send(method, f'{self.base}{path}', self._headers(cookie, client), body)
        self.set_cookies = [c for c in (got[2] if len(got) > 2 else []) if c.split('=', 1)[0].strip() == COOKIE]
        return got[0], got[1] if isinstance(got[1], dict) else {}

    def _headers(self, cookie: str, client: str) -> dict:
        u = re.match(r'https://([^/]+)', self.public)
        return {'Cookie': f'{COOKIE}={cookie}', 'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': u[1] if u else '',
                'X-Forwarded-URI': '/authelia/', 'X-Forwarded-For': client, 'Origin': self.public,
                'Content-Type': 'application/json', 'Accept': 'application/json'}

    def totp(self, cookie: str, code: str, client: str) -> bool:
        if not cookie or not re.fullmatch(r'\d{6,8}', str(code or '')):
            return False
        status, answer = self._call('POST', '/api/secondfactor/totp', cookie, client, {'token': str(code)})
        return status == 200 and answer.get('status') == 'OK'

    def webauthn_options(self, cookie: str, client: str) -> dict:
        status, answer = self._call('GET', '/api/secondfactor/webauthn', cookie, client, None)
        if status != 200 or answer.get('status') != 'OK':
            raise AutheliaError('the sign-in service gave no security key challenge: is a key registered for you?')
        return answer.get('data') or {}

    def webauthn(self, cookie: str, credential: dict, client: str) -> bool:
        if not cookie or not isinstance(credential, dict):
            return False
        status, answer = self._call('POST', '/api/secondfactor/webauthn', cookie, client, {'response': credential})
        return status == 200 and answer.get('status') == 'OK'


def _send(method: str, url: str, headers: dict, body, cafile=None) -> tuple[int, dict, list[str]]:
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method, headers=headers)
    ctx = None
    if url.startswith('https:'):
        ctx = ssl.create_default_context(cafile=str(cafile)) if cafile else ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        with urllib.request.urlopen(req, timeout=ELEVATE_TIMEOUT, context=ctx) as resp:
            return resp.status, json.loads(resp.read(1024 * 1024) or b'{}'), resp.headers.get_all('Set-Cookie') or []
    except urllib.error.HTTPError as exc:
        cookies = exc.headers.get_all('Set-Cookie') or []
        try:
            return exc.code, json.loads(exc.read(65536) or b'{}'), cookies
        except ValueError:
            return exc.code, {}, cookies
    except (OSError, ValueError):
        return 0, {}, []

