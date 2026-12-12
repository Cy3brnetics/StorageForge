"""TEMPORARY: everything SF Files takes from Authelia, behind one module, until main's own Authelia port lands (the owner's answer 14
of 2026-12-12, "authelia will be ported to the main branch"). When it does, this file is the only one to change: each name below becomes
a call into main's Authelia support, and the rest of SF Files does not notice. The interface (what web.py, cli.py and the tests use):

    ROLES, PERMISSIONS, DEFAULT_GROUPS   SF Files' roles (highest first), what each may do, and the groups they come from
    HEADERS, AccessError                 the identity headers the proxy sets; the refusal of a request that carries them wrongly
    trusted(spec=None) -> Trusted        the peers identity headers are believed from (STORAGEFORGE_FILES_TRUSTED_PROXIES, loopback)
    identity(remote_addr, headers, trusted, groups_to_roles) -> dict | None
                                         {username, groups, role, permissions, name, email}; None without identity headers;
                                         AccessError for headers from an untrusted peer or not as Authelia sends them
    client_address(remote_addr, headers, trusted) -> str
    parse_mapping(text) / mapping(conn)  the group to role mapping, given or kept (setting role_groups), DEFAULT_GROUPS by default
    folder(data_dir) -> Path             where Authelia's configuration lives (STORAGEFORGE_FILES_AUTHELIA_DIR, <data>/authelia)
    write_config(where, domain, port, groups_to_roles, display_name='', tls_dir='/tls') -> {made}
                                         configuration.yml for the compose file's Authelia: file users (argon2id), default_policy deny,
                                         two_factor for the domain and the mapped groups, session cookie COOKIE, TLS on the internal pair
    list_users / add_user / set_password / remove_user (where, ...)   the users file, the break-glass way in
    AutheliaError, MIN_PASSWORD

What main's port is expected to provide for that switch (the design lists the same, *Authentication: one adapter*):
    - identity from Remote-User/Remote-Groups/Remote-Name/Remote-Email, believed only from configured trusted peers, refusing the
      request when they come from anywhere else, with the caller's own roles and permissions;
    - a trusted-proxy set read from a service's own variable, names resolved again from time to time;
    - Authelia configuration generation for a service of its own (its domain, port, groups, session cookie name, TLS files);
    - the users file (argon2id, Authelia's own parameters) with add, password, remove and list.
SF Files does not need its second-factor API (re-confirm) in phase 1; that comes with the write phase.

The code below is the minimum of SF Edge's access.py and authelia.py (proxy branch) that SF Files uses, with its own names.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from storageforge_common import keyfiles

from . import store

ROLES = ('admin', 'editor', 'viewer')
PERMISSIONS = {
    'viewer': frozenset({'view'}),
    'editor': frozenset({'view', 'edit'}),
    'admin': frozenset({'view', 'edit', 'audit', 'settings'}),
}
DEFAULT_GROUPS = {'files-admins': 'admin', 'files-editors': 'editor', 'files-viewers': 'viewer'}
HEADERS = ('Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email')
GROUP = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]{0,127}')
USERNAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]{0,127}')
TRUSTED_ENV = 'STORAGEFORGE_FILES_TRUSTED_PROXIES'
DEFAULT_TRUSTED = '127.0.0.1 ::1'
RESOLVE_EVERY = 30
COOKIE = 'files_session'
USER = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
MIN_PASSWORD = 12
ARGON2 = {'iterations': 3, 'memory': 65536, 'parallelism': 4, 'key_length': 32, 'salt_length': 16}   # Authelia's own defaults
SECRETS = ('jwt', 'session', 'storage_key')
CONTAINER_DIR = '/config'
TLS_IN_CONTAINER = '/tls'


class AccessError(ValueError):
    pass


class AutheliaError(ValueError):
    pass


# ── the group to role mapping ───────────────────────────────────────
def parse_mapping(text: str) -> dict[str, str]:
    out = {}
    for part in (text or '').replace(' ', ',').split(','):
        if not part:
            continue
        group, _, role = part.partition('=')
        if not GROUP.fullmatch(group) or role not in ROLES:
            raise AccessError(f'{part!r}: a mapping is group=role, the role one of {", ".join(ROLES)}')
        out[group] = role
    if not out:
        raise AccessError('the mapping names no group')
    return out


def mapping(conn) -> dict[str, str]:
    try:
        stored = json.loads(store.get_setting(conn, 'role_groups') or '{}')
    except ValueError:
        stored = {}
    return stored or dict(DEFAULT_GROUPS)


def role_of(groups, groups_to_roles: dict[str, str]) -> str | None:
    mapped = {groups_to_roles[g] for g in groups if g in groups_to_roles}
    return next((r for r in ROLES if r in mapped), None)


# ── trusted proxies ─────────────────────────────────────────────────
class Trusted:
    """The addresses identity headers are believed from. Names are resolved again every RESOLVE_EVERY seconds (a recreated proxy
    container gets a new address)."""

    def __init__(self, spec: str | None = None):
        self.spec = (spec if spec is not None else os.environ.get(TRUSTED_ENV) or DEFAULT_TRUSTED).split()
        self._lock, self._at, self._nets = threading.Lock(), 0.0, []

    def _resolve(self) -> list:
        nets = []
        for item in self.spec:
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
                continue
            except ValueError:
                pass
            try:
                for info in socket.getaddrinfo(item, None):
                    nets.append(ipaddress.ip_network(info[4][0].split('%')[0]))
            except OSError:
                pass                     # a name that does not resolve now trusts nothing until it does
        return nets

    def __contains__(self, address) -> bool:
        try:
            ip = ipaddress.ip_address(str(address or '').split('%')[0])
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        with self._lock:
            if time.monotonic() - self._at > RESOLVE_EVERY:
                self._nets, self._at = self._resolve(), time.monotonic()
            nets = list(self._nets)
        return any(ip in n for n in nets if n.version == ip.version)


def trusted(spec: str | None = None) -> Trusted:
    return Trusted(spec)


# ── one request ─────────────────────────────────────────────────────
def identity(remote_addr: str, headers, trusted: Trusted, groups_to_roles: dict[str, str]) -> dict | None:
    """The user of a request, None when it carries no identity. AccessError (refuse it) when it carries identity headers from an
    address that is not a trusted proxy, or headers that are not what Authelia sends."""
    present = [h for h in HEADERS if headers.get(h) not in (None, '')]
    if not present:
        return None
    if remote_addr not in trusted:
        raise AccessError('identity headers from an address that is not the trusted proxy')
    user = headers.get('Remote-User') or ''
    if not USERNAME.fullmatch(user):
        raise AccessError('the proxy sent no valid Remote-User')
    groups = [g.strip() for g in (headers.get('Remote-Groups') or '').split(',') if g.strip()]
    if not all(GROUP.fullmatch(g) for g in groups):
        raise AccessError('the proxy sent groups that are not group names')
    role = role_of(groups, groups_to_roles)
    return {'username': user, 'groups': groups, 'role': role,
            'permissions': sorted(PERMISSIONS[role]) if role else [],
            'name': (headers.get('Remote-Name') or '')[:128], 'email': (headers.get('Remote-Email') or '')[:254]}


def client_address(remote_addr: str, headers, trusted: Trusted) -> str:
    """The browser's address: the proxy's X-Forwarded-For (which it overwrites) when the request came through it."""
    if remote_addr in trusted:
        fwd = (headers.get('X-Forwarded-For') or '').split(',')[-1].strip()
        try:
            return str(ipaddress.ip_address(fwd))
        except ValueError:
            pass
    return remote_addr


# ── Authelia beside SF Files ────────────────────────────────────────
def folder(data_dir) -> Path:
    return Path(os.environ.get('STORAGEFORGE_FILES_AUTHELIA_DIR') or Path(data_dir) / 'authelia')


def _write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f'.{path.name}.{os.urandom(4).hex()}')
    keyfiles.write_private(tmp, data)
    os.replace(tmp, path)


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


def config(domain: str, port: int, groups_to_roles: dict[str, str], display_name: str = '', tls_dir: str | None = TLS_IN_CONTAINER) -> dict:
    """Authelia's configuration for SF Files at https://<domain>:<port>/, its portal at /authelia. With tls_dir, it
    listens with TLS too, on the internal certificate there: Go's TLS offers X25519MLKEM768 first, so the proxy's and the
    controller's hop to it is hybrid as well."""
    if not re.fullmatch(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?', domain or ''):
        raise AutheliaError(f'{domain!r} is not a domain name: the sign-in cookie needs a name with a dot in it, not an address')
    url = f'https://{domain}' + ('' if port == 443 else f':{port}')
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
            'rules': [{'domain': domain, 'policy': 'two_factor', 'subject': [f'group:{g}' for g in sorted(groups_to_roles)]}]},
        'session': {'name': COOKIE, 'expiration': '8h', 'inactivity': '30m',
                    'cookies': [{'domain': domain, 'authelia_url': f'{url}/authelia', 'default_redirection_url': f'{url}/'}]},
        'regulation': {'max_retries': 5, 'find_time': '2m', 'ban_time': '15m'},
        'storage': {'local': {'path': f'{CONTAINER_DIR}/db.sqlite3'}},
        'notifier': {'filesystem': {'filename': f'{CONTAINER_DIR}/notification.txt'}},
    }


def write_config(where, domain: str, port: int, groups_to_roles: dict[str, str], display_name: str = '',
                 tls_dir: str | None = TLS_IN_CONTAINER) -> dict:
    """configuration.yml (again), and what is missing: the secrets and an empty users file. Returns what was made."""
    where = Path(where)
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(where, 0o700)
    (where / 'secrets').mkdir(mode=0o700, exist_ok=True)
    made = []
    for name in SECRETS:
        if not (where / 'secrets' / name).exists():
            keyfiles.write_private(where / 'secrets' / name, secrets.token_hex(32).encode())
            made.append(f'secrets/{name}')
    if not (where / 'users_database.yml').exists():
        _write(where / 'users_database.yml', b'users: {}\n')
        made.append('users_database.yml')
    body = ('# Made by SF Files at each init: change its settings, not this file.\n'
            + yaml.safe_dump(config(domain, port, groups_to_roles, display_name, tls_dir), sort_keys=False))
    _write(where / 'configuration.yml', body.encode())
    return {'made': made}


# ── the users file ──────────────────────────────────────────────────
def _users(where) -> dict:
    path = Path(where) / 'users_database.yml'
    try:
        data = yaml.safe_load(keyfiles.read_private(path, 4 * 1024 * 1024)) or {}
    except FileNotFoundError:
        raise AutheliaError(f'{path} is not there: run storageforge-files init') from None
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
    if not groups or not all(GROUP.fullmatch(g) for g in groups):
        raise AutheliaError('give the user at least one group (files-admins, files-editors or files-viewers by default)')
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


# ── HOOK: a fresh second factor (waits for the sign-in redesign) ─────
class SecondFactorPending(Exception):
    """A change that needs a fresh second factor, asked for before the sign-in redesign gives SF Files one."""


def require_fresh_second_factor(user: dict, why: str, proof=None) -> None:
    """HOOK, NOT BUILT: delete and a forced overwrite (writing over a file someone else changed since it was loaded) need a fresh
    second factor (the design's *The guarded write path*). How SF Files asks for one waits for the sign-in redesign now under way on
    the edge (the coordinator's instruction of 2026-12-12), so for now every such change is refused here, and this is the one place
    that changes when it lands. proof is what the page will send (a TOTP code or a security key's assertion)."""
    raise SecondFactorPending(f'{why} needs a fresh second factor, which SF Files cannot ask for yet: reload the file and save again')
