"""Main's Authelia contract, with SF Files' own proxy, roles, cookie, TLS pair and users file.
No controller accounts or permissions are inherited. A fresh factor for destructive writes remains fail-closed.
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
from pathlib import Path

import yaml

from storageforge_common import keyfiles
from storageforge_index import authelia, identity as upstream

from . import store

ROLES = ('admin', 'editor', 'viewer')
PERMISSIONS = {
    'viewer': frozenset({'view'}),
    'editor': frozenset({'view', 'edit'}),
    'admin': frozenset({'view', 'edit', 'audit', 'settings'}),
}
DEFAULT_GROUPS = {'files-admins': 'admin', 'files-editors': 'editor', 'files-viewers': 'viewer'}
HEADERS = upstream.HEADERS
AccessError = upstream.IdentityError
AutheliaError = authelia.AutheliaError
MIN_PASSWORD = authelia.MIN_PASSWORD
list_users = authelia.list_users
add_user = authelia.add_user
set_password = authelia.set_password
remove_user = authelia.remove_user
TRUSTED_ENV = 'STORAGEFORGE_FILES_TRUSTED_PROXIES'
SECRET_ENV = 'STORAGEFORGE_FILES_PROXY_SECRET_FILE'
HOST_ENV = 'STORAGEFORGE_FILES_PROXY_HOST'
COOKIE = 'files_session'
TLS_IN_CONTAINER = '/tls'


def parse_mapping(text: str) -> dict[str, str]:
    out = upstream.parse_mapping(text)
    if not all(r in ROLES for r in out.values()):
        raise AccessError(f'a Files role is one of {", ".join(ROLES)}')
    return out


def mapping(conn) -> dict[str, str]:
    raw = store.get_setting(conn, 'role_groups')
    if raw is None:
        return dict(DEFAULT_GROUPS)
    try:
        stored = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(stored, dict) or not all(upstream.GROUP.fullmatch(g) and r in ROLES for g, r in stored.items()):
        return {}
    return stored


def role_of(groups, groups_to_roles: dict[str, str]) -> str | None:
    mapped = {groups_to_roles[g] for g in groups if g in groups_to_roles}
    return next((r for r in ROLES if r in mapped), None)


class Trusted(upstream.NamedProxy):
    """Files has its own peer list and proof, never the controller's settings."""

    def __init__(self, spec: str | None = None, *, secret_file=None):
        host = os.environ.get(HOST_ENV, '') if spec is None else ''
        if spec is None:
            spec = os.environ.get(TRUSTED_ENV, '')
        self.secret = upstream.read_secret(os.environ.get(SECRET_ENV) if secret_file is None else secret_file, SECRET_ENV)
        self.fixed = upstream.Trusted(spec, secret=self.secret, variable=TRUSTED_ENV)
        self.nets, self.named = self.fixed.nets, bool(host)
        super().__init__(host)
        try:
            self.warnings = upstream.check_start(self.fixed, self.addrs, named=self.named)
        except AccessError:
            raise AccessError(f'refusing to trust loopback without {SECRET_ENV} (docs/files.md)') from None

    def __contains__(self, address):
        if self.secret is None and upstream.is_loopback(address):  # also after a DNS refresh
            return False
        return address in self.fixed or bool(self.named and self._is_proxy(address))


def trusted(spec: str | None = None, *, secret_file=None) -> Trusted:
    return Trusted(spec, secret_file=secret_file)


def protect(app, trusted: Trusted) -> None:
    if trusted.warnings:
        if not (trusted.named or trusted.nets):
            app.logger.warning('NOBODY CAN SIGN IN: set %s or %s and %s', HOST_ENV, TRUSTED_ENV, SECRET_ENV)
        else:
            app.logger.warning('Files trusts the proxy by address alone: set %s', SECRET_ENV)
    app.wsgi_app = upstream.ProxyProof(app.wsgi_app, trusted)


def identity(environ, headers, trusted: Trusted, groups_to_roles: dict[str, str]) -> dict | None:
    if not (trusted.named or trusted.nets) and upstream.carries(headers):
        raise AccessError(f'no proxy trusted: set {HOST_ENV} or {TRUSTED_ENV} and {SECRET_ENV}')
    who = upstream.identity(environ, headers, trusted)
    if who is None:
        return None
    role = role_of(who['groups'], groups_to_roles)
    return dict(who, role=role, permissions=sorted(PERMISSIONS[role]) if role else [])


def client_address(environ, headers, trusted: Trusted) -> str:
    """The browser's address: the proxy's X-Forwarded-For (which it overwrites) when the request came through it."""
    if upstream.from_trusted(environ, trusted):
        fwd = (headers.get('X-Forwarded-For') or '').split(',')[-1].strip()
        try:
            return str(ipaddress.ip_address(fwd))
        except ValueError:
            pass
    return upstream.peer(environ)


# ── Authelia beside SF Files ────────────────────────────────────────
def folder(data_dir) -> Path:
    return Path(os.environ.get('STORAGEFORGE_FILES_AUTHELIA_DIR') or Path(data_dir) / 'authelia')


def _write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f'.{path.name}.{os.urandom(4).hex()}')
    keyfiles.write_private(tmp, data)
    os.replace(tmp, path)


def init_proxy(secret_file: Path, include_dir: Path) -> None:
    """Compose only: keep the key in Files data; publish just the nginx directive on a private volume."""
    if not secret_file.exists():
        keyfiles.write_private(secret_file, secrets.token_hex(32).encode())
    secret = upstream.read_secret(str(secret_file), SECRET_ENV)
    _write(include_dir / 'proxy_auth.conf', b'proxy_set_header X-SF-Proxy-Auth "' + secret + b'";\n')


def config(domain: str, port: int, groups_to_roles: dict[str, str], display_name: str = '', tls_dir: str | None = TLS_IN_CONTAINER) -> dict:
    # two factors everywhere; the codes to a file: this stack is a project of its own, with no code receiver to mail them to
    cfg = authelia.config(domain, port, groups_to_roles, display_name, tls=bool(tls_dir), own_code=False, codes='file')
    cfg['session']['name'] = COOKIE
    if tls_dir:
        cfg['server']['tls'] = {'certificate': f'{tls_dir}/internal.crt', 'key': f'{tls_dir}/internal.key'}
    return cfg


def write_config(where, domain: str, port: int, groups_to_roles: dict[str, str], display_name: str = '',
                 tls_dir: str | None = TLS_IN_CONTAINER) -> dict:
    """configuration.yml (again), and what is missing: the secrets and an empty users file. Returns what was made."""
    cfg = config(domain, port, groups_to_roles, display_name, tls_dir)
    where = Path(where)
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(where, 0o700)
    (where / 'assets').mkdir(mode=0o700, exist_ok=True)  # Authelia validates asset_path before serving
    (where / 'secrets').mkdir(mode=0o700, exist_ok=True)
    made = []
    for name in authelia.SECRETS:
        if not (where / 'secrets' / name).exists():
            keyfiles.write_private(where / 'secrets' / name, secrets.token_hex(32).encode())
            made.append(f'secrets/{name}')
    if not (where / 'users_database.yml').exists():
        _write(where / 'users_database.yml', b'users: {}\n')
        made.append('users_database.yml')
    body = ('# Made by SF Files at each init: change its settings, not this file.\n'
            + yaml.safe_dump(cfg, sort_keys=False))
    _write(where / 'configuration.yml', body.encode())
    return {'made': made}


class SecondFactorPending(Exception):
    """A change that needs a fresh second factor, not just a signed-in identity."""


def require_fresh_second_factor(user: dict, why: str, proof=None) -> None:
    """Refuse until Files can verify a fresh factor against its own Authelia session and rotate its cookie."""
    raise SecondFactorPending(f'{why} needs a fresh second factor, which SF Files cannot ask for yet: reload the file and save again')
