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
    """A named proxy disables implicit loopback trust. Fixed peers must be addresses or networks."""

    def __init__(self, spec: str | None = None):
        host = os.environ.get('STORAGEFORGE_FILES_PROXY_HOST', '') if spec is None else ''
        if spec is None:
            spec = os.environ.get(TRUSTED_ENV, '' if host else '127.0.0.1 ::1')
        self.fixed = upstream.Trusted(spec, variable=TRUSTED_ENV)
        super().__init__(host)

    def __contains__(self, address):
        return address in self.fixed or bool(self.proxy_host and self._is_proxy(address))


def trusted(spec: str | None = None) -> Trusted:
    return Trusted(spec)


def identity(remote_addr: str, headers, trusted: Trusted, groups_to_roles: dict[str, str]) -> dict | None:
    who = upstream.identity({'REMOTE_ADDR': remote_addr}, headers, trusted)
    if who is None:
        return None
    role = role_of(who['groups'], groups_to_roles)
    return dict(who, role=role, permissions=sorted(PERMISSIONS[role]) if role else [])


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


def config(domain: str, port: int, groups_to_roles: dict[str, str], display_name: str = '', tls_dir: str | None = TLS_IN_CONTAINER) -> dict:
    cfg = authelia.config(domain, port, groups_to_roles, display_name, tls=bool(tls_dir))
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
