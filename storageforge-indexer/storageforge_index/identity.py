"""Who is asking: the person Authelia vouches for, passed on by the reverse proxy in front of the web UI (the owner's decision of
2026-12-12: Authelia replaces the web UI's own sign-in; authelia.py). The web UI keeps no passwords and no sign-in sessions of its own.

The proxy (docker/nginx-http.conf) asks Authelia about every request (forward-auth, nginx auth_request) and passes on what Authelia
answered in four headers, overwriting whatever the browser sent:

    Remote-User     the Authelia username: what the audit log names, as web:<username>
    Remote-Groups   the person's groups, comma-separated: what the role comes from
    Remote-Name, Remote-Email   shown only

**The headers are believed only from the trusted proxy**: the address STORAGEFORGE_PROXY_HOST resolves to (server._FromProxy, which
looks it up outside the request), and the addresses and networks in STORAGEFORGE_AUTH_TRUSTED (by default loopback only when no proxy is
named, and nothing when one is: in the compose stack the tailscale sidecar shares the server's network, so loopback is not only this
process). A request that carries any of them from anywhere else is refused outright, whatever route it is for, so a client that reaches
the app around the proxy cannot claim to be someone.

**Roles come from groups**, through a mapping kept in the settings (auth_role_groups; `storageforge-index authelia groups`). Every
role, built-in or custom, can have groups. A person in several mapped groups gets the role that allows the most. A person in no mapped
group is refused: deny by default, here and in Authelia's own access control, which lets only the mapped groups through.

**Each person has a row in users**, made the first time they come through and kept in step with their groups. It holds no password. It is
what the rest of the app already reads: the role, whether the account is turned off here (an admin can still turn a person off in the
web UI, whatever Authelia says), and how long it has been an admin, for the dual-admin cool-off (security.established_admins)."""
from __future__ import annotations

import ipaddress
import os
import re
import threading
import time

from . import users
from .alerts import get_setting, set_setting
from .permissions import BUILTIN

HEADERS = ('Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email')
SETTING = 'auth_role_groups'
DEFAULT_GROUPS = {'admins': 'admin', 'operators': 'operator', 'viewers': 'viewer', 'searchers': 'search'}
GROUP = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]{0,127}')
FROM_PROXY = 'storageforge.from_proxy'      # set in the WSGI environ by server._FromProxy for a request from the named proxy
NO_PASSWORD = '!authelia'                   # the password_hash of a row the sign-in service vouches for: no password is kept here
BUILTIN_ORDER = ('admin', 'operator', 'viewer', 'search')


class IdentityError(ValueError):
    """Refuse the request (403)."""


# ── the group to role mapping ───────────────────────────────────────
def parse_mapping(text: str) -> dict[str, str]:
    """'admins=admin,ops=operator' → {group: role}. Whether each role exists is checked when it is saved."""
    out = {}
    for part in (text or '').replace(' ', ',').split(','):
        if not part:
            continue
        group, _, role = part.partition('=')
        if not GROUP.fullmatch(group) or not users.ROLE_NAME.fullmatch(role):
            raise IdentityError(f'{part!r}: a mapping is group=role')
        out[group] = role
    if not out:
        raise IdentityError('the mapping names no group')
    return out


def mapping(conn) -> dict[str, str]:
    stored = get_setting(conn, SETTING)
    return dict(stored) if isinstance(stored, dict) and stored else dict(DEFAULT_GROUPS)


def set_mapping(conn, groups_to_roles: dict[str, str], actor: str) -> dict[str, str]:
    for group, role in groups_to_roles.items():
        if not GROUP.fullmatch(group):
            raise IdentityError(f'{group!r} is not a group name')
        if not users.role_exists(conn, role):
            raise IdentityError(f'no role {role!r}: add it first (Admin, Roles)')
    if 'admin' not in groups_to_roles.values():
        raise IdentityError('no group maps to admin: nobody could manage the web UI')
    set_setting(conn, SETTING, dict(sorted(groups_to_roles.items())), actor)
    return mapping(conn)


def groups_of_role(conn) -> dict[str, str]:
    """{role: the group a new account of that role is put in}: the first group mapped to it, the default one when it is."""
    out = {}
    m = mapping(conn)
    for group, role in sorted(m.items(), key=lambda gr: (DEFAULT_GROUPS.get(gr[0]) != gr[1], gr[0])):
        out.setdefault(role, group)
    return out


def role_for(conn, groups, groups_to_roles: dict[str, str]) -> str | None:
    """The mapped role that allows the most, of the roles that exist; None when no group maps to one."""
    roles = {groups_to_roles[g] for g in groups if g in groups_to_roles}
    roles = [r for r in roles if users.role_exists(conn, r)]
    if not roles:
        return None
    rank = lambda r: (len(users.permissions_of(conn, r)), -BUILTIN_ORDER.index(r) if r in BUILTIN_ORDER else -len(BUILTIN_ORDER), r)  # noqa: E731
    return max(roles, key=rank)


# ── trusted proxies ─────────────────────────────────────────────────
class NamedProxy:
    """One bounded lookup at startup; refresh outside requests, including after a proxy is recreated."""
    LOOKUP_SECS = 2.0

    def __init__(self, proxy_host: str):
        self.proxy_host = proxy_host
        self.addrs: frozenset[str] = frozenset()
        self.at = 0.0
        self._busy = threading.Lock()
        if proxy_host:
            self._refresh()

    def _refresh(self):
        if not self._busy.acquire(blocking=False):
            return                                  # one lookup at a time; the others keep the addresses they have
        try:
            from .vault import resolve_ips
            self.addrs = frozenset(ip.compressed for ip in resolve_ips(self.proxy_host, timeout=self.LOOKUP_SECS))
            self._addresses_changed()
            self.at = time.time()
        finally:
            self._busy.release()

    def _addresses_changed(self):
        """The web UI also tracks its own addresses toward this proxy for TLS reporting."""

    def _is_proxy(self, peer: str) -> bool:
        now = time.time()
        if now - self.at > 30 or (peer not in self.addrs and now - self.at > 5):
            self.at = now                           # stamped now, so a slow lookup is not started again by every request
            threading.Thread(target=self._refresh, name='proxy-lookup', daemon=True).start()
        return peer in self.addrs

class Trusted:
    """Fixed addresses and networks identity headers are believed from (no names: a lookup never runs inside a request)."""

    def __init__(self, spec: str, *, variable: str = 'STORAGEFORGE_AUTH_TRUSTED'):
        self.nets = []
        for item in (spec or '').split():
            try:
                self.nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise IdentityError(f'{variable}: {item!r} is not an address or a network') from None

    def __contains__(self, address) -> bool:
        try:
            ip = ipaddress.ip_address(str(address or '').split('%')[0])
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return any(ip in n for n in self.nets if n.version == ip.version)


def default_trusted(proxy_host: str) -> str:
    env = os.environ.get('STORAGEFORGE_AUTH_TRUSTED')
    if env is not None:
        return env
    return '' if proxy_host else '127.0.0.1 ::1'


def peer(environ) -> str:
    """The address the request came from, before X-Forwarded-For was believed (werkzeug's ProxyFix keeps it)."""
    orig = environ.get('werkzeug.proxy_fix.orig') or {}
    return orig.get('REMOTE_ADDR') or environ.get('REMOTE_ADDR') or ''


def from_trusted(environ, trusted: Trusted) -> bool:
    return bool(environ.get(FROM_PROXY)) or peer(environ) in trusted


def carries(headers) -> bool:
    return any(headers.get(h) not in (None, '') for h in HEADERS)


def identity(environ, headers, trusted: Trusted) -> dict | None:
    """{username, groups, name, email} of a request, None when it carries none. IdentityError when it carries identity headers from an
    address that is not the trusted proxy, or headers that are not what Authelia sends."""
    if not carries(headers):
        return None
    if not from_trusted(environ, trusted):
        raise IdentityError('identity headers from an address that is not the trusted proxy')
    user = headers.get('Remote-User') or ''
    if not users.USERNAME.fullmatch(user):
        raise IdentityError('the proxy sent no valid Remote-User')
    groups = [g.strip() for g in (headers.get('Remote-Groups') or '').split(',') if g.strip()]
    if not all(GROUP.fullmatch(g) for g in groups):
        raise IdentityError('the proxy sent groups that are not group names')
    return {'username': user, 'groups': groups, 'name': (headers.get('Remote-Name') or '')[:128], 'email': (headers.get('Remote-Email') or '')[:254]}


# ── the person's row ────────────────────────────────────────────────
def account(conn, who: dict) -> users.User:
    """The users row of a person the sign-in service vouches for, made or brought in step with their groups. IdentityError when no
    group of theirs maps to a role, or an admin turned the account off here."""
    role = role_for(conn, who['groups'], mapping(conn))
    if role is None:
        raise IdentityError('your account is in no group that is given a role here')
    rows = conn.all('SELECT user_id, username, session_version, session_minutes, role, disabled_at FROM users WHERE lower(username) = lower(:n)',
                    {'n': who['username']})
    if not rows:
        conn.execute('INSERT INTO users (username, password_hash, created_at, role, last_login_at) VALUES (:n, :h, :t, :r, :t)',
                     {'n': who['username'], 'h': NO_PASSWORD, 't': int(time.time()), 'r': role})
        rows = conn.all('SELECT user_id, username, session_version, session_minutes, role, disabled_at FROM users WHERE lower(username) = lower(:n)',
                        {'n': who['username']})
    uid, name, version, minutes, had, disabled_at = rows[0]
    if disabled_at is not None:
        raise IdentityError('this account is turned off here: an admin can turn it on again (Admin, Accounts)')
    if had != role:
        users.set_role(conn, name, role)         # becoming an admin starts the cool-off again (security.established_admins)
        version += 1
    return users.User(uid, name, version, minutes, role, users.permissions_of(conn, role))


def describe(conn) -> dict:
    """The mapping as the Admin page and the CLI show it."""
    m = mapping(conn)
    return {'groups': [{'group': g, 'role': r, 'exists': users.role_exists(conn, r)} for g, r in sorted(m.items())],
            'default': m == DEFAULT_GROUPS, 'roles': sorted(set(BUILTIN) | {r['name'] for r in users.list_roles(conn)})}
