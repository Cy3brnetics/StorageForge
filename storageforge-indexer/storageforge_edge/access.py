"""Who is asking: the identity Authelia vouches for, through the reverse proxy in front of the controller (the owner's decision of
2026-12-12: Authelia is the sign-in for everything; the edge controller keeps no passwords and no security keys of its own).

The proxy (docker/edge/nginx.conf) asks Authelia about every request for the page and its API (forward-auth, nginx auth_request)
and passes on what Authelia answered in four headers, overwriting whatever the browser sent:

    Remote-User     the Authelia username: what the audit chain records, as authelia:<username>
    Remote-Groups   the user's groups, comma-separated: what the role comes from
    Remote-Name, Remote-Email   for the page only

**The headers are believed only from a trusted proxy** (STORAGEFORGE_EDGE_TRUSTED_PROXIES: addresses, networks or names, by
default loopback only; the compose file names its proxy service, resolved again every 30 seconds). A request that carries any of them
from anywhere else is refused outright, whatever route it is for, so a client that reaches the controller around the proxy cannot
claim to be someone. Loopback is trusted because whoever is on the controller's host can read its keys anyway (break-glass).

**Roles come from groups**, through a mapping (the setting role_groups, made at init; edge-admins, edge-operators and edge-viewers
by default). The highest mapped role wins. A user in no mapped group is refused: deny by default.

    viewer     the overview, nodes, bundles, tokens, resources, plans and the crypto inventory
    operator   and the audit log, and plans that change nodes, tokens and resources
    admin      and the settings: plans that change the display name and logo
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import threading
import time

from . import store

ROLES = ('admin', 'operator', 'viewer')
PERMISSIONS = {
    'viewer': frozenset({'view'}),
    'operator': frozenset({'view', 'audit', 'change'}),
    'admin': frozenset({'view', 'audit', 'change', 'settings'}),
}
DEFAULT_GROUPS = {'edge-admins': 'admin', 'edge-operators': 'operator', 'edge-viewers': 'viewer'}
HEADERS = ('Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email')
GROUP = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]{0,127}')
USERNAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]{0,127}')
DEFAULT_TRUSTED = '127.0.0.1 ::1'
RESOLVE_EVERY = 30


class AccessError(ValueError):
    pass


# ── the group to role mapping ───────────────────────────────────────
def parse_mapping(text: str) -> dict[str, str]:
    """'edge-admins=admin,edge-operators=operator' → {group: role}."""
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
    roles = {groups_to_roles[g] for g in groups if g in groups_to_roles}
    return next((r for r in ROLES if r in roles), None)


# ── trusted proxies ─────────────────────────────────────────────────
class Trusted:
    """The addresses identity headers are believed from. Names are resolved again every RESOLVE_EVERY seconds (a recreated proxy
    container gets a new address)."""

    def __init__(self, spec: str | None = None):
        self.spec = (spec if spec is not None else os.environ.get('STORAGEFORGE_EDGE_TRUSTED_PROXIES') or DEFAULT_TRUSTED).split()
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
