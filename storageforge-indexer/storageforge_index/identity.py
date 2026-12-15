"""Who is asking: the person Authelia vouches for, passed on by the reverse proxy in front of the web UI (the owner's decision of
2026-12-12: Authelia replaces the web UI's own sign-in; authelia.py). The web UI keeps no passwords and no sign-in sessions of its own.

The proxy (docker/nginx-http.conf) asks Authelia about every request (forward-auth, nginx auth_request) and passes on what Authelia
answered in four headers, overwriting whatever the browser sent:

    Remote-User     the Authelia username: what the audit log names, as web:<username>
    Remote-Groups   the person's groups, comma-separated: what the role comes from
    Remote-Name, Remote-Email   shown only

**The headers are believed only from the trusted proxy, and only when it proves it is the proxy.** Two things must hold:

    - the request comes from a trusted peer: the address STORAGEFORGE_PROXY_HOST resolves to (server._FromProxy, which looks it up
      outside the request), an address or network in STORAGEFORGE_AUTH_TRUSTED, or the Unix socket `serve --listen unix:PATH`
      listens on (whoever can open that socket is the proxy: its mode and folder decide who can). Nothing is trusted by default.
    - when STORAGEFORGE_AUTH_PROXY_SECRET_FILE is set, the request carries X-SF-Proxy-Auth with that file's secret, compared in
      constant time. The header is taken out of the request before anything else sees it (ProxyProof), so no log, no route and no
      error page ever holds it.

A trusted set that holds loopback (127.0.0.0/8, ::1), or a proxy name that resolves to it, is refused at start without a secret
(check_start): every process on the machine, and whatever one of them can be made to fetch, comes from loopback. That was the hole in
0.6.12, where loopback was trusted by default when no proxy was named. In the compose stack the proxy is trusted by name and by the
secret the init-secrets service makes (docker/init-volumes.sh); the tailscale sidecar shares the app's network, so loopback is not only
this process there either. A request that carries any identity header and fails either check is refused outright (403), whatever route
it is for, so a client that reaches the app around the proxy cannot claim to be someone.

**Roles come from groups**, through a mapping kept in the settings (auth_role_groups; `storageforge-index authelia groups`). Every
role, built-in or custom, can have groups. A person in several mapped groups gets the one role that holds all the others' permissions,
else the first of admin, operator, viewer, search and the custom roles by name (role_for). A person in no mapped
group is refused: deny by default, here and in Authelia's own access control, which lets only the mapped groups through.

**Each person has a row in users**, made the first time they come through and kept in step with their groups. It holds no password. It is
what the rest of the app already reads: the role, whether the account is turned off here (an admin can still turn a person off in the
web UI, whatever Authelia says), and how long it has been an admin, for the dual-admin cool-off (security.established_admins)."""
from __future__ import annotations

import hmac
import ipaddress
import os
import re
import stat as stat_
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
    """The one role a person in these groups gets, of the mapped roles that exist; None when no group maps to one.

    A role whose permissions hold every other mapped role's: then nothing any group gives is lost (admin holds all, so an admin group
    always wins). When no role holds the others', the first in a fixed order: admin, operator, viewer, search, then custom roles by
    name. In 0.6.12 it was the role with the most permissions by count, which could drop a right a smaller role had. A person
    keeps one role (the Accounts page shows it, and checks made later read it), so roles are not merged: give such a person one group,
    or make a role that holds both (docs/security.md, "Accounts and sessions")."""
    roles = sorted({groups_to_roles[g] for g in groups if g in groups_to_roles})
    roles = [r for r in roles if users.role_exists(conn, r)]
    if not roles:
        return None
    order = lambda r: (BUILTIN_ORDER.index(r) if r in BUILTIN_ORDER else len(BUILTIN_ORDER), r)  # noqa: E731
    roles.sort(key=order)
    perms = {r: frozenset(users.permissions_of(conn, r)) for r in roles}
    everything = frozenset().union(*perms.values())
    return next((r for r in roles if perms[r] >= everything), roles[0])


# ── trusted proxies ─────────────────────────────────────────────────
class NamedProxy:
    """One bounded lookup at startup; refresh outside requests, including after a proxy is recreated. And one exception, recheck: a
    request that says who is signed in, from an address that is not the one known, has the name looked up again before it is refused."""
    LOOKUP_SECS = 2.0
    RECHECK_SECS = 5.0

    def __init__(self, proxy_host: str):
        self.proxy_host = proxy_host
        self.addrs: frozenset[str] = frozenset()
        self.at = 0.0
        self.checked_at = 0.0
        self._busy = threading.Lock()
        self._recheck = threading.Lock()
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

    def recheck(self, peer: str) -> bool:
        """Whether peer is the proxy, the name looked up again now, inside this request, when it is not an address known. The proxy
        starts after the app (compose waits for the app's health), so at the app's start its name resolves to nothing, and without this
        the first signed-in request from it, which sets off the background lookup, was refused. Bounded: one lookup at a time, of
        LOOKUP_SECS at most, and at most every RECHECK_SECS whoever asks, so a stranger sending identity headers cannot make the app
        look up names for every request. A peer that still does not match is not the proxy."""
        if peer in self.addrs:
            return True
        if not self.proxy_host or not self._recheck.acquire(timeout=self.LOOKUP_SECS + 1):
            return False
        try:
            if peer in self.addrs:                  # another request looked it up while this one waited
                return True
            now = time.time()
            if now - self.checked_at < self.RECHECK_SECS:
                return False
            self.checked_at = now
            from .vault import resolve_ips
            self.addrs = frozenset(ip.compressed for ip in resolve_ips(self.proxy_host, timeout=self.LOOKUP_SECS))
            self._addresses_changed()
            self.at = time.time()
        finally:
            self._recheck.release()
        return peer in self.addrs

    def _is_proxy(self, peer: str) -> bool:
        now = time.time()
        if now - self.at > 30 or (peer not in self.addrs and now - self.at > 5):
            self.at = now                           # stamped now, so a slow lookup is not started again by every request
            threading.Thread(target=self._refresh, name='proxy-lookup', daemon=True).start()
        return peer in self.addrs


TRUSTED_ENV = 'STORAGEFORGE_AUTH_TRUSTED'
SECRET_ENV = 'STORAGEFORGE_AUTH_PROXY_SECRET_FILE'
SECRET_HEADER = 'X-SF-Proxy-Auth'
SECRET_ENVIRON = 'HTTP_X_SF_PROXY_AUTH'       # the header as WSGI names it: ProxyProof takes it out of the request
SECRET_MIN = 43                               # characters: 32 random bytes in base64 (openssl rand -base64 48 gives 64)
SECRET_SHAPE = re.compile(rb'[A-Za-z0-9+/=_.~-]+')   # what travels in a header and an nginx string with nothing to escape
PROOF = 'storageforge.proxy_proof'            # set in the WSGI environ by ProxyProof: OK, MISSING or WRONG
VIA_SOCKET = 'storageforge.via_socket'        # set by serve() for a request on its Unix socket (--listen unix:PATH)
OK, MISSING, WRONG = 'ok', 'missing', 'wrong'
LOOPBACK = (ipaddress.ip_network('127.0.0.0/8'), ipaddress.ip_network('::1/128'))


def read_secret(path: str | None, variable: str = SECRET_ENV) -> bytes | None:
    """The proxy's secret, from the file path names, or None when path is empty. Read once, at start. IdentityError when the file is
    not there, is not a plain file, is not this account's own, can be read by anyone else (mode 0600 or 0400 only), or is shorter than
    SECRET_MIN or holds anything but base64 or hex."""
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError as exc:
        raise IdentityError(f'{variable}={path}: {(exc.strerror or str(exc)).lower()}') from None
    if not stat_.S_ISREG(st.st_mode):
        raise IdentityError(f'{variable}={path} is not a file')
    if st.st_mode & 0o077:
        raise IdentityError(f'{variable}={path} is mode {stat_.S_IMODE(st.st_mode):04o}: only its owner may read it (chmod 0600 {path})')
    if st.st_uid != os.geteuid():
        raise IdentityError(f'{variable}={path} belongs to uid {st.st_uid}, not to this account (uid {os.geteuid()})')
    with open(path, 'rb') as f:
        data = f.read(4096).strip()
    if len(data) < SECRET_MIN or not SECRET_SHAPE.fullmatch(data):
        raise IdentityError(f'{variable}={path} must hold at least 32 random bytes as base64 or hex, on one line: '
                            f"openssl rand -base64 48 | tr -d '\\n' > {path}")
    return data


class Trusted:
    """Fixed addresses and networks identity headers are believed from (no names: a lookup never runs inside a request), and the
    proxy's secret when there is one: then a request from them must carry it too."""

    def __init__(self, spec: str, *, secret: bytes | None = None, variable: str = TRUSTED_ENV):
        self.nets = []
        self.secret = secret
        self.named = False            # whether a proxy is also trusted by name (server._FromProxy): create_app says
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

    def loopback(self) -> list[str]:
        """The trusted networks that hold a loopback address."""
        return [str(n) for n in self.nets if any(n.version == lo.version and n.overlaps(lo) for lo in LOOPBACK)]


def default_trusted(proxy_host: str = '') -> str:
    """STORAGEFORGE_AUTH_TRUSTED, or nothing. In 0.6.12 this was loopback when no proxy was named, which let any local process claim
    to be anyone (CHANGELOG, Security). proxy_host is kept for callers; it no longer changes the answer."""
    return os.environ.get(TRUSTED_ENV) or ''


def from_env(proxy_host: str = '', auth_trusted: str | None = None, secret_file: str | None = None) -> Trusted:
    """The trusted set and the secret as the environment gives them (or as given). IdentityError when either is wrong."""
    secret = read_secret(os.environ.get(SECRET_ENV, '') if secret_file is None else secret_file)
    return Trusted(default_trusted(proxy_host) if auth_trusted is None else auth_trusted, secret=secret)


def is_loopback(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(address).split('%')[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def check_start(trusted: Trusted, proxy_addresses=(), via_socket: bool = False, signin: bool = True, named: bool = False) -> list[str]:
    """At start: IdentityError when identity headers would be believed from loopback with no secret; otherwise the warnings to print,
    loud ones, for a server no proxy can sign anyone in through (every page then answers 401) or a named proxy with no secret. named: a
    proxy is named (STORAGEFORGE_PROXY_HOST with STORAGEFORGE_PROXY_HOPS), whatever its name resolves to now: in the compose stack the
    proxy starts after the app, so at the app's start the name resolves to nothing yet. proxy_addresses: what it resolves to now."""
    secret = getattr(trusted, 'secret', None)
    fix = (f'Set {SECRET_ENV} to a file of 32 random bytes or more, mode 0600, that your proxy also sends as {SECRET_HEADER} on every '
           'request (docs/install.md, "Without Docker"), or listen on a Unix socket only the proxy can open: '
           'storageforge-index serve --listen unix:/run/storageforge-web/web.sock')
    if secret is None:
        held = [*trusted.loopback(), *sorted({a for a in proxy_addresses if is_loopback(a)})]
        if held:
            raise IdentityError(f'refusing to start: identity headers would be believed from loopback ({", ".join(held)}) with no secret, '
                                f'so any program on this machine could sign in as anyone, an admin too. {fix}.')
    warnings = []
    if not (trusted.nets or proxy_addresses or named or via_socket):
        if signin:
            warnings.append('NOBODY CAN SIGN IN: no proxy is trusted, so every page answers 401, and a proxy\'s identity headers 403. '
                            f'Set STORAGEFORGE_PROXY_HOST (the proxy\'s name, with STORAGEFORGE_PROXY_HOPS=1) or {TRUSTED_ENV} '
                            f'(its address), and {SECRET_ENV} when that is loopback; or serve --listen unix:PATH. '
                            'docs/install.md, "Without Docker"')
    elif secret is None and not via_socket:
        warnings.append(f'the proxy is trusted by its address alone: set {SECRET_ENV}, and have the proxy send it as {SECRET_HEADER}, '
                        'so that another program at that address cannot sign in as anyone')
    return warnings


class ProxyProof:
    """WSGI middleware, outside everything else: takes X-SF-Proxy-Auth out of the request, so no route, log or error page sees it, and
    leaves in its place whether it was the secret (PROOF). With no secret, a client's header is dropped all the same."""

    def __init__(self, app, trusted: Trusted):
        self.app, self.trusted = app, trusted

    def __call__(self, environ, start_response):
        environ[PROOF] = proof(environ.pop(SECRET_ENVIRON, None), getattr(self.trusted, 'secret', None))
        return self.app(environ, start_response)


def proof(got: str | None, secret: bytes | None) -> str | None:
    if secret is None:
        return None
    if not got:
        return MISSING
    try:
        value = got.encode('latin-1')            # WSGI hands header values over as latin-1 strings
    except UnicodeEncodeError:
        return WRONG
    return OK if hmac.compare_digest(value, secret) else WRONG


def peer(environ) -> str:
    """The address the request came from, before X-Forwarded-For was believed (werkzeug's ProxyFix keeps it)."""
    orig = environ.get('werkzeug.proxy_fix.orig') or {}
    return orig.get('REMOTE_ADDR') or environ.get('REMOTE_ADDR') or ''


def refusal(environ, trusted: Trusted) -> str | None:
    """Why identity headers on this request are not believed, or None when they are: from a trusted peer, with the secret when there is one."""
    if not (environ.get(FROM_PROXY) or environ.get(VIA_SOCKET) or peer(environ) in trusted):
        if not (getattr(trusted, 'nets', None) or getattr(trusted, 'named', False)):     # getattr: a caller's own set (SF Files) may have neither
            return (f'identity headers, and this server trusts no proxy yet: set STORAGEFORGE_PROXY_HOST or {TRUSTED_ENV}, with '
                    f'{SECRET_ENV} (docs/install.md, "Without Docker")')
        return 'identity headers from an address that is not the trusted proxy'
    if getattr(trusted, 'secret', None) is not None and environ.get(PROOF) != OK:
        what = 'a wrong' if environ.get(PROOF) == WRONG else 'no'
        return f'identity headers from the trusted proxy\'s address with {what} {SECRET_HEADER}: not the trusted proxy'
    return None


def from_trusted(environ, trusted: Trusted) -> bool:
    return refusal(environ, trusted) is None


def carries(headers) -> bool:
    return any(headers.get(h) not in (None, '') for h in HEADERS)


def identity(environ, headers, trusted: Trusted) -> dict | None:
    """{username, groups, name, email} of a request, None when it carries none. IdentityError when it carries identity headers from an
    address that is not the trusted proxy, or headers that are not what Authelia sends."""
    if not carries(headers):
        return None
    why = refusal(environ, trusted)
    if why:
        raise IdentityError(why)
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
