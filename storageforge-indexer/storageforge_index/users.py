"""The web UI's people, as rows: each person the sign-in service vouches for has one (identity.account), with the role their groups give
and whether an admin turned them off here. Signing in, passwords and second factors are the sign-in service's (authelia.py). The
password_hash column holds no password for those rows ('!authelia'); a row from before the sign-in service holds the Werkzeug scrypt hash
it had, which `storageforge-index authelia migrate` reads once."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass

from flask_login import UserMixin
from werkzeug.security import generate_password_hash

from .db import Conn
from .permissions import ALL, BUILTIN

USERNAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
MIN_PASSWORD = 12
SESSION_MINUTES = 30            # the column's default; how long a sign-in lasts is the sign-in service's now
MAX_SESSION_MINUTES = 480       # a session here outlives no sign-in there (authelia.py: 8 hours)


ROLE_NAME = re.compile(r'[a-z0-9][a-z0-9._-]{0,31}')


class UserError(ValueError):
    pass


@dataclass
class User(UserMixin):
    user_id: int
    username: str
    session_version: int
    session_minutes: int = SESSION_MINUTES
    role: str = 'admin'
    permissions: frozenset = frozenset()

    def get_id(self) -> str:   # what the per-person limits are keyed by
        return f'{self.user_id}:{self.session_version}'


def _check_password(password: str):
    if len(password) < MIN_PASSWORD:
        raise UserError(f'password must be at least {MIN_PASSWORD} characters')


def permissions_of(conn: Conn, role: str) -> frozenset[str]:
    """What a role allows. A role that no longer exists allows nothing."""
    if role in BUILTIN:
        return BUILTIN[role][1]
    raw = conn.scalar('SELECT permissions FROM roles WHERE name = :n', {'n': role})
    return frozenset(json.loads(raw)) & ALL if raw else frozenset()


def role_exists(conn: Conn, role: str) -> bool:
    return role in BUILTIN or bool(conn.scalar('SELECT 1 FROM roles WHERE name = :n', {'n': role}))


def _check_role(conn: Conn, role: str):
    if not role_exists(conn, role):
        raise UserError(f'no role {role!r}')


def list_roles(conn: Conn) -> list[dict]:
    held = {r[0]: r[1] for r in conn.all('SELECT role, count(*) FROM users GROUP BY role')}
    out = [dict(name=n, description=d, permissions=sorted(p), builtin=True, users=held.get(n, 0)) for n, (d, p) in BUILTIN.items()]
    for name, desc, perms in conn.all('SELECT name, description, permissions FROM roles ORDER BY name'):
        out.append(dict(name=name, description=desc, permissions=sorted(set(json.loads(perms)) & ALL), builtin=False, users=held.get(name, 0)))
    return out


def _check_permissions(permissions) -> list[str]:
    if not isinstance(permissions, list) or not all(isinstance(p, str) for p in permissions):
        raise UserError('permissions must be a list')
    unknown = sorted(set(permissions) - ALL)
    if unknown:
        raise UserError(f'no such permission: {", ".join(unknown)}')
    return sorted(set(permissions))


def save_role(conn: Conn, name: str, description: str, permissions, by: str, new: bool) -> None:
    """Add a custom role, or replace one. Its accounts get the new permissions on their next request."""
    if name in BUILTIN:
        raise UserError(f'{name} is a built-in role and cannot be changed')
    if name == 'groups':
        raise UserError('groups is not a role name: it is the page of which group gives which role')
    perms = json.dumps(_check_permissions(permissions))
    exists = bool(conn.scalar('SELECT 1 FROM roles WHERE name = :n', {'n': name}))
    if new:
        if not ROLE_NAME.fullmatch(name):
            raise UserError('role name: lowercase letters, digits, . _ - only (max 32), starting with a letter or digit')
        if exists:
            raise UserError(f'role {name!r} already exists')
        conn.execute('INSERT INTO roles (name, description, permissions, created_at, created_by) VALUES (:n, :d, :p, :t, :b)',
                     {'n': name, 'd': description[:200], 'p': perms, 't': int(time.time()), 'b': by})
    elif not exists:
        raise UserError(f'no role {name!r}')
    else:
        conn.execute('UPDATE roles SET description = :d, permissions = :p WHERE name = :n', {'n': name, 'd': description[:200], 'p': perms})


def remove_role(conn: Conn, name: str) -> None:
    if name in BUILTIN:
        raise UserError(f'{name} is a built-in role and cannot be removed')
    if conn.scalar('SELECT count(*) FROM users WHERE role = :n', {'n': name}):
        raise UserError(f'accounts still have the role {name}: give them another role first')
    if not conn.execute('DELETE FROM roles WHERE name = :n', {'n': name}).rowcount:
        raise UserError(f'no role {name!r}')


def keep_an_admin(conn: Conn, username: str):
    """For the web UI: refuses what would leave no enabled admin. The CLI needs a shell on the server and can always recover."""
    others = conn.scalar("""SELECT count(*) FROM users WHERE role = 'admin' AND disabled_at IS NULL
                            AND lower(username) <> lower(:n)""", {'n': username})
    if not others:
        raise UserError(f'{username} is the last admin: make another account admin first')


def set_role(conn: Conn, username: str, role: str) -> None:
    _check_role(conn, role)
    was = role_of(conn, username)
    # becoming an admin restarts the cool-off before the account counts toward the dual-admin quorum (security.established_admins)
    sets = 'role = :r, session_version = session_version + 1' + (', trusted_since = :t' if role == 'admin' and was != 'admin' else '')
    _update(conn, username, sets, {'r': role, 't': int(time.time())})


def role_of(conn: Conn, username: str) -> str | None:
    return conn.scalar('SELECT role FROM users WHERE lower(username) = lower(:n)', {'n': username})


def _check_new_account(conn: Conn, username: str, password: str):
    if not USERNAME.fullmatch(username):
        raise UserError('username: letters, digits, . _ - only (max 64), starting with a letter or digit')
    _check_password(password)
    if conn.scalar('SELECT 1 FROM users WHERE lower(username) = lower(:n)', {'n': username}):
        raise UserError(f'user {username!r} already exists')


def create(conn: Conn, username: str, password: str, role: str = 'admin') -> None:
    _check_role(conn, role)
    _check_new_account(conn, username, password)
    conn.execute('INSERT INTO users (username, password_hash, created_at, role) VALUES (:n, :h, :t, :r)',
                 {'n': username, 'h': generate_password_hash(password), 't': int(time.time()), 'r': role})


def set_password(conn: Conn, username: str, password: str) -> None:
    _check_password(password)
    _update(conn, username, 'password_hash = :h, session_version = session_version + 1',
            {'h': generate_password_hash(password)})


def set_disabled(conn: Conn, username: str, disabled: bool) -> None:
    _update(conn, username, 'disabled_at = :d, session_version = session_version + 1' + ('' if disabled else ', trusted_since = CASE WHEN disabled_at IS NULL THEN trusted_since ELSE :t END'),
            {'d': int(time.time()) if disabled else None, 't': int(time.time())})


# ── this app's sessions ─────────────────────────────────────────────
# Who a request is from is the sign-in service's answer on every request; a session here is what this browser holds of this app
# beside that: its confirmation (auth_at) and its route key. Each has a row, so it can be ended from here: rotating the keys ends
# every other one (rotation.py), removing a person ends theirs.
def _sid_hash(sid: str) -> str:
    return hashlib.sha256(sid.encode()).hexdigest()


def start_session(conn: Conn, user_id: int, client: str | None, auth_hash: str = '') -> str:
    """A new session; returns the id that goes into the (signed) cookie. Only its hash is stored. auth_hash: the sign-in service's
    cookie it began with (auth_hash()), so an idle sign-out can refuse that sign-in again (idled_out)."""
    now = int(time.time())
    conn.execute('DELETE FROM web_sessions WHERE created_at < :t', {'t': now - MAX_SESSION_MINUTES * 60})
    sid = secrets.token_urlsafe(32)
    conn.execute('INSERT INTO web_sessions (sid_hash, user_id, created_at, client, last_seen_at, auth_hash) VALUES (:h, :u, :t, :c, :t, :a)',
                 {'h': _sid_hash(sid), 'u': user_id, 't': now, 'c': (client or '')[:64], 'a': auth_hash or ''})
    return sid


def session_alive(conn: Conn, sid: str | None, user_id: int) -> bool:
    return bool(sid) and bool(conn.scalar('SELECT 1 FROM web_sessions WHERE sid_hash = :h AND user_id = :u AND idle_ended_at IS NULL',
                                          {'h': _sid_hash(sid), 'u': user_id}))


def end_session(conn: Conn, sid: str | None) -> None:
    if sid:
        conn.execute('DELETE FROM web_sessions WHERE sid_hash = :h', {'h': _sid_hash(sid)})


def load(conn: Conn, session_id: str) -> User | None:
    """The enabled account a "user_id:session_version" names, or None. For mcp_server.py: the web UI finds its people through the sign-in
    service (identity.account)."""
    try:
        uid, ver = (int(x) for x in session_id.split(':'))
    except ValueError:
        return None
    rows = conn.all('SELECT user_id, username, session_version, session_minutes, role FROM users '
                    'WHERE user_id = :u AND session_version = :v AND disabled_at IS NULL', {'u': uid, 'v': ver})
    return User(*rows[0], permissions_of(conn, rows[0][4])) if rows else None


# A bearer token for clients that hold no cookie (mcp_server.py): a row in web_sessions, so only its hash is stored. The account's id and
# session version travel in it, so a changed role or a disabled account ends it at once. It is made on the server's shell
# (storageforge-mcp token), which the sign-in service does not guard: a shell there already acts as any account over stdio. Its lifetime
# is set when it is made and kept in the row's client column ("mcp:<minutes>").
BEARER = re.compile(r'sfmcp_(\d+)_(\d+)_([A-Za-z0-9_-]{43})')


def issue_bearer(conn: Conn, user: User, minutes: int = SESSION_MINUTES) -> str:
    """A new session for user, as a bearer token that lasts minutes. Shown once: only the session's hash is kept."""
    if not SESSION_MINUTES <= minutes <= MAX_SESSION_MINUTES:
        raise UserError(f'a token lasts {SESSION_MINUTES} to {MAX_SESSION_MINUTES} minutes')
    return f'sfmcp_{user.user_id}_{user.session_version}_{start_session(conn, user.user_id, f"mcp:{minutes}")}'


def bearer_user(conn: Conn, token: str | None) -> User | None:
    """The account a bearer token signs in, or None: malformed, revoked, an old session version, a disabled account, or past its
    lifetime (that session is ended then)."""
    m = BEARER.fullmatch(token or '')
    if not m:
        return None
    uid, ver, sid = int(m[1]), int(m[2]), m[3]
    rows = conn.all('SELECT created_at, client FROM web_sessions WHERE sid_hash = :h AND user_id = :u', {'h': _sid_hash(sid), 'u': uid})
    if not rows:
        return None
    created, client = rows[0]
    user = load(conn, f'{uid}:{ver}')
    if user is None:
        return None
    kind, _, minutes = (client or '').partition(':')
    life = int(minutes) if kind == 'mcp' and minutes.isdigit() else SESSION_MINUTES
    if time.time() - created > min(life, MAX_SESSION_MINUTES) * 60:
        end_session(conn, sid)
        return None
    return user


def revoke_bearer(conn: Conn, token: str | None) -> bool:
    m = BEARER.fullmatch(token or '')
    if not m:
        return False
    return bool(conn.execute('DELETE FROM web_sessions WHERE sid_hash = :h', {'h': _sid_hash(m[3])}).rowcount)


def end_all_sessions(conn: Conn, username: str) -> int:
    """End every token and session of a user."""
    uid = conn.scalar('SELECT user_id FROM users WHERE lower(username) = lower(:n)', {'n': username})
    if uid is None:
        raise UserError(f'no user {username!r}')
    return conn.execute('DELETE FROM web_sessions WHERE user_id = :u', {'u': uid}).rowcount


# ── the idle sign-out ───────────────────────────────────────────────
# A session that no person has used for idle_minutes() is ended here and at the sign-in service (server.py, signed_in). Use is what
# the server counts as use (server.is_use): a page load, or the page's POST /api/session/alive after input; background polls are not.
# The sign-in service counts every request through the proxy, polls too, so its own inactivity limit never runs out while a page is open.
IDLE_SETTING = 'web_idle_minutes'
IDLE_MINUTES = 30
IDLE_RANGE = (5, MAX_SESSION_MINUTES)
SEEN_EVERY = 15          # seconds: last_seen_at is written at most this often, so a burst of requests is one write


def auth_hash(cookie: str | None) -> str:
    """What a session keeps of the sign-in service's cookie: its SHA-256, or '' when there is none."""
    return hashlib.sha256(cookie.encode()).hexdigest() if cookie else ''


def idle_minutes(conn: Conn) -> int:
    """The minutes without use after which a web session ends (IDLE_MINUTES unless set; never outside IDLE_RANGE)."""
    raw = conn.scalar('SELECT value_json FROM settings WHERE key = :k', {'k': IDLE_SETTING})
    try:
        n = int(json.loads(raw)) if raw else IDLE_MINUTES
    except (TypeError, ValueError):
        n = IDLE_MINUTES
    return min(max(n, IDLE_RANGE[0]), IDLE_RANGE[1])


def set_idle_minutes(conn: Conn, minutes, actor: str) -> int:
    lo, hi = IDLE_RANGE
    if not isinstance(minutes, int) or isinstance(minutes, bool) or not lo <= minutes <= hi:
        raise UserError(f'the idle sign-out is a whole number of minutes from {lo} to {hi}')
    conn.execute('DELETE FROM settings WHERE key = :k', {'k': IDLE_SETTING})
    conn.execute('INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (:k, :v, :t, :a)',
                 {'k': IDLE_SETTING, 'v': json.dumps(minutes), 't': int(time.time()), 'a': actor})
    return minutes


def session_use(conn: Conn, sid: str | None, user_id: int) -> tuple[int, str] | None:
    """(when a person last used this session, the sign-in it belongs to (auth_hash)) for a session of this person that is open, else
    None. A row from before the idle sign-out counts from its start."""
    if not sid:
        return None
    rows = conn.all('SELECT last_seen_at, created_at, auth_hash FROM web_sessions WHERE sid_hash = :h AND user_id = :u AND idle_ended_at IS NULL',
                    {'h': _sid_hash(sid), 'u': user_id})
    return (int(rows[0][0] or rows[0][1]), rows[0][2] or '') if rows else None


def set_session_auth(conn: Conn, sid: str | None, auth: str) -> None:
    """The sign-in service gave this browser's sign-in a new cookie (it does when it takes a second factor): the session follows it."""
    if sid and auth:
        conn.execute('UPDATE web_sessions SET auth_hash = :a WHERE sid_hash = :h AND idle_ended_at IS NULL', {'a': auth, 'h': _sid_hash(sid)})


def touch_session(conn: Conn, sid: str | None, now: int | None = None, every: int = SEEN_EVERY) -> None:
    """A person used the session now (at most one write each `every` seconds)."""
    if sid:
        now = int(now if now is not None else time.time())
        conn.execute('UPDATE web_sessions SET last_seen_at = :t WHERE sid_hash = :h AND idle_ended_at IS NULL '
                     'AND (last_seen_at IS NULL OR last_seen_at <= :e)', {'t': now, 'h': _sid_hash(sid), 'e': now - every})


def end_idle(conn: Conn, sid: str | None, auth: str = '') -> None:
    """Ends a session for being idle, keeping its row until it is 8 hours old: see idled_out. auth: the sign-in service's cookie the
    browser holds now (auth_hash), kept in place of the one the session began with, as the sign-in service gives the cookie a new
    value when a second factor is taken (a confirmation)."""
    if sid:
        conn.execute('UPDATE web_sessions SET idle_ended_at = :t' + (', auth_hash = :a' if auth else '') + ' WHERE sid_hash = :h',
                     {'t': int(time.time()), 'h': _sid_hash(sid), **({'a': auth} if auth else {})})


def idled_out(conn: Conn, user_id: int, auth: str) -> bool:
    """Whether a session of this person that began with this sign-in (auth_hash) was ended for being idle. The sign-in service gives a
    new cookie at each sign-in, so signing in again makes a new session; a request with the old one is refused, even when the sign-in
    service was not reached to end it."""
    return bool(auth) and bool(conn.scalar('SELECT 1 FROM web_sessions WHERE user_id = :u AND auth_hash = :a AND idle_ended_at IS NOT NULL',
                                           {'u': user_id, 'a': auth}))


def remove(conn: Conn, username: str) -> None:
    """Forgets the row (it is made again the next time the sign-in service vouches for the person) and the person's security keys."""
    conn.execute('DELETE FROM web_sessions WHERE user_id IN (SELECT user_id FROM users WHERE lower(username) = lower(:n))', {'n': username})
    # its security keys go with it: a later account of the same name must not sign in with the old one's key
    conn.execute('DELETE FROM security_webauthn WHERE lower(username) = lower(:n)', {'n': username})
    if not conn.execute('DELETE FROM users WHERE lower(username) = lower(:n)', {'n': username}).rowcount:
        raise UserError(f'no user {username!r}')
    # and its operator devices: a later account of the same name must not download their profiles
    from . import sfnetdevices
    sfnetdevices.revoke_of(conn, username, f'account {username} removed')


def _update(conn: Conn, username: str, sets: str, params: dict) -> None:
    if not conn.execute(f'UPDATE users SET {sets} WHERE lower(username) = lower(:n)', {**params, 'n': username}).rowcount:
        raise UserError(f'no user {username!r}')


def listing(conn: Conn) -> list[dict]:
    return conn.dicts('SELECT username, created_at, last_login_at, disabled_at, role FROM users ORDER BY lower(username)')


def count(conn: Conn) -> int:
    return conn.scalar('SELECT count(*) FROM users WHERE disabled_at IS NULL') or 0
