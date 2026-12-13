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


def start_session(conn: Conn, user_id: int, client: str | None) -> str:
    """A new session; returns the id that goes into the (signed) cookie. Only its hash is stored."""
    now = int(time.time())
    conn.execute('DELETE FROM web_sessions WHERE created_at < :t', {'t': now - MAX_SESSION_MINUTES * 60})
    sid = secrets.token_urlsafe(32)
    conn.execute('INSERT INTO web_sessions (sid_hash, user_id, created_at, client) VALUES (:h, :u, :t, :c)',
                 {'h': _sid_hash(sid), 'u': user_id, 't': now, 'c': (client or '')[:64]})
    return sid


def session_alive(conn: Conn, sid: str | None, user_id: int) -> bool:
    return bool(sid) and bool(conn.scalar('SELECT 1 FROM web_sessions WHERE sid_hash = :h AND user_id = :u',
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
