"""Break-glass: the web UI as an admin when the sign-in service (Authelia) is down or locked out, for whoever is root on the machine.

The server serves a second copy of the web UI on a Unix socket (STORAGEFORGE_BREAKGLASS_SOCKET; in the compose stack
/run/sf-breakglass/breakglass.sock, in the sf-breakglass volume), never on a TCP port: nothing on any network can reach it, and on the
Docker host only root can, through the volume's folder (/var/lib/docker/volumes/, 0700 root). There, nothing believes identity headers.
A person signs in with a one-time code that only a shell on the machine can make:

    docker compose exec storageforge storageforge-index breakglass [--minutes 15]

and reaches the socket from their own browser through SSH, which forwards a local port to a socket on the other end:

    ssh -L 8442:/var/lib/docker/volumes/storageforge_sf-breakglass/_data/breakglass.sock root@<the machine>
    open http://localhost:8442/login and type the code

The code works once, for at most MAX_MINUTES. It opens a session as the break-glass admin (every permission, named ~breakglass in the
audit log), which counts as freshly confirmed for its whole length, since making the code already took root on the machine; it ends when
the code's time runs out. It is not an account: it does not count toward the dual-admin quorum, and it can approve nothing a second admin
must. Only hashes of the codes are kept (settings, key breakglass)."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time

from . import users
from .alerts import get_setting, set_setting
from .permissions import ALL

SETTING = 'breakglass'
DEFAULT_MINUTES, MAX_MINUTES = 15, 60
USERNAME = '~breakglass'           # not a name the sign-in service can have (users.USERNAME starts with a letter or digit)
ENV = 'storageforge.breakglass'    # set in the WSGI environ by the socket's listener


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _live(conn) -> list[dict]:
    return _live_in(get_setting(conn, SETTING))


def _live_in(got) -> list[dict]:
    now = time.time()
    return [c for c in (got if isinstance(got, list) else []) if isinstance(c, dict) and c.get('expires', 0) > now and not c.get('used')]


def make(conn, minutes: int = DEFAULT_MINUTES, actor: str = 'cli') -> tuple[str, int]:
    """A new one-time code, good for minutes; returns (code, when it runs out). Only its hash is kept."""
    if not 1 <= int(minutes) <= MAX_MINUTES:
        raise ValueError(f'a break-glass code lasts 1 to {MAX_MINUTES} minutes')
    code = secrets.token_urlsafe(24)
    expires = int(time.time()) + int(minutes) * 60
    set_setting(conn, SETTING, [*_live(conn), {'hash': _hash(code), 'expires': expires, 'made': int(time.time())}][-10:], actor)
    return code, expires


def redeem(conn, code: str) -> int | None:
    """When the session the code opens ends, or None for a code that is not one, has run out or was used. Taking it is one compare-and-swap
    on the stored list: the row is changed only if it still holds exactly what was read, so of two tries with the same code at the same
    moment one gets the session and the other finds it gone (a read, then a write, let both through)."""
    if not isinstance(code, str) or not code.strip():
        return None
    want = _hash(code.strip())
    for _ in range(20):                       # another code made or taken in between: read again
        raw = conn.scalar('SELECT value_json FROM settings WHERE key = :k', {'k': SETTING})
        if raw is None:
            return None
        live, found = _live_in(json.loads(raw)), None
        for c in live:
            if hmac.compare_digest(c['hash'], want):
                found = c
        if not found:
            return None
        cur = conn.execute('UPDATE settings SET value_json = :new, updated_at = :t, updated_by = :a WHERE key = :k AND value_json = :old',
                           {'new': json.dumps([c for c in live if c is not found]), 't': int(time.time()), 'a': 'breakglass',
                            'k': SETTING, 'old': raw})
        if cur.rowcount == 1:
            return int(found['expires'])
    return None


def user(until: int) -> users.User:
    return users.User(0, USERNAME, 0, max(1, (int(until) - int(time.time())) // 60), 'admin', ALL)


def is_breakglass(u) -> bool:
    return getattr(u, 'username', None) == USERNAME
