"""The sign-in in front of published resources (the SF Edge design, build order 6): each exit runs its own Authelia, its portal
published on a domain the operator sets for that exit (login-set), and nginx asks it about every request whose rule needs a
sign-in (compile_nginx: auth_request).

    login setting      {exit: {'portal': domain}}: the portal's domain on that exit. Its session cookie is for the domain above
                       it (auth.example.org: example.org), so every resource that signs in through it is under that domain
    resource users     <authelia>/resources/users_database.yml: the people who sign in to resources, their argon2id hashes and
                       groups (`storageforge-edge login user add|passwd|remove|list` on the controller's host). They are not the
                       controller's own admins: an internet-facing exit is never given the hash of a person who can change the edge
    to the exit        exit/authelia/login.json: the portal, the cookie domain, the display name and images (white-label), and
                       the users file sealed to that exit's seal key (hybrid X25519 + ML-KEM-1024, seal.py). It is sealed again
                       only when the file or the exit's key changes, so the bundle does not change at every publish

Each exit's Authelia keeps its own second factors (TOTP, security keys) in its own database: a person registers on each exit's
portal they use. The one-time codes Authelia sends to confirm a registration are written on the exit (`storageforge-edge-exit login
codes`): the exit has no mail server.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

from . import authelia, brand, seal, store

LOGIN_KEY = 'login'
SEALED_KEY = 'login_sealed'
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]')
FILE = 'authelia/login.json'


class LoginError(ValueError):
    pass


def portals(conn) -> dict:
    try:
        v = json.loads(store.get_setting(conn, LOGIN_KEY) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def cookie_domain(portal: str) -> str:
    """The domain the portal's session cookie is for: the portal's, less its first label. It has to keep a dot (no cookie for a
    whole top-level domain)."""
    parent = portal.split('.', 1)[1] if '.' in portal else ''
    if '.' not in parent:
        raise LoginError(f'{portal}: the portal\'s domain is a name under the resources\' domain, as auth.example.org for '
                         f'files.example.org (its cookie is for example.org)')
    return parent


def check_portal(conn, exit_: str, portal: str) -> str:
    portal = str(portal or '').strip().lower().rstrip('.')
    if not DOMAIN.fullmatch(portal):
        raise LoginError('the portal is a domain name, as auth.example.org')
    cookie_domain(portal)
    taken = conn.execute('SELECT name FROM edge_resources WHERE domain = ?', (portal,)).fetchone()
    if taken:
        raise LoginError(f'{portal} is resource {taken[0]}\'s domain')
    for other, rec in portals(conn).items():
        if other != exit_ and rec.get('portal') == portal:
            raise LoginError(f'{portal} is exit {other}\'s portal already: each exit has its own')
    return portal


def portal_of(conn, exit_: str) -> dict | None:
    rec = portals(conn).get(exit_)
    if not rec or not rec.get('portal'):
        return None
    return {'portal': rec['portal'], 'cookie_domain': cookie_domain(rec['portal'])}


def outside(portal: dict, domain: str) -> bool:
    """Whether a resource's domain is outside the portal's cookie domain (so its sign-in could never work)."""
    cd = portal['cookie_domain']
    return not (domain == cd or domain.endswith('.' + cd))


# ── the resource users ──────────────────────────────────────────────
def users_dir(ctl) -> Path:
    return Path(ctl.authelia_dir) / 'resources'


def ensure(ctl) -> Path:
    where = users_dir(ctl)
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not (where / 'users_database.yml').exists():
        authelia._write(where / 'users_database.yml', b'users: {}\n')
    return where


def users_text(ctl) -> bytes:
    try:
        from . import keys
        return keys.read_private(users_dir(ctl) / 'users_database.yml', seal.MAX_LARGE)
    except FileNotFoundError:
        return b'users: {}\n'


def context(exit_: str, sha: str) -> str:
    return f'login-users\n{exit_}\n{sha}'


def sealed_users(conn, exit_: str, text: bytes) -> dict | None:
    """{'sha', 'sealed'}: the users file sealed to the exit, the one made before when neither it nor the exit's key changed. None
    when the exit has no seal key (enrolled before phase 3: it is enrolled again)."""
    row = conn.execute('SELECT seal_public FROM edge_nodes WHERE name = ?', (exit_,)).fetchone()
    if not row or not row[0]:
        return None
    pub = json.loads(row[0])
    sha = hashlib.sha256(text).hexdigest()
    fp = seal.fingerprint(pub)
    cache = json.loads(store.get_setting(conn, SEALED_KEY) or '{}')
    rec = cache.get(exit_)
    if rec and rec.get('sha') == sha and rec.get('seal') == fp:
        return {'sha': sha, 'sealed': rec['sealed']}
    sealed = seal.seal(pub, text, context(exit_, sha), limit=seal.MAX_LARGE)
    cache[exit_] = {'sha': sha, 'seal': fp, 'sealed': sealed}
    store.set_setting(conn, SEALED_KEY, json.dumps(cache, sort_keys=True))
    return {'sha': sha, 'sealed': sealed}


def login_json(conn, exit_: str, portal: dict, users: bytes | None) -> str:
    """exit/authelia/login.json for one exit."""
    b = brand.get(conn)
    sealed = sealed_users(conn, exit_, users) if users is not None else None
    return json.dumps({'portal': portal['portal'], 'cookie_domain': portal['cookie_domain'], 'name': b['display_name'] or '',
                       'logo': base64.b64encode(b['logo']).decode() if b['logo'] else '',
                       'favicon': base64.b64encode(b['favicon']).decode() if b['favicon'] else '',
                       'users': sealed}, sort_keys=True)
