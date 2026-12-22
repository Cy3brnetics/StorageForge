"""Signing in, for tests: the web UI believes who a request is from only from the trusted proxy's Remote-User and Remote-Groups headers
(identity.py), and a confirmation only when the sign-in service takes a fresh second factor (authelia.Elevation). A Flask test client
comes from 127.0.0.1, which create_app trusts when no proxy is named, so sign_in sets the headers a proxy would, on every request the
client makes from then on, and confirms with a code the fake sign-in service below takes. The role a person gets is the one their row in
users already has (users.create), through the group the mapping gives that role: the permission checks the tests assert are the
app's own.

The app trusts no proxy by default, and believes loopback only with the proxy's secret (identity.check_start), so importing this
module sets the test process up as a machine with its proxy on loopback would be: STORAGEFORGE_AUTH_TRUSTED is the test client's
loopback, STORAGEFORGE_AUTH_PROXY_SECRET_FILE a 0600 file of a fresh secret (SECRET), and every request sign_in makes carries it in
X-SF-Proxy-Auth, as the proxy's would. A test that clears either variable before create_app gets an app that believes no one.

    sign_in(c, 'alice')                         as the role alice's row has, confirmed (a fresh second factor, as sign-in used to give)
    sign_in(c, 'alice', fresh=False)            signed in, not confirmed
    sign_in(c, 'bob', role='viewer')            with the group of that role, whatever the row says
    sign_in(c, 'x', groups=['nobody'])          with exactly these groups
    sign_in(c, 'alice', route_code=True)        and this browser asks for its route key (routecode.py)
    sign_out(c)                                 no identity headers from then on
    sign_in_page(page, base, 'alice')           a Playwright page, against a server running in this process (below)
"""
from __future__ import annotations

import atexit
import os
import secrets
import shutil
import tempfile
from pathlib import Path

from storageforge_index import authelia, identity, users

CODE = '246810'                 # the one TOTP code the fake sign-in service takes
KEY_ID = 'good-key'             # and the one security key
COOKIE_VALUE = 'test-sign-in-session'
CALLS: list[tuple[str, str]] = []
USER_INFO = {'method': 'totp', 'has_totp': False, 'has_webauthn': False, 'has_duo': False}   # what POST /api/user/info answers

LOOPBACK = '127.0.0.1 ::1'
SECRET = secrets.token_urlsafe(48)
_secret_dir = Path(tempfile.mkdtemp(prefix='sf-proxy-secret-'))
atexit.register(shutil.rmtree, _secret_dir, True)
SECRET_FILE = _secret_dir / 'proxy_auth'
SECRET_FILE.write_text(SECRET)
SECRET_FILE.chmod(0o600)
os.environ[identity.TRUSTED_ENV] = LOOPBACK
os.environ[identity.SECRET_ENV] = str(SECRET_FILE)
PROXY = {identity.SECRET_ENVIRON: SECRET}            # in a test client's environ_base: what the proxy adds to every request


def fake_authelia(method: str, url: str, headers: dict, body):
    """Authelia's second-factor API as authelia.Elevation talks to it: it takes CODE or KEY_ID with the test session's cookie."""
    CALLS.append((method, url))
    session_ok = headers.get('Cookie') == f'{authelia.COOKIE}={COOKIE_VALUE}'
    cookie = [f'{authelia.COOKIE}={COOKIE_VALUE}; Path=/; HttpOnly; Secure; SameSite=Strict']
    if url.endswith('/api/user/info') and method == 'POST':
        return (200, {'status': 'OK', 'data': dict(USER_INFO)}, []) if session_ok else (401, {'status': 'KO'}, [])
    if url.endswith('/api/secondfactor/totp'):
        ok = session_ok and body == {'token': CODE}
    elif url.endswith('/api/secondfactor/webauthn') and method == 'GET':
        if not session_ok:
            return 401, {'status': 'KO'}, []
        return 200, {'status': 'OK', 'data': {'publicKey': {'challenge': 'Y2hhbGxlbmdl', 'rpId': 'localhost',
                                                             'allowCredentials': [{'type': 'public-key', 'id': KEY_ID}]}}}, cookie
    elif url.endswith('/api/secondfactor/webauthn'):
        ok = session_ok and isinstance(body, dict) and (body.get('response') or {}).get('id') == KEY_ID
    else:
        return 404, {}, []
    return (200, {'status': 'OK'}, cookie) if ok else (401, {'status': 'KO', 'message': 'Authentication failed.'}, [])


def groups_for(app, role: str) -> list[str]:
    """The group that gives this role, mapping one to it first when none does (a custom role made by the test)."""
    db = app.extensions['storageforge.core'].db
    conn = db.connect()
    try:
        have = identity.groups_of_role(conn)
        if role not in have:
            identity.set_mapping(conn, {**identity.mapping(conn), f'role-{role}': role}, 'test')
            have = identity.groups_of_role(conn)
        return [have[role]]
    finally:
        conn.close()


def role_of(app, username: str) -> str:
    db = app.extensions['storageforge.core'].db
    conn = db.connect()
    try:
        role = conn.scalar('SELECT role FROM users WHERE lower(username) = lower(:n)', {'n': username})
    finally:
        conn.close()
    if role is None:
        raise AssertionError(f'sign_in: no user {username!r} in the test database: make it with users.create, or give role=')
    return role


def sign_in(client, username: str, role: str | None = None, groups=None, fresh: bool = True, route_code: bool = False, addr: str | None = None):
    """Every request of this client from now on comes from the trusted proxy as username. Returns the answer to the confirmation (or to
    GET /api/me when fresh is False), so `self.assertEqual(sign_in(c, 'x').status_code, 200)` reads as the sign-in it replaced."""
    app = client.application
    if groups is None:
        groups = groups_for(app, role or role_of(app, username))
    client.environ_base.update(HTTP_REMOTE_USER=username, HTTP_REMOTE_GROUPS=','.join(groups), **PROXY)
    if addr:
        client.environ_base['REMOTE_ADDR'] = addr
    client.set_cookie(authelia.COOKIE, COOKIE_VALUE)
    app.config['SF_AUTHELIA_SEND'] = fake_authelia
    if not fresh:
        return client.get('/api/me')
    return confirm(client, route_code=route_code)


def confirm(client, code: str = CODE, route_code: bool = False):
    """POST /api/reauth with a TOTP code (CODE is the one the fake service takes)."""
    client.application.config['SF_AUTHELIA_SEND'] = fake_authelia
    return client.post('/api/reauth', json={'method': 'totp', 'code': code, **({'route_code': True} if route_code else {})})


def sign_out(client) -> None:
    for k in ('HTTP_REMOTE_USER', 'HTTP_REMOTE_GROUPS', identity.SECRET_ENVIRON):
        client.environ_base.pop(k, None)
    client.post('/api/logout')


def headers_for(username: str, groups) -> dict:
    """The headers the proxy would set, for a request made outside a test client (a live server, Playwright)."""
    return {'Remote-User': username, 'Remote-Groups': ','.join(groups), identity.SECRET_HEADER: SECRET}


# ── browsers (Playwright), against a server this process runs ─────
# A browser test's server is in this process, so the fake sign-in service is put in place of the real call (install_fake), and the
# role a person was made with is remembered as users.create makes them (no app or database to ask from the browser's side).
ROLES: dict[str, str] = {}
_create = users.create


def _remembering_create(conn, username, password, role='admin'):
    _create(conn, username, password, role)
    ROLES[username.lower()] = role
    if role not in identity.DEFAULT_GROUPS.values() and f'role-{role}' not in identity.mapping(conn):    # a custom role: its group
        identity.set_mapping(conn, {**identity.mapping(conn), f'role-{role}': role}, 'test')


users.create = _remembering_create


def install_fake() -> None:
    """Every authelia.Elevation of this process asks the fake sign-in service (a live test of the real one does not import this)."""
    authelia._send = lambda method, url, headers, body, cafile=None: fake_authelia(method, url, headers, body)


def browser_groups(username: str, role: str | None = None) -> list[str]:
    role = role or ROLES.get(username.lower()) or 'admin'
    by_role = {r: g for g, r in identity.DEFAULT_GROUPS.items()}
    return [by_role.get(role, f'role-{role}')]


def sign_in_page(page, base: str, username: str = 'admin', path: str = '/', role: str | None = None, groups=None, confirm_now: bool = True,
                 route_code: bool = True):
    """What the proxy and the sign-in service give a browser that signed in: the identity headers on every request of the page's
    context, and the sign-in service's cookie. Then, as the page's own first confirmation would, a fresh second factor that asks for
    the route key (kernel.js keeps it in localStorage; route_code=False: none, as a client that is not a browser page), and the page at path. A custom role needs its group mapped first
    (signin.groups_for). Returns the page."""
    install_fake()
    page.context.set_extra_http_headers(headers_for(username, groups or browser_groups(username, role)))
    page.context.add_cookies([{'name': authelia.COOKIE, 'value': COOKIE_VALUE, 'url': base}])
    if confirm_now:
        page.goto(base + '/healthz')
        status = page.evaluate("""async ([code, route_code]) => {
            const r = await fetch('/api/reauth', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                                                   body: JSON.stringify({ method: 'totp', code, route_code }) });
            const got = await r.json();
            if (got.route_key) localStorage.setItem('sf.route', JSON.stringify({ key: got.route_key, skew: got.now - Date.now() / 1000 }));
            return r.status; }""", [CODE, route_code])
        if status != 200:
            raise AssertionError(f'sign_in_page: the confirmation for {username} answered {status}')
    page.goto(base + path)
    # a network change on this machine (another test's Docker network) makes Chromium drop scripts it is loading; the page sees that and
    # loads itself again (session.js, sfParts), so what the caller gets is the page that has all of them
    for _ in range(4):          # its own three tries; asked with selectors, since a script to evaluate can meet the page's CSP while it changes
        if not page.locator('html[data-parts-missing]').count():
            break
        page.wait_for_selector('html:not([data-parts-missing])', state='attached')
        page.wait_for_load_state('load')
    return page
