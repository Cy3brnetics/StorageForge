"""Authelia, the sign-in in front of the web UI (the owner's decision of 2026-12-12: Authelia replaces the web UI's own sign-in). This
module writes its configuration and secrets, edits its users file, moves the accounts the web UI had into it, writes the operator's logo
and icon for its portal, and hands a fresh second factor to it when a route wants the person to confirm it is them.

    <authelia>/                 $STORAGEFORGE_AUTHELIA_DIR (/app/authelia in the container), <data>/authelia by default; /config in the
                                authelia container
        configuration.yml       written by `storageforge-index authelia init`, again on each init and when the group mapping changes (it
                                holds no secret): file users, SQLite or PostgreSQL, default_policy: deny, two_factor for the sign-in
                                names, and only for the groups that map to a role (identity.py); one_factor for those same names and
                                groups on the two paths of a person's own confirmation code alone (ONE_FACTOR_PATHS). One session
                                cookie per sign-in name (sites: STORAGEFORGE_AUTH_DOMAIN, STORAGEFORGE_AUTH_DOMAINS, the tailnet's
                                STORAGEFORGE_TS_DOMAIN), each with its portal on that name, the same secrets and the same users
        users_database.yml      the users, argon2id hashes; `storageforge-index authelia user add|passwd|remove|list` edits it, and
                                Authelia reads it again when it changes (watch: true)
        secrets/                jwt, session, storage_key (and postgres_password with PostgreSQL): random, 0600, made once
        assets/                 logo.png and favicon.ico for the portal (server.asset_path): the operator's, or transparent ones
        db.sqlite3              Authelia's own: the users' TOTP and WebAuthn registrations (SQLite installs)
        notification.txt        where Authelia writes the one-time codes that confirm a person's identity, where the app does not
                                catch them (STORAGEFORGE_CODECATCH unset: no receiver, so no mail)
    <authelia-tls>/             $STORAGEFORGE_AUTHELIA_TLS_DIR: authelia.crt (0644) and authelia.key (0600), the internal certificate
                                Authelia listens with. The proxy and the app trust it and nothing else for that hop, whose key exchange is
                                hybrid (Go's TLS offers X25519MLKEM768 first; the proxy offers the hybrid groups first). smtp.crt (0644)
                                and smtp.key (0600): the certificate of the app's code receiver (codecatch.py), for the name storageforge,
                                signed by authelia.key; Authelia trusts authelia.crt as its issuer (certificates_directory: /tls)

**The codes.** With STORAGEFORGE_CODECATCH=1 (the compose stack) Authelia's notifier mails the one-time code that confirms a person's
identity to the app's receiver on the compose network, over STARTTLS with TLS 1.3, checked against the internal certificate by the
name storageforge; the code then shows on the person's invite page (and to an admin on Setup). Nothing is mailed anywhere else.

**The re-confirm.** Authelia's forward-auth answer carries no time of authentication, so it cannot say "this person proved it is them a
moment ago". Where the web UI asked for the password again, it now asks for a fresh second factor, a TOTP code or a security key's
assertion, and hands it to Authelia's own second-factor API with the person's Authelia session cookie (POST /api/secondfactor/totp, or
GET then POST /api/secondfactor/webauthn). Authelia checks it against the person's own registered device, refuses a TOTP code used
before, and counts failures in its regulation; only its OK counts. A password is typed nowhere but Authelia's portal.
Authelia gives the session a new id when it takes a second factor (against session fixation): the new cookie is handed on to the browser.
"""
from __future__ import annotations

import base64
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import re
import secrets
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zlib
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from storageforge_common import keyfiles

USER = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')          # users.USERNAME: the same names the web UI had
GROUP = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]{0,127}')
MIN_PASSWORD = 12                                                 # users.MIN_PASSWORD
# Authelia's own defaults for argon2id: what `authelia crypto hash generate argon2` makes
ARGON2 = {'iterations': 3, 'memory': 65536, 'parallelism': 4, 'key_length': 32, 'salt_length': 16}
SECRETS = ('jwt', 'session', 'storage_key')
COOKIE = 'sf_auth'
CONTAINER_DIR = '/config'
CONTAINER_TLS = '/tls'
PORT = 9091
TAILNET_PORT = 443                     # tailscale serve answers the tailnet on 443 (docker/tailscale/entrypoint.sh)
TAILNET_SUFFIX = 'ts.net'
MAX_NAMES = 16
ELEVATE_TIMEOUT = 10
SMTP_NAME = 'storageforge'             # the app's service name on the compose network: where Authelia mails its codes (codecatch.py)
SMTP_PORT = 2525
SMTP_DAYS = 397                        # the receiver's certificate, made again 30 days before its end and when its issuer changes
SMTP_RENEW_DAYS = 30
CODES_ENV = 'STORAGEFORGE_CODECATCH'
# The only paths one factor reaches: a person adding a second factor reads the confirmation code the portal mailed them
# (routes_setup.py). Exact paths, no query: the sign-in service's rule for them comes first, so it must match nothing else.
ONE_FACTOR_PATHS = ('/account/code', '/api/account/code')
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?')
# hashes Authelia's file backend reads as they are: argon2id and SHA-512 crypt. Werkzeug's scrypt (what the web UI made) is not one
CARRIED = re.compile(r'\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+|\$6\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}')
# what a user whose password could not move is given: a hash of 64 random bytes, which no password matches, until an admin sets one
LOCKED_NOTE = 'reset'


class AutheliaError(ValueError):
    pass


def folder(data_dir=None) -> Path:
    return Path(os.environ.get('STORAGEFORGE_AUTHELIA_DIR') or Path(data_dir or os.environ.get('STORAGEFORGE_DATA_DIR') or '.') / 'authelia')


def tls_folder(where) -> Path:
    return Path(os.environ.get('STORAGEFORGE_AUTHELIA_TLS_DIR') or Path(where) / 'tls')


def _private(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Written whole or not at all, readable by its owner only (or mode)."""
    tmp = path.with_name(f'.{path.name}.{os.urandom(4).hex()}')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    os.replace(tmp, path)


# ── passwords ───────────────────────────────────────────────────────
def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode().rstrip('=')


def check_password(password) -> str:
    if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= 1024:
        raise AutheliaError(f'a password is {MIN_PASSWORD} to 1024 characters')
    return password


def hash_password(password: str) -> str:
    """An argon2id hash in the PHC form Authelia reads: $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>."""
    check_password(password)
    salt = os.urandom(ARGON2['salt_length'])
    digest = Argon2id(salt=salt, length=ARGON2['key_length'], iterations=ARGON2['iterations'], lanes=ARGON2['parallelism'],
                      memory_cost=ARGON2['memory']).derive(password.encode())
    return f'$argon2id$v=19$m={ARGON2["memory"]},t={ARGON2["iterations"]},p={ARGON2["parallelism"]}${_b64(salt)}${_b64(digest)}'


def check_hash(password: str, phc: str) -> bool:
    m = re.fullmatch(r'\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)', phc or '')
    if not m:
        return False
    unb = lambda s: base64.b64decode(s + '=' * (-len(s) % 4))  # noqa: E731
    want = unb(m[5])
    try:
        Argon2id(salt=unb(m[4]), length=len(want), iterations=int(m[2]), lanes=int(m[3]), memory_cost=int(m[1])).verify(password.encode(), want)
        return True
    except Exception:
        return False


def locked_hash() -> str:
    """A well-formed argon2id hash of 64 random bytes nobody keeps: no password matches it (a user waiting for a new password)."""
    salt, digest = os.urandom(ARGON2['salt_length']), os.urandom(ARGON2['key_length'])
    return f'$argon2id$v=19$m={ARGON2["memory"]},t={ARGON2["iterations"]},p={ARGON2["parallelism"]}${_b64(salt)}${_b64(digest)}'


# ── the configuration ───────────────────────────────────────────────
def check_domain(domain: str) -> str:
    domain = (domain or '').strip().lower().rstrip('.')
    if not DOMAIN.fullmatch(domain):
        raise AutheliaError(f'{domain!r} is not a domain name: the sign-in cookie needs a name with a dot in it (such as '
                            'forge.home.arpa), not an address. Browsers then open the web UI by that name')
    # A tailnet's machines are <machine>.<tailnet>.ts.net. The sign-in service itself takes <tailnet>.ts.net as a cookie domain (only
    # ts.net is a public suffix to it), and a cookie for that would go to every machine of the tailnet: one machine's full name only
    if domain == TAILNET_SUFFIX or (domain.endswith('.' + TAILNET_SUFFIX) and domain.count('.') < 3):
        raise AutheliaError(f'{domain} is a whole tailnet, not one machine on it: the sign-in cookie would go to every machine there. '
                            f'Give one machine\'s full name, such as storageforge.{domain if domain.count(".") == 2 else "tail1234.ts.net"} '
                            '(the stack\'s own name on its tailnet is STORAGEFORGE_TS_DOMAIN, which the installer writes once it has joined)')
    return domain


def check_tailnet(name: str) -> str:
    """The stack's own name on its tailnet (STORAGEFORGE_TS_DOMAIN): a machine's full MagicDNS name, <machine>.<tailnet>.ts.net."""
    name = check_domain(name)
    if not name.endswith('.' + TAILNET_SUFFIX):
        raise AutheliaError(f'{name} is not a name on a tailnet (<machine>.<tailnet>.ts.net): STORAGEFORGE_TS_DOMAIN is the name the tailscale '
                            'container reports for itself. Another name people sign in by goes in STORAGEFORGE_AUTH_DOMAINS')
    return name


def split_names(text) -> list[str]:
    """STORAGEFORGE_AUTH_DOMAINS as written: names separated by commas or spaces (or a list already)."""
    if isinstance(text, (list, tuple)):
        text = ','.join(str(t) for t in text)
    return [n for n in re.split(r'[\s,]+', text or '') if n]


def sites(domain: str, port: int, extra=(), tailnet: str = '') -> list[tuple[str, int]]:
    """Every name people sign in by, each with the port its portal is on: the main name and the extra ones on the published port, the
    tailnet's name on 443 (tailscale serve). Each is checked as the main one is (a name with a dot, no wildcard, no address); a name
    given twice counts once; a name inside another (a.sf.home.lan beside sf.home.lan) is refused, as Authelia refuses two cookies that
    share a scope. The tailnet's name given among the extra ones too is the tailnet's, on 443: it is what the installer writes once
    the stack has joined, and a deploy must not stop on a name that was typed before that. As the main name it is refused unless the
    published port is 443 as well, since a browser sent to the main name must find the portal on the port it is told."""
    port = int(port)
    if not 1 <= port <= 65535:
        raise AutheliaError(f'{port} is not a port')
    main = check_domain(domain)
    tail = check_tailnet(tailnet) if (tailnet or '').strip() else ''
    if tail and tail == main and port != TAILNET_PORT:
        raise AutheliaError(f'{main} is the sign-in name, on port {port} (STORAGEFORGE_AUTH_DOMAIN), and this stack\'s name on its tailnet, which '
                            f'is served on {TAILNET_PORT} (STORAGEFORGE_TS_DOMAIN). Give STORAGEFORGE_AUTH_DOMAIN another name, the one browsers '
                            'on the LAN open, or take the STORAGEFORGE_TS_DOMAIN line out')
    seen: dict[str, int] = {main: port}
    for n in split_names(extra):
        n = check_domain(n)
        if n != tail:
            seen.setdefault(n, port)
    if tail and tail != main:
        seen[tail] = TAILNET_PORT
    names = list(seen)
    if len(names) > MAX_NAMES:
        raise AutheliaError(f'at most {MAX_NAMES} sign-in names')
    for a in names:
        for b in names:
            if a != b and a.endswith('.' + b):
                raise AutheliaError(f'{a} is inside {b}: the sign-in cookie of {b} would be sent to {a} too. Give one of them')
    return list(seen.items())


def sites_from_env(env=None) -> list[tuple[str, int]]:
    """The sign-in names of this installation, from its environment (docker-compose.yml): [] when it has no sign-in service
    (STORAGEFORGE_AUTH_DOMAIN unset). Raises AutheliaError for a name that is not one."""
    env = os.environ if env is None else env
    domain = (env.get('STORAGEFORGE_AUTH_DOMAIN') or '').strip()
    if not domain:
        return []
    try:
        port = int(env.get('STORAGEFORGE_HTTPS_PORT') or 8443)
    except ValueError:
        raise AutheliaError(f'STORAGEFORGE_HTTPS_PORT={env.get("STORAGEFORGE_HTTPS_PORT")} is not a port') from None
    return sites(domain, port, env.get('STORAGEFORGE_AUTH_DOMAINS') or '', env.get('STORAGEFORGE_TS_DOMAIN') or '')


def host_name(host: str) -> str:
    """The name in a Host header or an authority: lower case, without its port and final dot (an IPv6 address keeps its brackets)."""
    host = (host or '').strip().lower()
    if host.startswith('['):
        return host.split(']', 1)[0] + ']'
    return host.rsplit(':', 1)[0].rstrip('.') if ':' in host else host.rstrip('.')


def site_of(host: str, names) -> tuple[str, int] | None:
    """The sign-in name a request's Host is, with its port, or None: the name itself, never a name inside or around it."""
    name = host_name(host)
    for n, p in names:
        if n == name:
            return n, p
    return None


def origin_of(origin: str, names) -> tuple[str, int] | None:
    """The sign-in name an Origin header is a page of (https, that name), or None: the sign-in is https on every name. The port is
    not compared: a proxy of the operator's own in front may publish another, and a page on another port of the same name is told
    apart by what browsers say of every request (Sec-Fetch-Site, server.same_origin_only)."""
    try:
        o = urlsplit(origin or '')
        o.port                                  # a port that is not a number is not an origin
    except ValueError:
        return None
    if o.scheme != 'https' or o.username is not None or o.path or o.query or o.fragment:
        return None
    return site_of(o.hostname or '', names)


# ── the proxy's names (docker/nginx-http.conf) ──────────────────────
PROXY_NAMES, PROXY_TAIL, PROXY_ELSE = 'signin_names.conf', 'signin_tail.conf', 'signin_else.conf'
NO_NAME = 'no-sign-in-name.invalid'            # a server_name no request can have: nobody is signed in through the proxy


def proxy_names(names, tailnet: str = '') -> dict[str, str]:
    """The three lines nginx includes, by file name (the init-secrets service writes them beside the proxy's certificate,
    docker/init-volumes.sh). signin_names.conf is the server_name of the published listener: the main name and the extra ones, and
    never the tailnet's, so a name the tailnet has since given to another machine signs nobody in on the LAN port.
    signin_tail.conf is the server_name of the listener the tailscale container alone reaches: the tailnet's name (tailnet, one of
    names) and no other. Both are exact names and nothing wider (no wildcard, no pattern, no default). signin_else.conf is where a
    browser that opened the web UI by anything else (an address, a name not listed, a name on the listener that is not its own) is
    sent: the main name. The names are checked ones (DOMAIN), so nothing in them can end the directive."""
    for n, p in names:
        if not DOMAIN.fullmatch(n) or not 1 <= int(p) <= 65535:
            raise AutheliaError(f'{n!r} is not a sign-in name')
    if not names:
        return {PROXY_NAMES: f'server_name {NO_NAME};\n', PROXY_TAIL: f'server_name {NO_NAME};\n', PROXY_ELSE: 'return 421;\n'}
    tail = tailnet if tailnet and any(n == tailnet for n, _ in names) else ''
    # the main name is always on the published listener (also when it is the tailnet's, with everything on 443)
    lan = [n for i, (n, _) in enumerate(names) if i == 0 or n != tail]
    return {PROXY_NAMES: 'server_name ' + ' '.join(lan) + ';\n',
            PROXY_TAIL: f'server_name {tail or NO_NAME};\n',
            PROXY_ELSE: f'return 302 {public_url(*names[0])}$request_uri;\n'}


def write_proxy_names(where, env=None) -> list[str]:
    """signin_names.conf, signin_tail.conf and signin_else.conf into the proxy's folder, from the environment. Returns the names the
    stack's own certificate should carry: the ones on the published port (the tailnet's is served by tailscale, with a certificate
    of its own)."""
    env = os.environ if env is None else env
    names = sites_from_env(env)
    tail = (env.get('STORAGEFORGE_TS_DOMAIN') or '').strip()
    tail = check_tailnet(tail) if tail and names else ''
    lines = proxy_names(names, tail)
    for name, body in lines.items():
        _private(Path(where) / name, body.encode())
    return [n for i, (n, _) in enumerate(names) if i == 0 or n != tail]


def public_url(domain: str, port: int) -> str:
    return f'https://{domain}' + ('' if int(port) == 443 else f':{int(port)}')


def codes_from_env(env=None) -> str:
    """Where Authelia's codes go: 'smtp' (the app's receiver) where it runs (STORAGEFORGE_CODECATCH=1), else 'file'. Where nothing
    receives the mail the codes would be lost, so the two always go together."""
    env = os.environ if env is None else env
    return 'smtp' if (env.get(CODES_ENV) or '').strip() == '1' else 'file'


def notifier(codes: str = 'smtp') -> dict:
    """Authelia's notifier: mail to the app's receiver over STARTTLS, TLS 1.3, its certificate checked for the name storageforge
    against certificates_directory (the internal one); plain text, from an address that is no one's. Or the file of old. Authelia
    does not check the receiver when it starts: were it down, codes would not arrive for a while, but sign-in itself (every
    account that has a second factor) still works, instead of Authelia refusing to start."""
    if codes == 'file':
        return {'filesystem': {'filename': f'{CONTAINER_DIR}/notification.txt'}}
    if codes != 'smtp':
        raise AutheliaError('codes go to smtp or file')
    return {'smtp': {'address': f'submission://{SMTP_NAME}:{SMTP_PORT}', 'sender': 'Sign-in <signin@localhost.invalid>',
                     'tls': {'server_name': SMTP_NAME, 'minimum_version': 'TLS1.3'}, 'disable_html_emails': True},
            'disable_startup_check': True}


def config(domain: str, port: int, groups, display_name: str = '', storage: str = 'sqlite', pg: dict | None = None,
           tls: bool = True, extra=(), tailnet: str = '', codes: str = 'smtp', own_code: bool = True) -> dict:
    """Authelia's configuration for the web UI at https://<domain>:<port>/ (and at each extra name on the same port, and the tailnet's
    name on 443), its portal at /authelia on each. groups: the Authelia groups that map to a role (identity.mapping); only they get
    through, with two factors, and everything else is denied. One session cookie per name, each with its own portal URL on that name:
    Authelia picks the one whose domain the request's host is, and sends a browser to that one's portal. codes: where the one-time
    codes go (notifier). own_code: one factor reaches the web UI's own-code paths (ONE_FACTOR_PATHS); False for a service that has no
    such page (SF Files, storageforge_files/authn.py), where every path takes two."""
    names = sites(domain, port, extra, tailnet)
    domain = names[0][0]
    subject = [f'group:{g}' for g in sorted(set(groups))]
    if not subject:
        raise AutheliaError('no group maps to a role: nobody could sign in')
    name = display_name or domain                 # what an authenticator app shows: the operator's name, or the address. Never a product's
    if storage == 'postgres':
        pg = pg or {}
        store = {'postgres': {'address': f'tcp://{pg.get("host", "postgres")}:{int(pg.get("port", 5432))}', 'database': pg.get('database', 'authelia'),
                              'username': pg.get('username', 'storageforge')}}
    elif storage == 'sqlite':
        store = {'local': {'path': f'{CONTAINER_DIR}/db.sqlite3'}}
    else:
        raise AutheliaError('storage is sqlite or postgres')
    return {
        'theme': 'auto',
        # disable_healthcheck: else it writes /app/.healthcheck.env at start, and fails to start on the stack's read-only root
        'server': {'address': f'tcp://:{PORT}/authelia', 'asset_path': f'{CONTAINER_DIR}/assets/', 'disable_healthcheck': True,
                   **({'tls': {'certificate': f'{CONTAINER_TLS}/authelia.crt', 'key': f'{CONTAINER_TLS}/authelia.key'}} if tls else {})},
        'log': {'level': 'info'},
        'totp': {'issuer': name, 'disable_reuse_security_policy': False},
        'webauthn': {'disable': False, 'display_name': name, 'selection_criteria': {'user_verification': 'preferred'}},
        'authentication_backend': {
            'password_reset': {'disable': True},          # there is no mail server: an admin sets a new password (authelia user passwd)
            'file': {'path': f'{CONTAINER_DIR}/users_database.yml', 'watch': True,
                     'password': {'algorithm': 'argon2', 'argon2': {'variant': 'argon2id', **ARGON2}}}},
        'access_control': {'default_policy': 'deny', 'rules': [
            # first, as the first rule that matches decides: the two own-code paths, one factor, the same names and groups
            *([{'domain': [n for n, _ in names], 'policy': 'one_factor', 'subject': subject,
                'resources': [f'^{re.escape(p)}$' for p in ONE_FACTOR_PATHS]}] if own_code else []),
            {'domain': [n for n, _ in names], 'policy': 'two_factor', 'subject': subject}]},
        # the web UI: no "remember me", which lasts a month and skips the inactivity limit. SF Files (own_code False) keeps Authelia's own
        'session': {'name': COOKIE, 'expiration': '8h', 'inactivity': '30m', 'same_site': 'strict', **({'remember_me': -1} if own_code else {}),
                    'cookies': [{'domain': n, 'authelia_url': f'{public_url(n, p)}/authelia', 'default_redirection_url': f'{public_url(n, p)}/'}
                                for n, p in names]},
        'regulation': {'max_retries': 5, 'find_time': '2m', 'ban_time': '15m'},
        # Adding a factor takes a confirmation (elevation). Authelia's default takes a mailed code alone even from an account that has
        # a second factor; with the code shown on a page one factor reaches (/account/code), a password alone would then add a
        # factor. So an account with a second factor must elevate with it, and is mailed no code; once it has signed in with it, it
        # adds another without one. Only an account with no factor yet is confirmed by a code. (reset_password's secret comes from
        # the environment: env_for_container)
        'identity_validation': {'elevated_session': {'require_second_factor': True, 'skip_second_factor': True}},
        'storage': store,
        'notifier': notifier(codes),
        # what Authelia trusts besides the system's authorities: the internal certificate, the issuer of the code receiver's
        **({'certificates_directory': CONTAINER_TLS} if codes == 'smtp' else {}),
    }


def env_for_container(storage: str = 'sqlite') -> dict:
    """The environment the authelia container reads its secrets from (docker-compose.yml has the same)."""
    env = {'AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE': f'{CONTAINER_DIR}/secrets/jwt',
           'AUTHELIA_SESSION_SECRET_FILE': f'{CONTAINER_DIR}/secrets/session',
           'AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE': f'{CONTAINER_DIR}/secrets/storage_key'}
    if storage == 'postgres':
        env['AUTHELIA_STORAGE_POSTGRES_PASSWORD_FILE'] = f'{CONTAINER_DIR}/secrets/postgres_password'
    return env


def internal_certificate(tls_dir: Path) -> bool:
    """authelia.crt and authelia.key for the name authelia, made once. True when made now. The key exchange on that hop is hybrid;
    the certificate's own signature is classical (ECDSA P-256), as every TLS certificate a stock client checks is today: a recorded
    exception in cryptoinventory.py (authelia-hop)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    tls_dir = Path(tls_dir)
    if (tls_dir / 'authelia.crt').exists() and (tls_dir / 'authelia.key').exists():
        return False
    tls_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'authelia')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('authelia')]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    _private(tls_dir / 'authelia.key', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    _private(tls_dir / 'authelia.crt', cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return True


def smtp_certificate(tls_dir: Path, now: datetime.datetime | None = None) -> bool:
    """smtp.crt and smtp.key: the code receiver's certificate (codecatch.py), for the name storageforge alone, server use only, signed
    by authelia.key, so Authelia (certificates_directory) trusts it through authelia.crt and nothing else does. Made again when it is
    missing, when it was not signed by the internal certificate there now, or SMTP_RENEW_DAYS before its end. True when made now.
    Classical, as the internal certificate is (cryptoinventory.py, authelia-hop); the key exchange is the hop's, hybrid."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    tls_dir = Path(tls_dir)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    ca = x509.load_pem_x509_certificate((tls_dir / 'authelia.crt').read_bytes())
    try:
        have = x509.load_pem_x509_certificate((tls_dir / 'smtp.crt').read_bytes())
        ca.public_key().verify(have.signature, have.tbs_certificate_bytes, ec.ECDSA(have.signature_hash_algorithm))
        if (tls_dir / 'smtp.key').exists() and have.issuer == ca.subject and have.not_valid_after_utc - now > datetime.timedelta(days=SMTP_RENEW_DAYS):
            return False
    except (OSError, ValueError, InvalidSignature, TypeError):
        pass
    ca_key = serialization.load_pem_private_key(keyfiles.read_private(tls_dir / 'authelia.key', 65536), None)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SMTP_NAME)])).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=SMTP_DAYS))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(SMTP_NAME)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    _private(tls_dir / 'smtp.key', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    _private(tls_dir / 'smtp.crt', cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return True


def write(where, domain: str, port: int, groups, display_name: str = '', storage: str = 'sqlite', pg: dict | None = None,
          tls_dir=None, pg_password: str | None = None, extra=(), tailnet: str = '') -> dict:
    """configuration.yml (again), and what is missing: the secrets, an empty users file and the internal certificate. Returns what was
    made, and the web UI's address on each sign-in name (urls; url is the first)."""
    where = Path(where)
    cfg = config(domain, port, groups, display_name, storage, pg, extra=extra, tailnet=tailnet,      # checked before anything is written
                 codes=codes_from_env())
    names = sites(domain, port, extra, tailnet)
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(where, 0o700)
    (where / 'secrets').mkdir(mode=0o700, exist_ok=True)
    made = []
    for name in SECRETS:
        if not (where / 'secrets' / name).exists():
            _private(where / 'secrets' / name, secrets.token_hex(32).encode())
            made.append(f'secrets/{name}')
    if storage == 'postgres':
        if not pg_password:
            raise AutheliaError('PostgreSQL storage needs the database password (PGPASSWORD, as the server has it)')
        _private(where / 'secrets' / 'postgres_password', pg_password.encode())
    if not (where / 'users_database.yml').exists():
        empty_users(where)
        made.append('users_database.yml')
    if internal_certificate(tls_dir or tls_folder(where)):
        made.append('tls/authelia.crt')
    if smtp_certificate(tls_dir or tls_folder(where)):
        made.append('tls/smtp.crt')
    body = ('# Written by storageforge-index authelia init: change its settings there, not here.\n'
            + yaml.safe_dump(cfg, sort_keys=False))
    _private(where / 'configuration.yml', body.encode())
    tail = check_tailnet(tailnet) if (tailnet or '').strip() else ''
    _private(where / 'site.json', json.dumps({'domain': names[0][0], 'port': int(port), 'storage': storage,
                                              'extra': [n for n, _ in names[1:] if n != tail], 'tailnet': tail,
                                              **({'pg': pg} if storage == 'postgres' and pg else {})}).encode())
    urls = [public_url(n, p) for n, p in names]
    return {'made': made, 'url': urls[0], 'urls': urls}


def postgres_password(where, server_password: str | None) -> str:
    """The password of the sign-in service's own PostgreSQL login, made once and kept in secrets/postgres_password. One that is this
    server's own password (what init wrote there before the sign-in service had a login of its own) is replaced by a new one."""
    path = Path(where) / 'secrets' / 'postgres_password'
    try:
        have = path.read_text().strip()
    except OSError:
        have = ''
    if have and have != (server_password or ''):
        return have
    return secrets.token_hex(32)


def empty_users(where) -> None:
    _private(Path(where) / 'users_database.yml', b'users: {}\n')


def site(where) -> dict:
    """What init was given: {domain, port, storage, extra, tailnet}, or {} before init."""
    try:
        return json.loads((Path(where) / 'site.json').read_text())
    except (OSError, ValueError):
        return {}


def rewrite(where, groups, display_name: str = '') -> bool:
    """configuration.yml again with init's own domain and storage, after the group mapping or the display name changed. False before init."""
    s = site(where)
    if not s or not (Path(where) / 'configuration.yml').exists():
        return False
    cfg = config(s['domain'], s['port'], groups, display_name, s.get('storage', 'sqlite'), s.get('pg'), extra=s.get('extra') or (),
                 tailnet=s.get('tailnet') or '', codes=codes_from_env())
    _private(Path(where) / 'configuration.yml', ('# Written by storageforge-index authelia init: change its settings there, not here.\n'
                                                 + yaml.safe_dump(cfg, sort_keys=False)).encode())
    return True


# ── the portal's logo and icon (white label) ────────────────────────
PNG_MAGIC, ICO_MAGIC = b'\x89PNG\r\n\x1a\n', b'\x00\x00\x01\x00'


def transparent_png(size: int = 1) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
    raw = b''.join(b'\x00' + b'\x00\x00\x00\x00' * size for _ in range(size))
    return PNG_MAGIC + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')


def ico_of_png(png: bytes) -> bytes:
    """An ICO holding the PNG as it is (Vista's PNG-in-ICO): Authelia serves favicon.ico."""
    w, h = struct.unpack('>II', png[16:24])
    return ICO_MAGIC + struct.pack('<H', 1) + struct.pack('<BBBBHHII', w % 256, h % 256, 0, 0, 1, 32, len(png), 22) + png


def write_assets(where, conn) -> dict:
    """logo.png and favicon.ico for the portal, from the branding settings (branding.py): the operator's PNGs, or transparent images when
    none is set or the image is an SVG (Authelia serves logo.png as a PNG, and an SVG cannot be one). Nothing names a product."""
    from . import branding
    b = branding.get(conn)
    logo, fav = b.get('logo') or {}, b.get('favicon') or {}
    out = {}
    png = base64.b64decode(logo['data']) if logo.get('type') == 'image/png' else b''
    ico = base64.b64decode(fav['data']) if fav.get('type') == 'image/png' else b''
    out['logo'] = 'operator' if png else ('transparent (an SVG logo cannot be the portal\'s PNG)' if logo else 'transparent')
    out['favicon'] = 'operator' if ico else 'transparent'
    assets = Path(where) / 'assets'
    assets.mkdir(mode=0o700, parents=True, exist_ok=True)
    _private(assets / 'logo.png', png or transparent_png(1))
    _private(assets / 'favicon.ico', ico_of_png(ico or transparent_png(16)))
    return out


# ── the users file ──────────────────────────────────────────────────
_USERS_LOCK = threading.RLock()
_held = threading.local()


def _not_set_up(where) -> AutheliaError:
    return AutheliaError(f'{Path(where) / "users_database.yml"} is not there: run storageforge-index authelia init first')


@contextlib.contextmanager
def lock(where):
    """Every read-modify-write of the users file happens under this: a lock for this process's threads and flock on a file beside the users
    file for other processes (the CLI, a second worker). Re-entrant, so a caller may hold it across several steps (check, then add)."""
    with _USERS_LOCK:
        depth = getattr(_held, 'depth', 0)
        if depth:
            _held.depth = depth + 1
            try:
                yield
            finally:
                _held.depth -= 1
            return
        try:
            fd = os.open(Path(where) / '.users_database.lock', os.O_RDWR | os.O_CREAT, 0o600)
        except FileNotFoundError:                # no folder yet: what _users says when the file is missing
            raise _not_set_up(where) from None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            _held.depth = 1
            try:
                yield
            finally:
                _held.depth = 0
        finally:
            os.close(fd)                         # closing releases the flock


def _users(where) -> dict:
    path = Path(where) / 'users_database.yml'
    try:
        data = yaml.safe_load(keyfiles.read_private(path, 4 * 1024 * 1024)) or {}
    except FileNotFoundError:
        raise _not_set_up(where) from None
    return data.get('users') or {}


def _save_users(where, users: dict) -> None:
    path = Path(where) / 'users_database.yml'
    tmp = path.with_name(f'.{path.name}.{os.urandom(4).hex()}')
    keyfiles.write_private(tmp, yaml.safe_dump({'users': users}, sort_keys=True).encode())
    os.replace(tmp, path)


def list_users(where) -> list[dict]:
    return [{'username': n, 'displayname': u.get('displayname', ''), 'email': u.get('email', ''), 'groups': list(u.get('groups') or []),
             'disabled': bool(u.get('disabled'))} for n, u in sorted(_users(where).items())]


def _check_groups(groups) -> list[str]:
    groups = list(dict.fromkeys(groups or []))
    if not groups or not all(isinstance(g, str) and GROUP.fullmatch(g) for g in groups):
        raise AutheliaError('give the user at least one group, such as the one an admin role maps to (storageforge-index authelia groups)')
    return groups


def add_user(where, username: str, password: str | None, groups, email: str = '', display_name: str = '', password_hash: str | None = None) -> None:
    password_hash = password_hash or hash_password(password)
    with lock(where):
        if not USER.fullmatch(username or ''):
            raise AutheliaError('a username is letters, digits and . _ - (at most 64), starting with a letter or digit')
        groups = _check_groups(groups)
        users = _users(where)
        if any(n.lower() == username.lower() for n in users):
            raise AutheliaError(f'there is a user {username} already')
        users[username] = {'disabled': False, 'displayname': display_name or username, 'email': email or f'{username}@localhost.invalid',
                           'groups': groups, 'password': password_hash}
        _save_users(where, users)


def _one(users: dict, username: str) -> str:
    for n in users:
        if n.lower() == (username or '').lower():
            return n
    raise AutheliaError(f'no user {username!r}')


def password_sha256(where, username: str) -> str | None:
    """The SHA-256 of a user's stored password hash, or None when there is no such user (to tell a hash this module made from a later one)."""
    for n, u in _users(where).items():
        if n.lower() == (username or '').lower():
            return hashlib.sha256(str(u.get('password') or '').encode()).hexdigest()
    return None


def set_password(where, username: str, password: str, expect_sha256: str | None = None) -> None:
    """expect_sha256: change the password only while the stored hash still has this SHA-256 (the account is the one that was meant)."""
    hashed = hash_password(password)                 # slow: not under the lock
    with lock(where):
        users = _users(where)
        name = _one(users, username)
        if expect_sha256 is not None and hashlib.sha256(str(users[name].get('password') or '').encode()).hexdigest() != expect_sha256:
            raise AutheliaError(f'{username} is not the account that was made for this link any more')
        users[name]['password'] = hashed
        _save_users(where, users)


def set_groups(where, username: str, groups) -> None:
    with lock(where):
        users = _users(where)
        users[_one(users, username)]['groups'] = _check_groups(groups)
        _save_users(where, users)


def set_disabled(where, username: str, disabled: bool) -> None:
    with lock(where):
        users = _users(where)
        users[_one(users, username)]['disabled'] = bool(disabled)
        _save_users(where, users)


def remove_user(where, username: str, expect_sha256: str | None = None) -> None:
    with lock(where):
        users = _users(where)
        name = _one(users, username)
        if expect_sha256 is not None and hashlib.sha256(str(users[name].get('password') or '').encode()).hexdigest() != expect_sha256:
            raise AutheliaError(f'{username} is not the account that was made for this link any more')
        users.pop(name)
        _save_users(where, users)


def mailed(where) -> str:
    """The notifier the written configuration has ('smtp', 'filesystem'), or '' before init."""
    try:
        cfg = yaml.safe_load((Path(where) / 'configuration.yml').read_text()) or {}
    except (OSError, yaml.YAMLError):
        return ''
    return ','.join(sorted((cfg.get('notifier') or {}).keys()))


def codes(where, lines: int = 40) -> str:
    """The end of notification.txt: the one-time codes that confirm a person's identity when they register a second factor."""
    path = Path(where) / 'notification.txt'
    if not path.exists():
        return ''
    return '\n'.join(path.read_text(errors='replace').splitlines()[-lines:])


# ── the accounts the web UI had ─────────────────────────────────────
def migrate(where, conn, groups_of_role, dry_run: bool = False) -> dict:
    with lock(where):
        return _migrate(where, conn, groups_of_role, dry_run)


def _migrate(where, conn, groups_of_role, dry_run: bool) -> dict:
    """Every account in the users table into the users file: its name, its role as the group that maps to it, its password hash where
    Authelia reads that form as it is (argon2id, SHA-512 crypt), and otherwise a hash nothing matches until an admin sets a password.
    A disabled account stays disabled. An account already in the file is left as it is. Security keys cannot move: Authelia keeps its
    own registrations, and each person registers theirs again on the portal.
    groups_of_role: {role: group}. Returns {moved: [...], kept_hash: [...], needs_password: [...], skipped: [...], no_group: [...]}."""
    users = _users(where)
    have = {n.lower() for n in users}
    out = {'moved': [], 'kept_hash': [], 'needs_password': [], 'skipped': [], 'no_group': [], 'security_keys': {}}
    rows = conn.all("SELECT username, password_hash, role, disabled_at FROM users WHERE username NOT LIKE '~%' ORDER BY lower(username)")
    keys = {r[0].lower(): r[1] for r in conn.all('SELECT lower(username), count(*) FROM security_webauthn GROUP BY lower(username)')} \
        if _has_table(conn, 'security_webauthn') else {}
    for username, pw_hash, role, disabled_at in rows:
        if username.lower() in have:
            out['skipped'].append(username)
            continue
        group = groups_of_role.get(role)
        if not group:
            out['no_group'].append({'username': username, 'role': role})
            continue
        carried = bool(pw_hash) and bool(CARRIED.fullmatch(pw_hash))
        users[username] = {'disabled': bool(disabled_at), 'displayname': username, 'email': f'{username}@localhost.invalid',
                           'groups': [group], 'password': pw_hash if carried else locked_hash()}
        have.add(username.lower())
        out['moved'].append(username)
        out['kept_hash' if carried else 'needs_password'].append(username)
        if keys.get(username.lower()):
            out['security_keys'][username] = keys[username.lower()]
    if not dry_run and out['moved']:
        _save_users(where, users)
    return out


def _has_table(conn, name: str) -> bool:
    try:
        conn.scalar(f'SELECT count(*) FROM {name}')
        return True
    except Exception:
        return False


# ── the portal's text, without a product's name ─────────────────────
# Authelia's portal puts its own name into its text through one placeholder, {{authelia}}: the footer ("Powered by {{authelia}}") and
# the tab titles ("Login - {{authelia}}"). It refuses translations of its own (asset_path/locales) that leave the placeholder out, so the
# proxy sends the portal's requests for its text (/authelia/locales/<language>/<namespace>.json) and its web app manifest here instead,
# and portal_text hands back Authelia's own text with the placeholder made the operator's name (or the address) and the footer empty.
PORTAL_NAMESPACES = ('consent', 'portal', 'settings')
LOCALE = re.compile(r'[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}')
PLACEHOLDER = '{{authelia}}'
FOOTER = 'Powered by {{authelia}}'
PORTAL_TEXT_SECONDS = 3600
_portal_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_NAME = re.compile(r'\bauthelia\b', re.I)


def white_label_text(data, name: str):
    """Authelia's translations with its name taken out: the footer is empty, the placeholder and the name itself are name."""
    if isinstance(data, dict):
        return {k: ('' if k == FOOTER else white_label_text(v, name)) for k, v in data.items()}
    if isinstance(data, str):
        return _NAME.sub(name, data.replace(PLACEHOLDER, name))
    return data


def portal_text(lang: str, namespace: str, name: str, send=None, cafile=None, base: str | None = None) -> dict | None:
    """Authelia's text for this language and namespace, white label (white_label_text). Asked of Authelia over the internal TLS hop at
    most once an hour each; None when the language or namespace is not one, or Authelia does not answer."""
    if namespace not in PORTAL_NAMESPACES or not LOCALE.fullmatch(lang or ''):
        return None
    key, now = (lang, namespace), time.time()
    hit = _portal_cache.get(key)
    if not hit or now - hit[0] > PORTAL_TEXT_SECONDS:
        base = (base or os.environ.get('STORAGEFORGE_AUTHELIA_URL') or f'https://authelia:{PORT}/authelia').rstrip('/')
        got = (send or (lambda *a: _send(*a, cafile=cafile)))('GET', f'{base}/locales/{lang}/{namespace}.json', {'Accept': 'application/json'}, None)
        if got[0] != 200 or not isinstance(got[1], dict):
            return white_label_text(hit[1], name) if hit else None
        if len(_portal_cache) > 400:
            _portal_cache.clear()
        hit = _portal_cache[key] = (now, got[1])
    return white_label_text(hit[1], name)


def portal_manifest(name: str) -> dict:
    """The portal's web app manifest (Authelia's own names the product)."""
    return {'short_name': name, 'name': name, 'icons': [{'src': 'favicon.ico', 'sizes': '64x64 32x32 24x24 16x16', 'type': 'image/x-icon'}],
            'start_url': '.', 'display': 'standalone', 'theme_color': '#000000', 'background_color': '#ffffff'}


# ── the fresh second factor ─────────────────────────────────────────
class Elevation:
    """Hands a second factor to Authelia's own API, with the person's Authelia session, and says whether Authelia took it.

    base is Authelia's address as the app reaches it (STORAGEFORGE_AUTHELIA_URL, https://authelia:9091/authelia by default), its
    certificate checked against cafile (the internal one) and nothing else; public is the web UI's own https://domain:port, which
    Authelia checks its session cookie against. send(method, url, headers, body) -> (status, answer[, Set-Cookie values]) is how it
    talks, so tests need no Authelia. set_cookies keeps the Set-Cookie of Authelia's cookie from the last call, for the browser."""

    def __init__(self, base: str | None = None, public: str = '', send=None, cafile=None):
        self.base = (base or os.environ.get('STORAGEFORGE_AUTHELIA_URL') or f'https://authelia:{PORT}/authelia').rstrip('/')
        self.public = public.rstrip('/')
        self.send = send or (lambda *a: _send(*a, cafile=cafile))
        self.set_cookies: list[str] = []

    def _call(self, method: str, path: str, cookie: str, client: str, body) -> tuple[int, dict]:
        got = self.send(method, f'{self.base}{path}', self._headers(cookie, client), body)
        self.set_cookies = [c for c in (got[2] if len(got) > 2 else []) if c.split('=', 1)[0].strip() == COOKIE]
        return got[0], got[1] if isinstance(got[1], dict) else {}

    def _headers(self, cookie: str, client: str) -> dict:
        u = re.match(r'https://([^/]+)', self.public)
        return {'Cookie': f'{COOKIE}={cookie}', 'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': u[1] if u else '',
                'X-Forwarded-URI': '/authelia/', 'X-Forwarded-For': client, 'Origin': self.public,
                'Content-Type': 'application/json', 'Accept': 'application/json'}

    def user_info(self, cookie: str, client: str) -> dict | None:
        """What the sign-in service knows of the session's person ({method, has_totp, has_webauthn, has_duo, ...}), or None when it
        did not say. POST, as its portal does: that also makes the person's preferences row, without which Authelia 4.39 reads every
        account as having no second factor (LoadUserInfo selects from it) and so does not apply require_second_factor to it."""
        if not cookie:
            return None
        status, answer = self._call('POST', '/api/user/info', cookie, client, None)
        data = answer.get('data') if status == 200 and answer.get('status') == 'OK' else None
        # all three kinds of factor said, as booleans, and whose it is: an answer of another shape (an upgrade that renamed a field)
        # is no answer, never "no factor"
        if not isinstance(data, dict) or not isinstance(data.get('display_name'), str) \
                or not all(isinstance(data.get(k), bool) for k in ('has_totp', 'has_webauthn', 'has_duo')):
            return None
        return data

    def logout(self, cookie: str, client: str) -> bool:
        """Ends the person's session at the sign-in service (its POST /api/logout, as its own sign-out page does): the idle sign-out's,
        made by the server, so it holds even when no page is open to go to the sign-out. True when the sign-in service said OK."""
        if not cookie:
            return False
        status, answer = self._call('POST', '/api/logout', cookie, client, {})
        return status == 200 and answer.get('status') == 'OK'

    def totp(self, cookie: str, code: str, client: str) -> bool:
        if not cookie or not re.fullmatch(r'\d{6,8}', str(code or '')):
            return False
        status, answer = self._call('POST', '/api/secondfactor/totp', cookie, client, {'token': str(code)})
        return status == 200 and answer.get('status') == 'OK'

    def webauthn_options(self, cookie: str, client: str) -> dict:
        if not cookie:
            raise AutheliaError('no sign-in session came with this request')
        status, answer = self._call('GET', '/api/secondfactor/webauthn', cookie, client, None)
        if status != 200 or answer.get('status') != 'OK':
            raise AutheliaError('the sign-in service gave no security key challenge: is a key registered for you there?')
        return answer.get('data') or {}

    def webauthn(self, cookie: str, credential: dict, client: str) -> bool:
        if not cookie or not isinstance(credential, dict):
            return False
        status, answer = self._call('POST', '/api/secondfactor/webauthn', cookie, client, {'response': credential})
        return status == 200 and answer.get('status') == 'OK'


def _send(method: str, url: str, headers: dict, body, cafile=None) -> tuple[int, dict, list[str]]:
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method, headers=headers)
    ctx = None
    if url.startswith('https:'):
        ctx = ssl.create_default_context(cafile=str(cafile)) if cafile else ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        with urllib.request.urlopen(req, timeout=ELEVATE_TIMEOUT, context=ctx) as resp:
            return resp.status, json.loads(resp.read(1024 * 1024) or b'{}'), resp.headers.get_all('Set-Cookie') or []
    except urllib.error.HTTPError as exc:
        cookies = exc.headers.get_all('Set-Cookie') or []
        try:
            return exc.code, json.loads(exc.read(65536) or b'{}'), cookies
        except ValueError:
            return exc.code, {}, cookies
    except (OSError, ValueError):
        return 0, {}, []
