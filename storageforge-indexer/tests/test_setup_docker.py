"""The confirmation code reaches the person's invite page, end to end (codecatch.py, routes_setup.py): the stack's proxy (built here),
the pinned Authelia and the app on a throwaway internal network, every object named setupwiz-… and removed by that name. An invite is
made from the shell, its password set through the link, the person signs in at the portal and asks to register an authenticator app;
Authelia mails its one-time code to the app over STARTTLS, and the invite page's code route has it within 10 seconds; the code confirms
the person, the app is registered, and a sign-in with the password and a TOTP code reaches /api/me, which spends the link. A container
that is not the sign-in service is refused by the receiver, and no code is in any container's log.

And a person's own code (/account/code): ben, signed in at the portal with his password alone, starts adding a second factor; his
one-factor session reads the code at /api/account/code through the proxy, cara's one-factor session does not get it, a browser with no
session is sent to the portal (401 for the API), and one factor reaches nothing else. Then ben, who has a factor now: (a) with his
password alone, the code Authelia mails him is held back from his page and Authelia refuses a factor added on one factor; (b) signed in
with his factor, he adds another with no code. No warm-up: the app finds the proxy, which started after it, at its first sign-in.

    STORAGEFORGE_TEST_SETUP_DOCKER=1 PYTHONPATH=$PWD:$PWD/tests python -m unittest test_setup_docker"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import datetime
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import authelia, identity

ROOT = Path(__file__).resolve().parent.parent
IMAGE = re.search(r'image: (docker\.io/authelia/authelia:[^\s]+)', (ROOT / 'docker-compose.yml').read_text())[1]
PY_IMAGE = 'python:3.13-slim'
PW = 'the person chose this one'

CLIENT = r"""
import base64, hashlib, hmac, json, os, ssl, struct, sys, time, urllib.error, urllib.request, http.cookiejar
BASE, TOKEN = os.environ['BASE'], os.environ['TOKEN']
ctx = ssl.create_default_context(cafile='/live/proxy.crt')
jar = http.cookiejar.CookieJar()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(jar), NoRedirect())


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={**({'Content-Type': 'application/json'} if data else {}), 'Origin': BASE, 'Accept': 'application/json'})
    try:
        r = op.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        r = e
    raw = r.read()
    try:
        return r.status, json.loads(raw)
    except ValueError:
        return r.status, raw[:200].decode(errors='replace')


def totp(secret, step):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)


out = {}
out['code_before'] = call('GET', f'/invite/{TOKEN}/code')
out['password'] = call('POST', f'/invite/{TOKEN}/password', {'password': os.environ['PW']})
out['status_factor'] = call('GET', f'/invite/{TOKEN}/status')
out['code_none_yet'] = call('GET', f'/invite/{TOKEN}/code')
out['first'] = call('POST', '/authelia/api/firstfactor', {'username': 'ana', 'password': os.environ['PW'], 'keepMeLoggedIn': False})
out['me_one_factor'] = call('GET', '/api/me')
out['elevation_start'] = call('POST', '/authelia/api/user/session/elevation')
started, code = time.time(), None
while time.time() - started < 10:
    status, body = call('GET', f'/invite/{TOKEN}/code')
    if status == 200 and body.get('code'):
        code = body['code']
        break
    time.sleep(0.5)
out['code_seconds'] = round(time.time() - started, 1)
out['code_shape'] = bool(code) and len(code) == 8 and code.isalnum() and code.upper() == code
out['code_again'] = call('GET', f'/invite/{TOKEN}/code')[1].get('code') == code if code else False
out['elevation'] = call('PUT', '/authelia/api/user/session/elevation', {'otc': code or 'NOTHING0'})
status, body = call('PUT', '/authelia/api/secondfactor/totp/register', {'algorithm': 'SHA1', 'length': 6, 'period': 30})
out['totp_start'] = status
secret = (body.get('data') or {}).get('base32_secret', '') if isinstance(body, dict) else ''
now = int(time.time()) // 30
out['totp_finish'] = call('POST', '/authelia/api/secondfactor/totp/register', {'token': totp(secret, now)}) if secret else None
out['second'] = call('POST', '/authelia/api/secondfactor/totp', {'token': totp(secret, now + 1)}) if secret else None
out['me'] = call('GET', '/api/me')
out['status_done'] = call('GET', f'/invite/{TOKEN}/status')
out['code_after'] = call('GET', f'/invite/{TOKEN}/code')
print(json.dumps({'out': out, 'code': code}))
"""

# a person's own code: ben and cara each signed in at the portal with one factor, ben adding his second
OWN_CLIENT = r"""
import base64, hashlib, hmac, http.client, json, os, ssl, struct, time, urllib.error, urllib.parse, urllib.request, http.cookiejar
BASE = os.environ['BASE']
ctx = ssl.create_default_context(cafile='/live/proxy.crt')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def browser():
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                       NoRedirect())


def call(op, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={**({'Content-Type': 'application/json'} if data else {}), 'Origin': BASE, 'Accept': 'application/json'})
    try:
        r = op.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        r = e
    raw = r.read()
    try:
        return r.status, json.loads(raw)
    except ValueError:
        return r.status, (r.headers.get('Location') or '') if r.status in (301, 302, 303) else raw[:4000].decode(errors='replace')


def raw(op, method, target):
    # the target as it stands: no browser or library sends a # or keeps the /../
    jar = next(h.cookiejar for h in op.handlers if hasattr(h, 'cookiejar'))
    at = urllib.parse.urlsplit(BASE)
    c = http.client.HTTPSConnection(at.hostname, at.port, context=ctx, timeout=20)
    c.putrequest(method, target)
    c.putheader('Cookie', '; '.join(f'{k.name}={k.value}' for k in jar))
    c.putheader('Origin', BASE)
    c.putheader('Content-Length', '0')
    c.endheaders()
    r = c.getresponse()
    return r.status, r.read()[:4000].decode(errors='replace')


def totp(secret, step):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)


anon, ben, cara = browser(), browser(), browser()
out = {}
out['anon_api'] = call(anon, 'GET', '/api/account/code')
out['anon_page'] = call(anon, 'GET', '/account/code')
out['ben_first'] = call(ben, 'POST', '/authelia/api/firstfactor', {'username': 'ben', 'password': os.environ['PW'], 'keepMeLoggedIn': False})
out['cara_first'] = call(cara, 'POST', '/authelia/api/firstfactor', {'username': 'cara', 'password': os.environ['PW'], 'keepMeLoggedIn': False})
out['ben_me_one_factor'] = call(ben, 'GET', '/api/me')
out['ben_hosts_one_factor'] = call(ben, 'GET', '/api/hosts')[0]
out['ben_ui_one_factor'] = call(ben, 'GET', '/')[0]
out['ben_hash'] = [raw(ben, m, t) for m, t in (('GET', '/api/me#/../../account/code'), ('GET', '/api/hosts#/../../api/account/code'),
                                             ('POST', '/api/me#/../../account/code'), ('GET', '/#/../account/code'))]
out['ben_dots'] = [raw(ben, 'GET', t) for t in ('/api/map/node/../../../account/code', '/api/map/node/%2e%2e/%2e%2e/%2e%2e/account/code')]
out['ben_page'] = call(ben, 'GET', '/account/code')
out['ben_page_asset'] = call(ben, 'GET', '/invite/assets/mycode.js')[0]
out['ben_none_yet'] = call(ben, 'GET', '/api/account/code')
out['elevation_start'] = call(ben, 'POST', '/authelia/api/user/session/elevation')
started, code = time.time(), None
while time.time() - started < 10:
    status, body = call(ben, 'GET', '/api/account/code')
    if status == 200 and body.get('code'):
        code = body['code']
        break
    time.sleep(0.5)
out['code_seconds'] = round(time.time() - started, 1)
out['code_shape'] = bool(code) and len(code) == 8 and code.isalnum() and code.upper() == code
out['cara_sees'] = call(cara, 'GET', '/api/account/code')
out['anon_sees'] = call(anon, 'GET', '/api/account/code')
out['elevation'] = call(ben, 'PUT', '/authelia/api/user/session/elevation', {'otc': code or 'NOTHING0'})
status, body = call(ben, 'PUT', '/authelia/api/secondfactor/totp/register', {'algorithm': 'SHA1', 'length': 6, 'period': 30})
out['totp_start'] = status
secret = (body.get('data') or {}).get('base32_secret', '') if isinstance(body, dict) else ''
now = int(time.time()) // 30
out['totp_finish'] = call(ben, 'POST', '/authelia/api/secondfactor/totp/register', {'token': totp(secret, now)}) if secret else None
out['second'] = call(ben, 'POST', '/authelia/api/secondfactor/totp', {'token': totp(secret, now + 1)}) if secret else None
out['ben_me'] = call(ben, 'GET', '/api/me')
out['ben_code_two_factors'] = call(ben, 'GET', '/api/account/code')[0]
used = {now, now + 1}


def fresh(secret):
    # a TOTP code of a step not used yet by this person (Authelia keeps one history of steps per user, whatever the secret), within
    # its skew of one step either side; when all three are used, the next step
    while True:
        cur = int(time.time()) // 30
        step = next((s for s in (cur, cur - 1, cur + 1) if s not in used), None)
        if step is not None:
            used.add(step)
            return totp(secret, step)
        time.sleep(31 - time.time() % 30)


def new_codes(op, seconds):
    seen, started = set(), time.time()
    while time.time() - started < seconds:
        status, body = call(op, 'GET', '/api/account/code')
        if status == 200 and isinstance(body, dict) and body.get('code'):
            seen.add(body['code'])
        time.sleep(0.5)
    return sorted(seen - {code})


# (a) ben has a second factor now: with his password alone he cannot elevate, and no code is mailed
again = browser()
out['a_first'] = call(again, 'POST', '/authelia/api/firstfactor', {'username': 'ben', 'password': os.environ['PW'], 'keepMeLoggedIn': False})
out['a_state'] = call(again, 'GET', '/authelia/api/user/session/elevation')
out['a_elevation_start'] = call(again, 'POST', '/authelia/api/user/session/elevation')
out['a_page'] = call(again, 'GET', '/api/account/code')
out['a_new_codes'] = new_codes(again, 6)
out['a_state_after'] = call(again, 'GET', '/authelia/api/user/session/elevation')
out['a_register'] = call(again, 'PUT', '/authelia/api/secondfactor/totp/register', {'algorithm': 'SHA1', 'length': 6, 'period': 30})
# (b) with his second factor he adds another without any code
out['b_second'] = call(again, 'POST', '/authelia/api/secondfactor/totp', {'token': fresh(secret)})
out['b_state'] = call(again, 'GET', '/authelia/api/user/session/elevation')
status, body = call(again, 'PUT', '/authelia/api/secondfactor/totp/register', {'algorithm': 'SHA1', 'length': 6, 'period': 30})
out['b_register_start'] = [status, body if status != 200 else 'secret given']
secret2 = (body.get('data') or {}).get('base32_secret', '') if isinstance(body, dict) else ''
out['b_register_finish'] = call(again, 'POST', '/authelia/api/secondfactor/totp/register', {'token': fresh(secret2)}) if secret2 else None
out['b_new_codes'] = new_codes(again, 3)
third = browser()
out['b_signin_first'] = call(third, 'POST', '/authelia/api/firstfactor', {'username': 'ben', 'password': os.environ['PW'], 'keepMeLoggedIn': False})
out['b_signin_second'] = call(third, 'POST', '/authelia/api/secondfactor/totp', {'token': fresh(secret2)}) if secret2 else None
print(json.dumps({'out': out, 'code': code}))
"""

# a container on the same network that is not the sign-in service: the receiver says no before anything else
STRANGER = r"""
import socket
s = socket.create_connection(('storageforge', 2525), timeout=10)
print(s.recv(200).decode(errors='replace').strip())
"""


def _docker_here() -> bool:
    if not shutil.which('docker'):
        return False
    return subprocess.run(['docker', 'image', 'inspect', IMAGE], capture_output=True, timeout=30).returncode == 0


def _site_packages() -> str:
    import waitress
    return str(Path(waitress.__file__).resolve().parent.parent)


@unittest.skipUnless(os.environ.get('STORAGEFORGE_TEST_SETUP_DOCKER') == '1' and _docker_here(),
                     'STORAGEFORGE_TEST_SETUP_DOCKER=1 and docker with the pinned Authelia image')
class CodeReachesTheInvitePage(unittest.TestCase):
    DOMAIN, PORT = 'sf.setup.test', 8443
    NAME = 'setupwiz-codes'
    PROXY_IMAGE = os.environ.get('STORAGEFORGE_TEST_SETUP_PROXY_IMAGE') or 'setupwiz-proxy:t6'

    def docker(self, *args, check=True, timeout=300):
        r = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)
        if check and r.returncode:
            self.fail(f'docker {" ".join(args[:3])}: {r.stdout}{r.stderr}')
        return r

    def setUp(self):
        n = f'{self.NAME}-{os.getpid()}'
        self.net, self.app, self.auth, self.proxy, self.stranger = n, f'{n}-app', f'{n}-authelia', f'{n}-proxy', f'{n}-stranger'
        self.made: list[tuple[str, str]] = []
        self.tmp = Path(tempfile.mkdtemp(prefix='setupwiz-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.remove)
        if self.docker('image', 'inspect', PY_IMAGE, check=False).returncode:
            self.skipTest(f'{PY_IMAGE} is not here')
        if self.docker('image', 'inspect', self.PROXY_IMAGE, check=False).returncode:
            self.made.append(('image', self.PROXY_IMAGE))          # built here, so removed here
            self.docker('build', '--target', 'proxy', '-t', self.PROXY_IMAGE, str(ROOT), timeout=1800)

    def remove(self):
        for kind, name in reversed(self.made):
            subprocess.run(['docker', *(['rm', '-f'] if kind == 'container' else [kind, 'rm']), name], capture_output=True, timeout=120)

    def run_container(self, name, *args):
        self.made.append(('container', name))
        self.docker('run', '-d', '--name', name, '--network', self.net, *args)

    def logs(self, name) -> str:
        r = self.docker('logs', name, check=False)
        return r.stdout + r.stderr

    def cli(self, *args, env=()):
        """storageforge-index in the app's container, as an admin at its shell."""
        return self.docker('exec', '-e', 'STORAGEFORGE_AUTHELIA_DIR=/auth', '-e', f'STORAGEFORGE_AUTH_DOMAIN={self.DOMAIN}',
                           '-e', f'STORAGEFORGE_HTTPS_PORT={self.PORT}', '-e', 'PYTHONPATH=/src:/sp', '-e', 'HOME=/data',
                           *[x for e in env for x in ('-e', e)], self.app,
                           'python', '-c', 'import sys; from storageforge_index.cli import main; sys.exit(main(sys.argv[1:]))',
                           '--db', 'sqlite:////data/idx.db', *args)

    def client(self, script: str, *env) -> tuple[dict, str | None, str]:
        """script run in the app's container (which resolves the sign-in name to the proxy): (its out, the code it caught, why)."""
        if time.time() % 30 > 18:                        # the client works out TOTP codes: far enough from a 30-second edge
            time.sleep(31 - time.time() % 30)
        r = self.docker('exec', '-e', f'BASE=https://{self.DOMAIN}:{self.PORT}', '-e', f'PW={PW}', *[x for e in env for x in ('-e', e)],
                        self.app, 'python', script, check=False, timeout=120)
        if r.returncode:
            self.fail(f'client: {r.stdout}{r.stderr}\nauthelia: {self.logs(self.auth)[-3000:]}\napp: {self.logs(self.app)[-3000:]}')
        got = json.loads(r.stdout.strip().splitlines()[-1])
        errors = '\n'.join([line[:400] for line in self.logs(self.auth).splitlines() if 'level=error' in line or 'level=warn' in line][-15:])
        why = (f'\n{json.dumps(got["out"], indent=1)}\nauthelia errors: {errors}\nauthelia: {self.logs(self.auth)[-3000:]}'
               f'\napp: {self.logs(self.app)[-2000:]}')
        return got['out'], got['code'], why

    def no_code_anywhere(self, code: str, data: Path):
        for name in (self.app, self.auth, self.proxy):
            self.assertNotIn(code, self.logs(name), name)
        for f in data.glob('idx.db*'):
            self.assertNotIn(code.encode(), f.read_bytes(), f.name)

    def stack(self, accounts) -> tuple[Path, Path, object]:
        """The proxy, the sign-in service and the app on a network of their own, as the compose stack runs them; accounts() is run at the
        app's shell before the sign-in service starts (it needs a user to start). (live folder, data folder, what accounts() gave)."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        uid = f'{os.getuid()}:{os.getgid()}'
        where, data, live = self.tmp / 'authelia', self.tmp / 'data', self.tmp / 'live'
        for d in (data, live):
            d.mkdir()
        for d in (self.tmp, data, live):
            d.chmod(0o755)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, self.DOMAIN)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(self.DOMAIN)]), False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
        (live / 'proxy.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (live / 'proxy.key').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (live / 'proxy.key').chmod(0o644)                # the proxy's uid 101 reads it; a throwaway key
        (live / 'client.py').write_text(CLIENT)
        (live / 'own_client.py').write_text(OWN_CLIENT)
        (live / 'stranger.py').write_text(STRANGER)
        proxy_secret = secrets.token_urlsafe(48)
        (live / 'proxy_auth').write_text(proxy_secret)
        (live / 'proxy_auth').chmod(0o600)
        (live / 'proxy_auth.conf').write_text(f'proxy_set_header X-SF-Proxy-Auth "{proxy_secret}";\n')
        (live / 'proxy_auth.conf').chmod(0o644)
        names = authelia.sites(self.DOMAIN, self.PORT)
        for fname, body in authelia.proxy_names(names).items():
            (live / fname).write_text(body)
            (live / fname).chmod(0o644)
        # the sign-in service's files as `authelia init` writes them in the compose stack: codes mailed to the app
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(where), 'STORAGEFORGE_CODECATCH': '1'}):
            os.environ.pop('STORAGEFORGE_AUTHELIA_TLS_DIR', None)
            authelia.write(where, self.DOMAIN, self.PORT, identity.DEFAULT_GROUPS)
        (where / 'assets').mkdir(mode=0o700)
        (where / 'assets' / 'logo.png').write_bytes(authelia.transparent_png(1))
        (where / 'assets' / 'favicon.ico').write_bytes(authelia.ico_of_png(authelia.transparent_png(16)))
        (where / 'tls').chmod(0o755)
        (where / 'tls' / 'authelia.crt').chmod(0o644)
        self.made.append(('network', self.net))
        self.docker('network', 'create', '--internal', self.net)
        cfg = ['-v', f'{where}:/config', '-v', f'{where / "tls"}:/tls:ro', *[x for k, v in authelia.env_for_container().items() for x in ('-e', f'{k}={v}')]]
        self.docker('run', '--rm', '--name', f'{self.auth}-migrate', '--network', 'none', '--user', uid, *cfg, IMAGE,
                    'authelia', 'storage', 'migrate', 'up', '--config', '/config/configuration.yml')
        app_env = ['-e', 'PYTHONPATH=/src:/sp', '-e', 'HOME=/data', '-e', 'STORAGEFORGE_DATA_DIR=/data',
                   '-e', 'STORAGEFORGE_PROXY_HOST=proxy', '-e', 'STORAGEFORGE_PROXY_HOPS=1', '-e', f'STORAGEFORGE_AUTH_DOMAIN={self.DOMAIN}',
                   '-e', f'STORAGEFORGE_HTTPS_PORT={self.PORT}', '-e', 'STORAGEFORGE_AUTHELIA_DIR=/auth', '-e', 'STORAGEFORGE_CODECATCH=1',
                   '-e', 'STORAGEFORGE_CODECATCH_SOCKET=/data/codes.sock',
                   '-e', 'STORAGEFORGE_SESSION_SECRET=' + 'l' * 48, '-e', 'STORAGEFORGE_AUTH_PROXY_SECRET_FILE=/live/proxy_auth']
        # the app first: the sign-in service checks its mail server as it starts, and does not start without it (as compose orders them)
        self.run_container(self.app, '--network-alias', 'storageforge', '--user', uid, '--read-only', '--tmpfs', '/tmp',
                           '-v', f'{ROOT}:/src:ro', '-v', f'{_site_packages()}:/sp:ro', '-v', f'{data}:/data', '-v', f'{where}:/auth',
                           '-v', f'{live}:/live:ro', *app_env, PY_IMAGE, 'python', '-c',
                           'import sys; from storageforge_index.cli import main; '
                           'main(["--db", "sqlite:////data/idx.db", "migrate"]); '
                           'sys.exit(main(["--db", "sqlite:////data/idx.db", "serve", "--listen", "0.0.0.0", "--port", "8080"]))')
        for _ in range(90):
            r = self.docker('exec', self.app, 'python', '-c', 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8080/healthz", timeout=2)', check=False)
            if r.returncode == 0:
                break
            time.sleep(1)
        else:
            self.fail('the app did not start: ' + self.logs(self.app)[-3000:])
        made = accounts()
        self.run_container(self.auth, '--network-alias', 'authelia', '--user', uid, '--read-only', '--tmpfs', '/tmp', *cfg, IMAGE,
                           'authelia', '--config', '/config/configuration.yml')
        self.run_container(self.proxy, '--network-alias', 'proxy', '--network-alias', self.DOMAIN, '--read-only', '--tmpfs', '/tmp:uid=101,gid=101',
                           '-v', f'{live / "proxy.crt"}:/run/secrets/tls_cert:ro', '-v', f'{live / "proxy.key"}:/run/secrets/tls_key:ro',
                           '-v', f'{live / "proxy_auth.conf"}:/run/secrets/proxy_auth.conf:ro',
                           '-v', f'{live / "signin_names.conf"}:/run/secrets/signin_names.conf:ro',
                           '-v', f'{live / "signin_tail.conf"}:/run/secrets/signin_tail.conf:ro',
                           '-v', f'{live / "signin_else.conf"}:/run/secrets/signin_else.conf:ro',
                           '-v', f'{where / "tls"}:/run/authelia-tls:ro', self.PROXY_IMAGE, '-c', '/etc/nginx/nginx.conf')
        for _ in range(30):
            if 'Startup complete' in self.logs(self.auth):
                break
            time.sleep(1)
        else:
            self.fail('the sign-in service did not start: ' + self.logs(self.auth)[-3000:])
        self.assertIn('codecatch: taking the sign-in service\'s confirmation codes on', self.logs(self.app))
        return live, data, made

    def test_the_code_reaches_the_invite_page_and_the_link_is_spent_at_the_sign_in(self):
        # the invite, from the shell in the app's container, as an admin would make one
        live, data, token = self.stack(lambda: re.search(r'/invite/([A-Za-z0-9_-]{43})', self.cli('setup', 'invite', 'ana', '--role', 'admin').stdout)[1])
        out, code, why = self.client('/live/client.py', f'TOKEN={token}')
        self.assertEqual(out['code_before'][0], 404, 'no code before the password is set through the link')
        self.assertEqual(out['password'][0], 200, why)
        self.assertEqual(out['status_factor'][1]['step'], 'factor')
        self.assertEqual(out['code_none_yet'], [200, {'code': None}])
        self.assertEqual(out['first'][0], 200, why)
        self.assertEqual(out['me_one_factor'][0], 401, 'one factor gets nobody into the web interface')
        self.assertEqual(out['elevation_start'][0], 200, why)
        self.assertTrue(code, 'the code reached the invite page' + why)
        self.assertLess(out['code_seconds'], 10)
        self.assertTrue(out['code_shape'])
        self.assertTrue(out['code_again'], 'a reload shows it again')
        self.assertEqual(out['elevation'][0], 200, 'the code confirmed the person' + why)
        self.assertEqual(out['totp_start'], 200, why)
        self.assertEqual(out['totp_finish'][0], 200, why)
        self.assertEqual(out['second'][0], 200, why)
        self.assertEqual((out['me'][0], out['me'][1].get('username'), out['me'][1].get('role')), (200, 'ana', 'admin'), why)
        self.assertEqual(out['status_done'], [200, {'step': 'done'}], 'signed in with two factors: the link is spent')
        self.assertEqual(out['code_after'][0], 404)
        # another container on the network: refused before anything is read
        self.made.append(('container', self.stranger))
        r = self.docker('run', '--rm', '--name', self.stranger, '--network', self.net, '-v', f'{live / "stranger.py"}:/s.py:ro',
                        PY_IMAGE, 'python', '/s.py', check=False)
        self.assertTrue(r.stdout.startswith('554'), r.stdout + r.stderr)
        self.assertIn('codecatch: refused a connection from', self.logs(self.app))
        # no code in any log, nor in the app's database
        self.no_code_anywhere(code, data)

    def test_a_person_with_one_factor_reads_their_own_code_and_nobody_elses(self):
        def accounts():
            for name in ('ben', 'cara'):
                self.cli('authelia', 'user', 'add', name, '--role', 'viewer', '--password-env', 'SF_PW', env=[f'SF_PW={PW}'])
        live, data, _ = self.stack(accounts)
        out, code, why = self.client('/live/own_client.py')
        # nobody signed in: the API says 401, the page sends the browser to the portal
        self.assertEqual(out['anon_api'][0], 401, why)
        self.assertEqual(out['anon_page'][0], 302, why)
        self.assertIn('/authelia/', out['anon_page'][1], why)
        self.assertEqual((out['ben_first'][0], out['cara_first'][0]), (200, 200), why)
        # one factor reaches the two own-code paths and nothing else
        self.assertEqual(out['ben_me_one_factor'][0], 401, 'one factor gets nobody into the web interface' + why)
        self.assertEqual(out['ben_hosts_one_factor'], 401, why)
        self.assertEqual(out['ben_ui_one_factor'], 302, why)
        # nor does a target the proxy, the sign-in service and the app would each read as another path
        self.assertEqual([s for s, _ in out['ben_hash']], [400] * 4, why)
        for status, body in out['ben_dots']:
            self.assertEqual(status, 200, why)
            self.assertIn('mycode.lede', body, 'the page the sign-in service judged, not a route the app read out of the dots' + why)
        self.assertEqual(out['ben_page'][0], 200, why)
        self.assertIn('mycode.lede', out['ben_page'][1], why)
        self.assertEqual(out['ben_page_asset'], 200, why)
        self.assertEqual(out['ben_none_yet'], [200, {'code': None}], why)
        # ben starts adding a second factor: his code reaches his one-factor session, and only his
        self.assertEqual(out['elevation_start'][0], 200, why)
        self.assertTrue(code, 'the code reached the person\'s own page' + why)
        self.assertLess(out['code_seconds'], 10)
        self.assertTrue(out['code_shape'])
        self.assertEqual(out['cara_sees'], [200, {'code': None}], 'another person\'s one-factor session never gets it' + why)
        self.assertEqual(out['anon_sees'][0], 401, why)
        self.assertEqual(out['elevation'][0], 200, 'the code confirmed ben' + why)
        self.assertEqual((out['totp_start'], out['totp_finish'][0], out['second'][0]), (200, 200, 200), why)
        self.assertEqual((out['ben_me'][0], out['ben_me'][1].get('username')), (200, 'ben'), why)
        self.assertEqual(out['ben_code_two_factors'], 200, why)
        # (a) ben has a second factor now. With his password alone: Authelia mails a code to whoever asks to elevate, one factor or not
        # (its POST checks nothing), but his page holds it back, and once the app has asked about him Authelia itself refuses a factor
        # added on one factor (require_second_factor)
        self.assertEqual(out['a_first'][0], 200, why)
        self.assertEqual(out['a_page'], [200, {'code': None, 'second_factor': True}], why)
        self.assertEqual(out['a_new_codes'], [], 'no code reached /api/account/code' + why)
        self.assertTrue(out['a_state_after'][1]['data']['require_second_factor'], why)
        self.assertEqual((out['a_register'][0], out['a_register'][1]['data']), (403, {'elevation': False, 'first_factor': False, 'second_factor': True}),
                         'no factor added on a password' + why)
        # (b) with his second factor he adds another, and no code is mailed
        self.assertEqual(out['b_second'][0], 200, why)
        self.assertEqual(out['b_register_start'][0], 200, why)
        self.assertEqual(out['b_register_finish'][0], 200, why)
        self.assertEqual(out['b_new_codes'], [], why)
        self.assertEqual(out['b_signin_second'][0], 200, 'the factor he added signs him in' + why)
        # audited once without the code; cara's one-factor visits signed nobody in
        import sqlite3
        db = sqlite3.connect(f'file:{data / "idx.db"}?mode=ro', uri=True)
        try:
            rows = db.execute("SELECT actor, action, outcome, detail_json FROM audit_log WHERE action IN ('codes.self_view', 'web.login') "
                              'ORDER BY audit_id').fetchall()
        finally:
            db.close()
        self.assertEqual([r[:3] for r in rows[:2]], [('web:ben', 'codes.self_view', 'ok'), ('web:ben', 'web.login', 'ok')], f'{rows}{why}')
        self.assertEqual(json.loads(rows[0][3]), {'username': 'ben'})
        # then each code held back from him, once he had a factor (his spent one, and the one (a) had mailed): once each, never the code
        self.assertTrue(rows[2:], f'{rows}{why}')
        for r in rows[2:]:
            self.assertEqual((r[:3], json.loads(r[3])), (('web:ben', 'codes.self_view', 'denied'), {'username': 'ben', 'why': 'has a second factor'}))
        self.no_code_anywhere(code, data)


if __name__ == '__main__':
    unittest.main()
