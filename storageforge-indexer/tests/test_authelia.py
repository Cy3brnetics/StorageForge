"""The sign-in service (the owner's decision of 2026-12-12: Authelia in place of the web UI's own sign-in; authelia.py, identity.py,
breakglass.py). What must hold: identity headers count only from the trusted proxy, and the proxy always sets them itself; every role
comes from a group, and a person in no mapped group gets nothing; whatever asked for the password again asks for a second factor the
sign-in service takes; `authelia init` writes a configuration that denies by default and asks two factors, with secrets only its owner
reads; `authelia migrate` moves the accounts, their passwords where the hash can move, and says who needs a new one; break-glass is a
Unix socket and nothing on a network; the portal shows the operator's logo and name and no product's. With docker and the pinned image
here, Authelia itself checks the configuration; STORAGEFORGE_TEST_LIVE_AUTH=1 also runs the stack's proxy, Authelia and the app together
on a throwaway network (it builds the proxy image), with three names to sign in by."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import contextlib
import datetime
import io
import json
import os
import re
import shutil
import socket
import stat
import struct
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

import dbfactory
import signin
from signin import CODE, COOKIE_VALUE, KEY_ID, confirm, sign_in
from storageforge_index import authelia, branding, breakglass, cli, codecatch, identity, permissions, server, users
from storageforge_index.db import Database

ROOT = Path(__file__).resolve().parent.parent
DOCKER = ROOT / 'docker'
PW = 'a long enough password'
PROXY_HEADER = {identity.SECRET_HEADER: signin.SECRET}      # what the proxy adds to every request
IMAGE = re.search(r'image: (docker\.io/authelia/authelia:[^\s]+)', (ROOT / 'docker-compose.yml').read_text())[1]


def png(w=2, h=2) -> bytes:
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', __import__('zlib').crc32(kind + data))
    raw = b''.join(b'\x00' + b'\xff\x00\x00\xff' * w for _ in range(h))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', __import__('zlib').compress(raw)) + chunk(b'IEND', b''))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfauth-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.where = self.tmp / 'authelia'
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(self.where), 'STORAGEFORGE_DATA_DIR': str(self.tmp)})
        env.start()
        self.addCleanup(env.stop)
        for k in ('STORAGEFORGE_AUTHELIA_TLS_DIR', 'STORAGEFORGE_AUTH_DOMAIN', 'STORAGEFORGE_BREAKGLASS_SOCKET'):
            os.environ.pop(k, None)
        self.db = Database(f'sqlite:///{self.tmp}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def cli(self, *args, stdin: str | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch('sys.stdin', io.StringIO(stdin or '')):
            code = cli.main(['--db', self.db.url, *args])
        return code, out.getvalue(), err.getvalue()

    def init(self, domain='sf.home.lan', port=8443):
        code, out, err = self.cli('authelia', 'init', '--domain', domain, '--port', str(port))
        self.assertEqual(code, 0, err)
        return out


# ── identity headers ────────────────────────────────────────────────
class Spoofing(Base):
    HEADERS = {'Remote-User': 'mallory', 'Remote-Groups': 'admins'}

    def test_identity_headers_from_anywhere_but_the_proxy_are_refused_on_every_kind_of_route(self):
        users.create(self.conn, 'mallory', PW, 'admin')
        c = self.web.test_client()
        for path in ('/api/me', '/api/hosts', '/', '/planner', '/app.js', '/healthz', '/api/jobs/report'):
            r = c.get(path, headers=self.HEADERS, environ_base={'REMOTE_ADDR': '192.0.2.5'})
            self.assertEqual(r.status_code, 403, path)
        r = c.post('/api/scan', json={'host': 'x'}, headers=self.HEADERS, environ_base={'REMOTE_ADDR': '192.0.2.5'})
        self.assertEqual(r.status_code, 403)
        self.assertIn('not the trusted proxy', r.get_json()['error'])
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'web.login'"), 0, 'nobody was signed in')

    def test_behind_a_named_proxy_only_the_proxy_is_believed_not_this_containers_loopback(self):
        """The tailscale sidecar shares the app's network namespace: with the proxy named, 127.0.0.1 is not trusted. The proxy's address
        is believed only with its secret, as in the compose stack."""
        with mock.patch.dict(os.environ):
            os.environ.pop(identity.TRUSTED_ENV)
            web = server.create_app(server.App(self.db), 's' * 48, proxy_hops=1, proxy_host='127.0.0.2')
        c = web.test_client()
        self.assertEqual(c.get('/api/me', headers={**self.HEADERS, **PROXY_HEADER}, environ_base={'REMOTE_ADDR': '127.0.0.1'}).status_code, 403)
        self.assertEqual(c.get('/api/me', headers={**self.HEADERS, **PROXY_HEADER}, environ_base={'REMOTE_ADDR': '127.0.0.2'}).status_code, 200)
        self.assertEqual(c.get('/api/me', headers=self.HEADERS, environ_base={'REMOTE_ADDR': '127.0.0.2'}).status_code, 403, 'not without the secret')

    def test_a_proxy_that_started_after_the_app_is_looked_up_again_before_its_first_sign_in_is_refused(self):
        """At the app's start the proxy's name resolves to nothing (compose starts the proxy once the app is healthy). The first
        request that says who is signed in, from the address the name now has, is not refused: the name is looked up again then. A
        stranger is still refused, and makes no lookup more often than every RECHECK_SECS. A proxy that moves is found again."""
        import ipaddress
        from storageforge_index import vault
        users.create(self.conn, 'mallory', PW, 'admin')
        answer, asked = set(), []

        def resolve(host, timeout=3.0):
            asked.append(host)
            return set(answer)
        with mock.patch.object(vault, 'resolve_ips', side_effect=resolve), mock.patch.dict(os.environ):
            os.environ.pop(identity.TRUSTED_ENV)
            web = server.create_app(server.App(self.db), 's' * 48, proxy_hops=1, proxy_host='proxy.test')
            proxy = web.wsgi_app
            while not isinstance(proxy, identity.NamedProxy):    # the middlewares around it: ProxyProof, then _FromProxy
                proxy = proxy.app
            c = web.test_client()

            def me(addr):
                return c.get('/api/me', headers={**self.HEADERS, **PROXY_HEADER}, environ_base={'REMOTE_ADDR': addr}).status_code
            self.assertEqual(asked, ['proxy.test'], 'one lookup at start, which found nothing')
            answer.add(ipaddress.ip_address('192.0.2.7'))
            self.assertEqual(me('192.0.2.7'), 200, 'the proxy, now that its name resolves: looked up again, then believed')
            self.assertEqual(len(asked), 2)
            self.assertEqual(me('192.0.2.8'), 403, 'a stranger is still refused')
            self.assertEqual(me('192.0.2.8'), 403)
            self.assertEqual(len(asked), 2, f'no lookup more often than every {identity.NamedProxy.RECHECK_SECS} s')
            proxy.checked_at -= identity.NamedProxy.RECHECK_SECS + 1
            self.assertEqual(me('192.0.2.8'), 403, 'looked up again, and still not the proxy')
            self.assertEqual(len(asked), 3)
            # the proxy is recreated with a new address
            answer.clear()
            answer.add(ipaddress.ip_address('192.0.2.9'))
            proxy.checked_at -= identity.NamedProxy.RECHECK_SECS + 1
            self.assertEqual(me('192.0.2.9'), 200)
            proxy.checked_at -= identity.NamedProxy.RECHECK_SECS + 1
            self.assertEqual(me('192.0.2.7'), 403, 'its old address is not the proxy any more')
            # a request that says nobody's name makes no lookup in the request
            before = len(asked)
            self.assertEqual(c.get('/api/me', environ_base={'REMOTE_ADDR': '192.0.2.10'}).status_code, 401)
            proxy.checked_at -= identity.NamedProxy.RECHECK_SECS + 1
            self.assertLessEqual(len(asked) - before, 1, 'at most the background refresh')

    def test_what_the_proxy_sends_is_checked_too(self):
        c = self.web.test_client()
        for headers in ({'Remote-User': 'a b', 'Remote-Groups': 'admins'}, {'Remote-User': '~breakglass', 'Remote-Groups': 'admins'},
                        {'Remote-User': 'ok', 'Remote-Groups': 'admins,<script>'}, {'Remote-Groups': 'admins'}):
            self.assertEqual(c.get('/api/me', headers=headers).status_code, 403, headers)
        self.assertEqual(c.get('/api/me').status_code, 401, 'no headers at all: not signed in')

    def test_a_set_of_trusted_addresses_is_checked_when_it_starts(self):
        self.assertIn('10.0.0.0/8', [str(n) for n in identity.Trusted('10.0.0.0/8 ::1').nets])
        with self.assertRaises(identity.IdentityError):
            identity.Trusted('proxy')                       # a name is never looked up inside a request
        with mock.patch.dict(os.environ):
            os.environ.pop(identity.TRUSTED_ENV)
            self.assertEqual(identity.default_trusted('proxy'), '')
            self.assertEqual(identity.default_trusted(''), '', 'nothing is trusted by default, loopback least of all')

    def test_the_proxy_sets_every_identity_header_itself_in_every_location_that_reaches_the_app(self):
        # with what both of its servers include (the routes past the sign-in) in its place, once
        # and the sign-in's locations, which both servers that sign people in include, once too
        text = (DOCKER / 'nginx-http.conf').read_text().replace('include nginx-shared.conf;', (DOCKER / 'nginx-shared.conf').read_text(), 1)
        text = text.replace('include nginx-signin.conf;', (DOCKER / 'nginx-signin.conf').read_text(), 1).replace('include nginx-signin.conf;', '')
        text = re.sub(r'#[^\n]*', '', text)
        locations = re.findall(r'location\s+([^{]+)\{(.*?)\n        \}', text, re.S)
        reaching = [(where.strip(), body) for where, body in locations if 'nginx-app-hop.conf' in body]
        self.assertGreaterEqual(len(reaching), 4)
        for where, body in reaching:
            for h in ('Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email'):
                self.assertRegex(body, rf'proxy_set_header {h} (""|\$authelia_\w+);', f'{where}: {h}')
            if '""' not in body:
                self.assertIn('auth_request /_authz;', body, where)
        open_ones = sorted(w for w, b in reaching if 'auth_request' not in b)
        self.assertEqual(open_ones, ['= /authelia/manifest.json', '= /ca', '^~ /invite/', '^~ /invite/assets/', '~ ^/(healthz|sfnet/directory\\.json)$',
                                     '~ ^/api/(jobs/report|jobs/state|scheduler/report|security/report|files-index/v1/(hosts|listing|search|duplicates|managed|refresh))$',
                                     '~ ^/authelia/locales/([A-Za-z0-9-]+)/(consent|portal|settings)\\.json$', '~ ^/ca\\.(crt|cer|mobileconfig)$'],
                         'only the bearer reports, the health check, the signed directory, the portal\'s text, the invite link\'s routes and '
                         'the web authority go past the sign-in')
        # the invite link's routes and the authority's downloads are limited per address; the token is in no error line
        limited = {w for w, b in reaching if 'limit_req zone=invite burst=5 nodelay;' in b}
        self.assertEqual(limited, {'= /ca', '^~ /invite/', '~ ^/ca\\.(crt|cer|mobileconfig)$'})
        self.assertIn('error_log /dev/stderr crit;', dict(reaching)['^~ /invite/'])
        self.assertIn('limit_req_zone $binary_remote_addr zone=invite:1m rate=10r/m;', text)
        # inside it, the link's code: asked for every few seconds, in a zone of its own, and the same as the rest of the location
        code = re.search(r'location ~ \^/invite/\[\^/\]\+/code\$ \{(.*?)\n            \}', dict(reaching)['^~ /invite/'], re.S)
        self.assertIsNotNone(code, 'the code location sits inside the invite location')
        self.assertIn('limit_req zone=invitecode burst=10 nodelay;', code[1])
        self.assertNotIn('zone=invite ', code[1])
        self.assertIn('error_log /dev/stderr crit;', code[1])
        self.assertIn('include nginx-app-hop.conf;', code[1])
        for h in ('Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email'):
            self.assertIn(f'proxy_set_header {h} "";', code[1])
        self.assertIn('limit_req_zone $binary_remote_addr zone=invitecode:1m rate=30r/m;', text)
        self.assertNotIn('Remote-', (DOCKER / 'nginx-app-hop.conf').read_text(), 'each location sets them itself')
        # and the proxy's secret: set on every request to the app by the hop every such location includes, whatever the client sent;
        # never passed to Authelia; set nowhere else
        hop = re.sub(r'#[^\n]*', '', (DOCKER / 'nginx-app-hop.conf').read_text())
        self.assertIn('include /run/secrets/proxy_auth.conf;', hop)
        for where, body in reaching:
            self.assertIn('include nginx-app-hop.conf;', body, where)
        auth_hop = re.sub(r'#[^\n]*', '', (DOCKER / 'nginx-authelia-hop.conf').read_text())
        self.assertIn('proxy_set_header X-SF-Proxy-Auth "";', auth_hop)
        to_authelia = [(w.strip(), b) for w, b in locations if 'https://authelia:9091' in b]
        self.assertEqual(len(to_authelia), 2)
        for where, body in to_authelia:
            self.assertIn('include nginx-authelia-hop.conf;', body, where)
        self.assertNotIn('X-SF-Proxy-Auth', text, 'only the include file and the Authelia hop name it')
        compose = yaml.safe_load((ROOT / 'docker-compose.yml').read_text())
        self.assertEqual(compose['services']['storageforge']['environment'][identity.SECRET_ENV], '/run/sf-secrets/proxy_auth')
        self.assertIn('sf-tls:/run/secrets:ro', compose['services']['proxy']['volumes'])
        holders = sorted(n for n, svc in compose['services'].items() if any(str(v).startswith(('sf-secrets:', 'sf-tls:')) for v in svc.get('volumes', [])))
        # and the tls-signer, which writes the certificate into sf-tls as nginx's own uid and has no network at all
        self.assertEqual(holders, ['admin', 'init-secrets', 'proxy', 'storageforge', 'tls-signer'], 'the secret is in no other container')
        self.assertEqual((compose['services']['tls-signer']['network_mode'], compose['services']['tls-signer']['user']), ('none', '101:101'))
        dockerfile = (ROOT / 'Dockerfile').read_text()
        self.assertIn("s#/run/secrets/proxy_auth.conf#/check/proxy_auth.conf#", dockerfile, 'nginx -t at build sees a throwaway secret')
        self.assertIn('cp app-hop.orig /ok/nginx-app-hop.conf', dockerfile, 'and the image gets the hop that reads the real one')
        self.assertIn('proxy_ssl_verify on;', (DOCKER / 'nginx-authelia-hop.conf').read_text())
        self.assertIn('TLSv1.3', (DOCKER / 'nginx-authelia-hop.conf').read_text())

    def test_the_break_glass_copy_believes_no_identity_header(self):
        bg = server.create_app(server.App(self.db), 'b' * 48, breakglass_mode=True)
        users.create(self.conn, 'mallory', PW, 'admin')
        self.assertEqual(bg.test_client().get('/api/me', headers=self.HEADERS).status_code, 403)


# ── the proxy's secret (the 0.6.12 loopback hole) ────────────────────
class ProxySecret(Base):
    """Identity headers are believed from a trusted peer that also carries the proxy's secret. In 0.6.12 a server with no proxy named
    believed them from loopback with nothing else, so any program on the machine could be an admin there."""
    HEADERS = {'Remote-User': 'mallory', 'Remote-Groups': 'admins'}

    def app(self, trusted: str | None = None, secret_file: str | None = None, **kw):
        with mock.patch.dict(os.environ):
            for k, v in ((identity.TRUSTED_ENV, trusted), (identity.SECRET_ENV, secret_file)):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            return server.create_app(server.App(self.db), 's' * 48, **kw)

    def secret_file(self, value: str | None = None, mode: int = 0o600) -> Path:
        path = self.tmp / f'proxy_auth-{secrets.token_hex(4)}'
        path.write_text(value if value is not None else secrets.token_urlsafe(48))
        path.chmod(mode)
        return path

    def test_forged_headers_from_loopback_are_refused_by_default_and_without_the_secret(self):
        users.create(self.conn, 'mallory', PW, 'admin')
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            fresh_install = self.app().test_client()           # what serve --listen 127.0.0.1 is now with nothing set
            r = fresh_install.get('/api/me', headers=self.HEADERS)
            self.assertEqual(r.status_code, 403)
            self.assertIn('trusts no proxy yet', r.get_json()['error'])
            for path in ('/api/me', '/api/hosts', '/', '/api/jobs/report'):
                r = self.web.test_client().get(path, headers=self.HEADERS)          # loopback trusted, with a secret: not sent
                self.assertEqual(r.status_code, 403, path)
                self.assertIn(f'no {identity.SECRET_HEADER}', r.get_json()['error'])
            r = self.web.test_client().get('/api/me', headers=self.HEADERS, environ_base={'REMOTE_ADDR': '::1'})
            self.assertEqual(r.status_code, 403, 'IPv6 loopback too')
        self.assertIn('refused: identity headers', err.getvalue(), 'logged, as any refused identity header is')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'web.login'"), 0, 'nobody was signed in')

    def test_the_wrong_secret_is_refused_and_never_written_anywhere(self):
        users.create(self.conn, 'mallory', PW, 'admin')
        wrong = 'w' * 64
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for value in (wrong, signin.SECRET[:-1], signin.SECRET + 'x', '', 'é' * 50):
                r = self.web.test_client().get('/api/me', headers={**self.HEADERS, identity.SECRET_HEADER: value})
                self.assertEqual(r.status_code, 403, value)
            self.assertIn(f'a wrong {identity.SECRET_HEADER}', self.web.test_client().get(
                '/api/me', headers={**self.HEADERS, identity.SECRET_HEADER: wrong}).get_json()['error'])
        self.assertNotIn(wrong, err.getvalue())
        self.assertNotIn(signin.SECRET, err.getvalue())

    def test_the_right_secret_from_a_trusted_peer_is_believed_and_from_anyone_else_is_not(self):
        users.create(self.conn, 'mallory', PW, 'admin')
        c = self.web.test_client()
        r = c.get('/api/me', headers={**self.HEADERS, **PROXY_HEADER})
        self.assertEqual((r.status_code, r.get_json()['username']), (200, 'mallory'))
        r = c.get('/api/me', headers={**self.HEADERS, **PROXY_HEADER}, environ_base={'REMOTE_ADDR': '192.0.2.5'})
        self.assertEqual(r.status_code, 403, 'the secret alone is not enough: it must come from the trusted proxy too')
        self.assertIn('not the trusted proxy', r.get_json()['error'])
        r = c.get('/api/me', headers=PROXY_HEADER)
        self.assertEqual(r.status_code, 401, 'the secret is no sign-in: without identity headers nobody is signed in')

    def test_the_secret_leaves_the_request_before_the_app_sees_it(self):
        seen = {}

        def inner(environ, start_response):
            seen.update(environ)
            start_response('200 OK', [])
            return [b'']
        trusted = identity.Trusted('127.0.0.1', secret=signin.SECRET.encode())
        proof = identity.ProxyProof(inner, trusted)
        for value, want in ((signin.SECRET, identity.OK), ('nope', identity.WRONG), (None, identity.MISSING)):
            seen.clear()
            environ = {'REMOTE_ADDR': '127.0.0.1', **({identity.SECRET_ENVIRON: value} if value is not None else {})}
            proof(environ, lambda *a: None)
            self.assertNotIn(identity.SECRET_ENVIRON, seen)
            self.assertEqual(seen[identity.PROOF], want)
            self.assertNotIn(signin.SECRET, repr(seen))
        seen.clear()
        identity.ProxyProof(inner, identity.Trusted('127.0.0.1'))({identity.SECRET_ENVIRON: 'from a client'}, lambda *a: None)
        self.assertNotIn(identity.SECRET_ENVIRON, seen, 'with no secret set, a client\'s header is dropped all the same')

    def test_the_secret_file_must_be_private_long_and_plain(self):
        good = self.secret_file()
        self.assertEqual(identity.read_secret(str(good)), good.read_bytes().strip())
        self.assertIsNotNone(identity.read_secret(str(self.secret_file(mode=0o400))))
        for path, why in ((self.secret_file(mode=0o640), 'mode 0640'), (self.secret_file(mode=0o604), 'mode 0604'),
                          (self.secret_file('short'), 'at least 32 random bytes'), (self.secret_file('a b' * 30), 'at least 32 random bytes'),
                          (self.secret_file('"$x;' * 20), 'at least 32 random bytes'), (self.tmp / 'missing', 'no such file'),
                          (self.tmp, 'is not a file')):
            with self.assertRaises(identity.IdentityError, msg=why) as caught:
                identity.read_secret(str(path))
            self.assertIn(why, str(caught.exception))
        self.assertIsNone(identity.read_secret(''))
        with self.assertRaises(identity.IdentityError):
            self.app('127.0.0.1', str(self.secret_file(mode=0o644)))             # create_app reads it too

    def test_startup_refuses_loopback_trust_without_the_secret(self):
        for spec in ('127.0.0.1', '::1', '127.0.0.0/8', '10.0.0.0/8 127.0.0.53', '0.0.0.0/0', '::/0'):
            with self.assertRaises(identity.IdentityError, msg=spec) as caught:
                identity.check_start(identity.Trusted(spec))
            self.assertIn('refusing to start', str(caught.exception))
            self.assertIn(identity.SECRET_ENV, str(caught.exception))
            self.assertIn('--listen unix:', str(caught.exception), 'and the Unix socket as the other way')
        with self.assertRaises(identity.IdentityError, msg='a proxy name that resolves to loopback'):
            identity.check_start(identity.Trusted(''), {'127.0.0.1'})
        secret = b's' * 64
        self.assertEqual(identity.check_start(identity.Trusted('127.0.0.1 ::1', secret=secret)), [])
        self.assertEqual(identity.check_start(identity.Trusted('', secret=secret), {'127.0.0.1'}), [])
        self.assertEqual(identity.check_start(identity.Trusted(''), via_socket=True), [])
        self.assertEqual(identity.check_start(identity.Trusted('', secret=secret), named=True), [],
                         'the stack: its proxy is named and resolves to nothing yet when the app starts, and that is no warning')
        warn = identity.check_start(identity.Trusted(''))
        self.assertEqual(len(warn), 1)
        self.assertIn('NOBODY CAN SIGN IN', warn[0])
        self.assertIn('401', warn[0])
        self.assertIn(identity.TRUSTED_ENV, warn[0])
        self.assertEqual(identity.check_start(identity.Trusted(''), signin=False), [], 'no sign-in set up: nothing to warn about')
        self.assertIn(identity.SECRET_ENV, identity.check_start(identity.Trusted('10.0.0.9'))[0], 'an address alone: a warning')

    def test_serve_refuses_to_start_with_loopback_trusted_and_no_secret(self):
        env = {k: v for k, v in os.environ.items() if k not in (identity.SECRET_ENV, 'STORAGEFORGE_PROXY_HOST', 'STORAGEFORGE_PROXY_HOPS')}
        env.update({identity.TRUSTED_ENV: '127.0.0.1 ::1', 'STORAGEFORGE_SESSION_SECRET': 'x' * 48, 'PYTHONPATH': str(ROOT)})
        r = subprocess.run([sys.executable, '-c', 'import sys; from storageforge_index.cli import main; sys.exit(main(sys.argv[1:]))', '--db', self.db.url, 'serve', '--listen', '127.0.0.1', '--port', '0'],
                           capture_output=True, text=True, timeout=60, env=env, cwd=str(self.tmp))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('refusing to start', r.stderr)
        self.assertIn(identity.SECRET_ENV, r.stderr)
        self.assertNotIn('listening on', r.stderr)
        env.update({identity.TRUSTED_ENV: '127.0.0.1', 'STORAGEFORGE_PROXY_HOST': 'localhost', 'STORAGEFORGE_PROXY_HOPS': '1'})
        env.pop(identity.TRUSTED_ENV)
        r = subprocess.run([sys.executable, '-c', 'import sys; from storageforge_index.cli import main; sys.exit(main(sys.argv[1:]))', '--db', self.db.url, 'serve', '--listen', '127.0.0.1', '--port', '0'],
                           capture_output=True, text=True, timeout=60, env=env, cwd=str(self.tmp))
        self.assertIn('refusing to start', r.stderr, 'STORAGEFORGE_PROXY_HOST=localhost is loopback as well')

    def test_a_named_proxy_at_a_loopback_address_is_not_the_proxy_without_the_secret(self):
        with mock.patch.dict(os.environ):
            os.environ.pop(identity.TRUSTED_ENV)
            os.environ.pop(identity.SECRET_ENV)
            web = server.create_app(server.App(self.db), 's' * 48, proxy_hops=1, proxy_host='127.0.0.1')
        users.create(self.conn, 'mallory', PW, 'admin')
        self.assertEqual(web.test_client().get('/api/me', headers=self.HEADERS).status_code, 403)

    def test_the_unix_socket_is_the_proxy_and_its_folder_must_be_closed(self):
        sock_dir = Path(tempfile.mkdtemp(prefix='sfweb-', dir='/tmp'))          # AF_UNIX paths are short
        self.addCleanup(shutil.rmtree, sock_dir, True)
        sock_dir.chmod(0o777)
        with self.assertRaises(SystemExit) as caught:
            server.prepare_socket(str(sock_dir / 'web.sock'))
        self.assertIn('closed to others', str(caught.exception))
        with self.assertRaises(SystemExit):
            server.prepare_socket('relative/web.sock')
        sock_dir.chmod(0o750)
        path = server.prepare_socket(str(sock_dir / 'web.sock'))
        from waitress import create_server
        users.create(self.conn, 'mallory', PW, 'admin')
        web = self.app()                                                       # nothing trusted, no secret: only the socket
        srv = create_server(server.on_socket(web), unix_socket=path, unix_socket_perms='660', threads=2)
        self.addCleanup(srv.close)
        threading.Thread(target=srv.run, daemon=True).start()
        self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), 0o660)
        status, me = _UnixHTTP(path).request('GET', '/api/me', headers=self.HEADERS)
        self.assertEqual((status, me['username']), (200, 'mallory'))
        self.assertEqual(identity.check_start(identity.Trusted(''), via_socket=True), [], 'and serve starts with it and no secret')
        self.assertEqual(web.test_client().get('/api/me', headers=self.HEADERS).status_code, 403, 'but not over TCP')


class StackSecret(unittest.TestCase):
    """docker/init-volumes.sh, the init-secrets service, run as written but on folders of a temporary directory, and with chown made a
    no-op (it runs as root in the stack; here it is not)."""

    def run_init(self, tmp: Path) -> subprocess.CompletedProcess:
        script = (DOCKER / 'init-volumes.sh').read_text()
        for old, new in (('/secrets/', f'{tmp}/secrets/'), ('SEED=/seed', f'SEED={tmp}/seed'), ('/app/data/', f'{tmp}/data/')):
            script = script.replace(old, new)
        script = script.replace('set -eu\n', 'set -eu\nchown() { :; }\n', 1)
        for d in tmp.glob('secrets/*'):               # root writes into its 0500 folders and over 0400 files; this test is not root
            d.chmod(0o700)
            for f in d.iterdir():
                f.chmod(0o700 if f.is_dir() else 0o600)
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True, timeout=60, cwd=str(tmp))

    def test_the_entrypoint_makes_the_secret_once_and_gives_nginx_the_line_that_sends_it(self):
        tmp = Path(tempfile.mkdtemp(prefix='sfinit-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        app, proxy = tmp / 'secrets' / 'app', tmp / 'secrets' / 'proxy'
        for d in (app, proxy, tmp / 'seed', tmp / 'data'):
            d.mkdir(parents=True)
        # an installation from before the secret: everything else already there, as the volumes of 0.6.12 hold it
        (app / 'vault_secret').write_text('v' * 64)
        (app / 'session_secret').write_text('s' * 64)
        (proxy / 'tls_cert').write_text('cert')
        (proxy / 'tls_key').write_text('key')
        (tmp / 'data' / 'index.db').write_text('')
        r = self.run_init(tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('proxy_auth created', r.stderr)
        made = (app / 'proxy_auth').read_bytes()
        self.assertTrue(identity.SECRET_SHAPE.fullmatch(made) and len(made) >= identity.SECRET_MIN, made)
        self.assertEqual(len(base64.b64decode(made)), 48, '48 random bytes')
        line = (proxy / 'proxy_auth.conf').read_text()
        self.assertEqual(line, f'proxy_set_header X-SF-Proxy-Auth "{made.decode()}";\n')
        self.assertEqual(stat.S_IMODE((app / 'proxy_auth').stat().st_mode), 0o400, 'its owner reads it, nobody else')
        # root's, read by nginx through its group (101): the tls-signer, which shares nginx's uid, cannot rewrite it
        self.assertEqual(stat.S_IMODE((proxy / 'proxy_auth.conf').stat().st_mode), 0o440)
        self.assertEqual(stat.S_IMODE(proxy.stat().st_mode), 0o1770)
        self.assertEqual(stat.S_IMODE(app.stat().st_mode), 0o500)
        self.assertEqual(identity.read_secret(str(app / 'proxy_auth')), made, 'the app takes what the entrypoint made')
        # the next deploy keeps it, and writes nginx's line again from it
        (proxy / 'proxy_auth.conf').chmod(0o600)
        (proxy / 'proxy_auth.conf').write_text('proxy_set_header X-SF-Proxy-Auth "stale";\n')
        r = self.run_init(tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('proxy_auth created', r.stderr)
        self.assertEqual((app / 'proxy_auth').read_bytes(), made)
        self.assertEqual((proxy / 'proxy_auth.conf').read_text(), line)


# ── groups give roles ───────────────────────────────────────────────
class Mapping(Base):
    def test_every_role_comes_from_its_group(self):
        users.save_role(self.conn, 'scanner', '', ['scans.view', 'hosts.view'], 'test', True)
        identity.set_mapping(self.conn, {**identity.DEFAULT_GROUPS, 'scanners': 'scanner'}, 'test')
        roles = {**{r: g for g, r in identity.DEFAULT_GROUPS.items()}, 'scanner': 'scanners'}
        self.assertEqual(set(roles), set(permissions.BUILTIN) | {'scanner'}, 'every built-in role, and a custom one')
        for role, group in roles.items():
            c = self.web.test_client()
            me = sign_in(c, f'u-{role}', groups=[group], fresh=False)
            self.assertEqual(me.status_code, 200, role)
            self.assertEqual(me.get_json()['role'], role)
            self.assertEqual(set(me.get_json()['permissions']), set(users.permissions_of(self.conn, role)), role)

    def test_several_groups_give_the_role_that_allows_most_and_none_gives_nothing(self):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'pat', groups=['viewers', 'operators', 'unrelated'], fresh=False).get_json()['role'], 'operator')
        for groups in (['unrelated'], []):
            r = sign_in(self.web.test_client(), 'nina', groups=groups, fresh=False)
            self.assertEqual(r.status_code, 403, groups)
            self.assertIn('no group', r.get_json()['error'])

    def test_several_groups_lose_no_right_when_one_role_holds_the_others_and_keep_a_fixed_order_when_none_does(self):
        """The reviewer's case: a custom role with more permissions than operator but without one of operator's. By count it won, and
        the person lost that one right; now operator comes first in the fixed order. And a custom role that holds all of viewer's
        and more wins over viewer, as it loses nothing."""
        op = sorted(users.permissions_of(self.conn, 'operator'))
        dropped = 'deploy.apply'
        self.assertIn(dropped, op)
        bigger = [p for p in sorted(permissions.ALL) if p != dropped][:len(op) + 3]
        self.assertGreater(len(bigger), len(op))
        self.assertNotIn(dropped, bigger)
        users.save_role(self.conn, 'bigger', '', bigger, 'test', True)
        viewer_plus = sorted(users.permissions_of(self.conn, 'viewer') | {'scans.run'})
        users.save_role(self.conn, 'viewer-plus', '', viewer_plus, 'test', True)
        identity.set_mapping(self.conn, {**identity.DEFAULT_GROUPS, 'big': 'bigger', 'vplus': 'viewer-plus'}, 'test')
        m = identity.mapping(self.conn)
        self.assertEqual(identity.role_for(self.conn, ['big', 'operators'], m), 'operator', 'a fixed order, not the count')
        self.assertEqual(identity.role_for(self.conn, ['operators', 'big'], m), 'operator', 'whatever order the groups come in')
        self.assertEqual(identity.role_for(self.conn, ['vplus', 'viewers'], m), 'viewer-plus', 'it holds all of viewer\'s: nothing lost')
        self.assertEqual(identity.role_for(self.conn, ['big', 'operators', 'admins'], m), 'admin')
        self.assertEqual(identity.role_for(self.conn, ['viewers', 'operators'], m), 'operator')
        r = sign_in(self.web.test_client(), 'quinn', groups=['big', 'operators'], fresh=False)
        self.assertEqual(r.get_json()['role'], 'operator')
        self.assertIn(dropped, r.get_json()['permissions'])

    def test_a_group_changed_at_the_sign_in_service_counts_at_the_next_request(self):
        c = self.web.test_client()
        sign_in(c, 'olga', groups=['operators'])
        self.assertEqual(c.post('/api/scan', json={'host': 'nas'}).status_code, 202)
        c.environ_base['HTTP_REMOTE_GROUPS'] = 'viewers'
        r = c.post('/api/scan', json={'host': 'nas'})
        self.assertEqual(r.status_code, 403)
        self.assertIn('viewer', r.get_json()['error'])
        self.assertEqual(users.role_of(self.conn, 'olga'), 'viewer')

    def test_the_mapping_keeps_an_admin_group_and_writes_the_services_access_rules_again(self):
        self.init()
        with self.assertRaises(identity.IdentityError):
            identity.set_mapping(self.conn, {'ops': 'operator'}, 'test')
        with self.assertRaises(identity.IdentityError):
            identity.set_mapping(self.conn, {'admins': 'admin', 'x': 'no-such-role'}, 'test')
        c = self.web.test_client()
        users.create(self.conn, 'root', PW, 'admin')
        sign_in(c, 'root')
        r = c.put('/api/roles/groups', json={'groups': {'it-admins': 'admin', 'helpdesk': 'viewer'}})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertTrue(r.get_json()['sign_in_config'])
        rules = yaml.safe_load((self.where / 'configuration.yml').read_text())['access_control']['rules']
        self.assertEqual([(r['policy'], r['subject']) for r in rules], [('one_factor', ['group:helpdesk', 'group:it-admins']),
                                                                        ('two_factor', ['group:helpdesk', 'group:it-admins'])])
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'role.groups'"), 1)


# ── one factor, for a person's own confirmation code ────────────────
class OwnCodeRule(Base):
    def test_one_factor_rule_covers_only_account_code(self):
        """The one rule that lets a single factor through: exactly the two own-code paths, on the sign-in names, for the groups the
        two-factor rule names. It comes first (Authelia takes the first rule that matches), so it must match nothing else."""
        groups = {'admins': 'admin', 'helpdesk': 'viewer'}
        cfg = authelia.config('sf.home.lan', 8443, groups, extra=['nas.example.org'], tailnet='forge.tail1234.ts.net')
        names = ['sf.home.lan', 'nas.example.org', 'forge.tail1234.ts.net']
        subject = ['group:admins', 'group:helpdesk']
        self.assertEqual(cfg['access_control'], {'default_policy': 'deny', 'rules': [
            {'domain': names, 'policy': 'one_factor', 'subject': subject, 'resources': ['^/account/code$', '^/api/account/code$']},
            {'domain': names, 'policy': 'two_factor', 'subject': subject}]})
        one = [re.compile(r) for r in cfg['access_control']['rules'][0]['resources']]
        for path in ('/account/code', '/api/account/code'):
            self.assertTrue(any(r.search(path) for r in one), path)
        for path in ('/', '/api/me', '/account/code/', '/account/codes', '/api/account/code/x', '/x/account/code', '/api/account/code?x=1',
                     '/api/account/code/../me', '/account/code%2F..%2Fapi%2Fme', '//account/code', '/ACCOUNT/CODE', '/invite/x/code'):
            self.assertFalse(any(r.search(path) for r in one), path)
        self.assertEqual(sorted(authelia.ONE_FACTOR_PATHS), ['/account/code', '/api/account/code'])

    def test_the_proxy_and_the_sign_in_service_read_one_path(self):
        """The sign-in service judges the raw target, with its dots resolved and a # kept; nginx ends the path at a #. So the proxy refuses
        a #, before it asks, and hands the two one-factor paths to the app by name instead of as the client wrote them."""
        text = re.sub(r'#[^\n"]*\n', '\n', (DOCKER / 'nginx-signin.conf').read_text())
        self.assertRegex(text, r'if \(\$request_uri ~ "#"\) \{\s*return 400;\s*\}')
        self.assertLess(text.index('if ($request_uri ~ "#")'), text.index('location '), 'for the whole server, not one location')
        for path in authelia.ONE_FACTOR_PATHS:
            block = text[text.index(f'location = {path} {{'):].split('\n        }', 1)[0]
            self.assertIn(f'set $app http://storageforge:8080{path}$is_args$args;', block)

    def test_an_account_that_has_a_second_factor_elevates_with_it_never_with_a_mailed_code(self):
        """Authelia 4.39 by default confirms anyone who adds a factor with a mailed code alone (require_second_factor: false): with
        /account/code that would let someone holding only a password add their own factor to an account that has one. So: an account
        with a second factor must use it (and is mailed no code), and once it has, adds another without a code. The code page then only
        ever serves an account with no factor yet, whose password is all there is."""
        for cfg in (authelia.config('sf.home.lan', 8443, {'admins': 'admin'}), authelia.config('sf.home.lan', 8443, {'admins': 'admin'}, own_code=False)):
            self.assertEqual(cfg['identity_validation'], {'elevated_session': {'require_second_factor': True, 'skip_second_factor': True}})
        self.init()
        written = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertEqual(written['identity_validation']['elevated_session'], {'require_second_factor': True, 'skip_second_factor': True})
        # the reset-password secret still comes from its file, through the environment, as before
        self.assertEqual(authelia.env_for_container()['AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE'], '/config/secrets/jwt')

    def test_the_web_ui_sign_in_cannot_be_remembered_and_sf_files_is_unchanged(self):
        s = authelia.config('sf.home.lan', 8443, {'admins': 'admin'})['session']
        self.assertEqual((s['expiration'], s['inactivity'], s['remember_me']), ('8h', '30m', -1))
        self.assertNotIn('remember_me', authelia.config('sf.home.lan', 8443, {'admins': 'admin'}, own_code=False)['session'])

    def test_the_written_configuration_has_both_rules(self):
        self.init()
        rules = yaml.safe_load((self.where / 'configuration.yml').read_text())['access_control']['rules']
        self.assertEqual([(r['policy'], r.get('resources')) for r in rules],
                         [('one_factor', ['^/account/code$', '^/api/account/code$']), ('two_factor', None)])

    def test_the_proxy_asks_the_sign_in_service_on_the_own_code_paths(self):
        text = re.sub(r'#[^\n]*', '', (DOCKER / 'nginx-signin.conf').read_text())
        for where, unsigned in (('= /api/account/code', 'error_page 401 = @signin_api;'), ('= /account/code', 'error_page 401 =302 $redirection_url;')):
            body = re.search(rf'location {re.escape(where)} \{{(.*?)\n        \}}', text, re.S)
            self.assertIsNotNone(body, where)
            self.assertIn('auth_request /_authz;', body[1], where)
            self.assertIn(unsigned, body[1], where)
            self.assertIn('limit_req zone=owncode', body[1], where)
        self.assertIn('zone=owncode:1m rate=30r/m', (DOCKER / 'nginx-http.conf').read_text())


# ── a second factor where the password was asked again ─────────────
class Reconfirm(Base):
    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        self.c = self.web.test_client()
        sign_in(self.c, 'root', fresh=False)

    def test_a_route_that_asked_for_the_password_asks_for_a_second_factor(self):
        import test_route_rules
        for method, rule in sorted(test_route_rules.FRESH_PASSWORD)[:12]:
            path = re.sub(r'<int:\w+>', '1', rule)
            path = re.sub(r'<any\(([^)]*)\):\w+>', lambda m: m[1].split(',')[0].strip(' "'), path)
            path = re.sub(r'<[^>]+>', 'x', path)
            r = self.c.open(path, method=method, json={})
            self.assertEqual((rule, r.status_code, r.get_json().get('reauth')), (rule, 403, True))
            self.assertIn('authenticator app', r.get_json()['error'])

    def test_only_what_the_sign_in_service_takes_confirms(self):
        self.assertEqual(self.c.post('/api/reauth', json={'password': PW}).status_code, 400, 'a password is not a second factor')
        self.assertEqual(confirm(self.c, '135790').status_code, 403)
        self.assertIsNone(self.c.get('/api/me').get_json()['confirmed_until'])
        r = confirm(self.c)
        self.assertEqual(r.status_code, 200)
        self.assertIn(f'{authelia.COOKIE}={COOKIE_VALUE}', r.headers.get('Set-Cookie', ''), 'the service\'s renewed cookie is handed back')
        self.assertIsNotNone(self.c.get('/api/me').get_json()['confirmed_until'])
        self.assertNotEqual(self.c.delete('/api/keys/nothing').get_json().get('reauth'), True)
        self.assertEqual([r[0] for r in self.conn.all("SELECT outcome FROM audit_log WHERE action = 'web.reauth' ORDER BY audit_id")], ['denied', 'ok'])

    def test_without_the_sign_in_services_cookie_nothing_confirms(self):
        self.c.delete_cookie(authelia.COOKIE)
        self.assertEqual(confirm(self.c).status_code, 403)

    def test_a_security_key_confirms_through_the_service(self):
        o = self.c.post('/api/reauth/webauthn')
        self.assertEqual(o.status_code, 200)
        self.assertEqual(o.get_json()['publicKey']['allowCredentials'][0]['id'], KEY_ID)
        self.assertEqual(self.c.post('/api/reauth', json={'method': 'webauthn', 'credential': {'id': 'another-key'}}).status_code, 403)
        self.assertEqual(self.c.post('/api/reauth', json={'method': 'webauthn', 'credential': {'id': KEY_ID}}).status_code, 200)

    def test_a_confirmation_is_the_persons_and_not_the_browsers(self):
        users.create(self.conn, 'eve', PW, 'admin')
        self.assertEqual(confirm(self.c).status_code, 200)
        self.c.environ_base['HTTP_REMOTE_USER'] = 'eve'           # another person through the same browser
        self.assertIsNone(self.c.get('/api/me').get_json()['confirmed_until'])
        self.assertEqual(self.c.delete('/api/keys/nothing').get_json().get('reauth'), True)

    def test_the_route_key_takes_a_second_factor_each_time(self):
        self.assertEqual(self.c.post('/api/routecode', json={}).status_code, 403)
        r = self.c.post('/api/routecode', json={'method': 'totp', 'code': CODE})
        self.assertEqual(r.status_code, 200)
        self.assertIn('route_key', r.get_json())

    def test_the_elevation_asks_the_services_second_factor_api_with_the_persons_cookie(self):
        seen = []

        def send(method, url, headers, body):
            seen.append((method, url, headers, body))
            return 200, {'status': 'OK'}, ['sf_auth=new; Path=/']
        el = authelia.Elevation(base='https://authelia:9091/authelia', public='https://sf.home.lan:8443', send=send)
        self.assertTrue(el.totp('cookie-value', '123456', '10.0.0.5'))
        method, url, headers, body = seen[0]
        self.assertEqual((method, url, body), ('POST', 'https://authelia:9091/authelia/api/secondfactor/totp', {'token': '123456'}))
        self.assertEqual(headers['Cookie'], 'sf_auth=cookie-value')
        self.assertEqual(headers['X-Forwarded-For'], '10.0.0.5')
        self.assertFalse(el.totp('', '123456', '10.0.0.5'), 'no session there: nothing is sent')
        self.assertEqual(len(seen), 1)


# ── the confirmation codes: mail to the app's receiver (codecatch.py) ─
class CodeMail(Base):
    SMTP = {'address': 'submission://storageforge:2525', 'sender': 'Sign-in <signin@localhost.invalid>',
            'tls': {'server_name': 'storageforge', 'minimum_version': 'TLS1.3'}, 'disable_html_emails': True}

    def test_authelia_config_uses_smtp_with_tls(self):
        cfg = authelia.config('sf.home.lan', 8443, ['admins'])
        self.assertEqual(cfg['notifier'], {'smtp': self.SMTP, 'disable_startup_check': True},
                         'a receiver that is down must not keep Authelia, and every sign-in, from starting')
        self.assertEqual(cfg['certificates_directory'], '/tls', 'where the internal certificate, the receiver\'s issuer, is')
        old = authelia.config('sf.home.lan', 8443, ['admins'], codes='file')
        self.assertEqual(old['notifier'], {'filesystem': {'filename': '/config/notification.txt'}})
        self.assertNotIn('certificates_directory', old)

    def test_init_points_the_codes_at_the_receiver_only_where_it_runs(self):
        self.init()
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertIn('filesystem', cfg['notifier'], 'without STORAGEFORGE_CODECATCH=1 nothing listens: Authelia would not start')
        with mock.patch.dict(os.environ, {'STORAGEFORGE_CODECATCH': '1'}):
            self.init()
            cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
            self.assertEqual(cfg['notifier'], {'smtp': self.SMTP, 'disable_startup_check': True})
            self.assertTrue(authelia.rewrite(self.where, ['admins']))
            self.assertEqual(yaml.safe_load((self.where / 'configuration.yml').read_text())['notifier'], {'smtp': self.SMTP, 'disable_startup_check': True})
            code, out, err = self.cli('authelia', 'codes')
            self.assertEqual(code, 1, 'no server here to ask')
            self.assertIn('invite link', err)
            tmp = Path(tempfile.mkdtemp(prefix='sfcodesock-'))
            self.addCleanup(shutil.rmtree, tmp, True)
            tmp.chmod(0o700)
            store = codecatch.CodeStore()
            local = codecatch.Local(tmp / 'codes.sock', store).start()
            self.addCleanup(local.stop)
            authelia.add_user(self.where, 'ana', PW, ['admins'], email='ana@example.org')
            store.put('ana@example.org', 'K7Q2M9XA', time.time())
            with mock.patch.dict(os.environ, {'STORAGEFORGE_CODECATCH_SOCKET': str(tmp / 'codes.sock')}):
                code, out, err = self.cli('authelia', 'codes')
            self.assertEqual(code, 0, err)
            self.assertRegex(out, r'^ana  K7Q2M9XA  \(\d+ s ago\)')
            row = self.conn.one("SELECT action, detail_json FROM audit_log WHERE action = 'codes.view'")
            self.assertEqual(json.loads(row['detail_json']), {'via': 'shell', 'usernames': ['ana']})

    def test_the_receivers_certificate_is_signed_by_the_internal_one(self):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID
        self.init()
        tls = authelia.tls_folder(self.where)
        ca = x509.load_pem_x509_certificate((tls / 'authelia.crt').read_bytes())
        leaf = x509.load_pem_x509_certificate((tls / 'smtp.crt').read_bytes())
        self.assertEqual(leaf.issuer, ca.subject)
        ca.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))
        self.assertEqual(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName),
                         ['storageforge'])
        self.assertFalse(leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual(list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value), [ExtendedKeyUsageOID.SERVER_AUTH])
        self.assertLessEqual((leaf.not_valid_after_utc - leaf.not_valid_before_utc).days, 398)
        self.assertEqual(stat.S_IMODE((tls / 'smtp.key').stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((tls / 'smtp.crt').stat().st_mode), 0o644)
        before = (tls / 'smtp.crt').read_bytes()
        self.init()
        self.assertEqual((tls / 'smtp.crt').read_bytes(), before, 'kept while it is good')
        for name in ('authelia.crt', 'authelia.key'):
            (tls / name).unlink()
        self.init()
        after = x509.load_pem_x509_certificate((tls / 'smtp.crt').read_bytes())
        self.assertEqual(after.issuer, x509.load_pem_x509_certificate((tls / 'authelia.crt').read_bytes()).subject)
        self.assertNotEqual((tls / 'smtp.crt').read_bytes(), before, 'a new internal certificate: a new one signed by it')

    def test_a_certificate_near_its_end_is_made_again(self):
        self.init()
        tls = authelia.tls_folder(self.where)
        before = (tls / 'smtp.crt').read_bytes()
        later = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=authelia.SMTP_DAYS - 29)
        self.assertTrue(authelia.smtp_certificate(tls, now=later))
        self.assertNotEqual((tls / 'smtp.crt').read_bytes(), before)


# ── init, users, groups ─────────────────────────────────────────────
class Init(Base):
    def test_init_writes_a_configuration_that_denies_by_default_with_secrets_only_its_owner_reads(self):
        out = self.init()
        self.assertIn('https://sf.home.lan:8443', out)
        self.assertIn('nobody can sign in yet', out)
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertEqual(cfg['access_control']['default_policy'], 'deny')
        self.assertEqual([r['policy'] for r in cfg['access_control']['rules']], ['one_factor', 'two_factor'])
        self.assertEqual(cfg['session']['cookies'][0]['domain'], 'sf.home.lan')
        self.assertEqual(cfg['session']['cookies'][0]['authelia_url'], 'https://sf.home.lan:8443/authelia')
        self.assertEqual(cfg['session']['name'], authelia.COOKIE)
        self.assertTrue(cfg['authentication_backend']['password_reset']['disable'])
        self.assertEqual(cfg['authentication_backend']['file']['password']['argon2']['variant'], 'argon2id')
        self.assertEqual(cfg['server']['asset_path'], '/config/assets/')
        self.assertIn('tls', cfg['server'])
        self.assertEqual(cfg['storage'], {'local': {'path': '/config/db.sqlite3'}})
        self.assertEqual(stat.S_IMODE(self.where.stat().st_mode), 0o700)
        for name in authelia.SECRETS:
            f = self.where / 'secrets' / name
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600, name)
            self.assertRegex(f.read_text(), r'^[0-9a-f]{64}$')
        for name in ('configuration.yml', 'users_database.yml', 'tls/authelia.key'):
            self.assertEqual(stat.S_IMODE((self.where / name).stat().st_mode), 0o600, name)
        self.assertEqual(stat.S_IMODE((self.where / 'tls' / 'authelia.crt').stat().st_mode), 0o644, 'the proxy checks it')
        kept = {n: (self.where / 'secrets' / n).read_text() for n in authelia.SECRETS}
        self.init(domain='forge.example.org', port=443)
        self.assertEqual({n: (self.where / 'secrets' / n).read_text() for n in authelia.SECRETS}, kept, 'init again keeps its secrets')
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertEqual(cfg['session']['cookies'][0]['default_redirection_url'], 'https://forge.example.org/')

    def test_a_name_the_cookie_cannot_be_set_for_is_refused(self):
        for bad in ('localhost', '192.168.1.10', 'nas', 'Bad_Name.lan'):
            code, _, err = self.cli('authelia', 'init', '--domain', bad)
            self.assertEqual(code, 2, bad)
        self.assertFalse((self.where / 'configuration.yml').exists())

    def test_users_are_added_with_the_group_of_their_role_and_an_argon2id_hash(self):
        self.init()
        code, out, err = self.cli('authelia', 'user', 'add', 'alice', '--role', 'admin', '--email', 'alice@example.org', '--password-stdin', stdin=PW + '\n')
        self.assertEqual(code, 0, err)
        code, _, err = self.cli('authelia', 'user', 'add', 'bob', '--role', 'viewer', '--password-stdin', stdin='short\n')
        self.assertEqual(code, 2, 'a password of fewer than 12 characters')
        self.assertEqual(self.cli('user', 'add', 'carl', '--role', 'operator', '--password-stdin', stdin=PW + '\n')[0], 0, 'the old command still works')
        got = {u['username']: u for u in authelia.list_users(self.where)}
        self.assertEqual((got['alice']['groups'], got['alice']['email']), (['admins'], 'alice@example.org'))
        self.assertEqual(got['carl']['groups'], ['operators'])
        stored = yaml.safe_load((self.where / 'users_database.yml').read_text())['users']
        self.assertTrue(stored['alice']['password'].startswith('$argon2id$v=19$m=65536,t=3,p=4$'))
        self.assertTrue(authelia.check_hash(PW, stored['alice']['password']))
        self.assertNotIn(PW, (self.where / 'users_database.yml').read_text())
        self.assertEqual(self.cli('authelia', 'user', 'passwd', 'alice', '--password-stdin', stdin='another long password\n')[0], 0)
        self.assertTrue(authelia.check_hash('another long password', yaml.safe_load((self.where / 'users_database.yml').read_text())['users']['alice']['password']))
        self.assertEqual(self.cli('authelia', 'user', 'groups', 'carl', '--role', 'viewer')[0], 0)
        self.assertEqual(self.cli('authelia', 'user', 'disable', 'carl')[0], 0)
        self.assertEqual({u['username']: (u['groups'], u['disabled']) for u in authelia.list_users(self.where)}['carl'], (['viewers'], True))
        self.assertEqual(self.cli('authelia', 'user', 'remove', 'carl')[0], 0)
        self.assertEqual([u['username'] for u in authelia.list_users(self.where)], ['alice'])
        self.assertEqual(self.cli('user', 'role', 'alice', 'viewer')[0], 2, 'a role comes from groups')
        self.assertGreaterEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'authelia.%'"), 5)

    def test_the_groups_command_shows_and_changes_the_mapping(self):
        self.init()
        code, out, _ = self.cli('authelia', 'groups', '--json')
        self.assertEqual(json.loads(out), identity.DEFAULT_GROUPS)
        self.assertEqual(self.cli('authelia', 'groups', '--set', 'ops=operator')[0], 2, 'no group would give admin')
        code, out, err = self.cli('authelia', 'groups', '--set', 'it=admin,ops=operator')
        self.assertEqual(code, 0, err)
        self.assertIn('restart it', out)
        self.assertEqual(identity.mapping(self.conn), {'it': 'admin', 'ops': 'operator'})
        self.assertEqual(self.cli('authelia', 'groups', '--reset')[0], 0)
        self.assertEqual(identity.mapping(self.conn), identity.DEFAULT_GROUPS)


# ── the accounts the web UI had ─────────────────────────────────────
class Migrate(Base):
    def setUp(self):
        super().setUp()
        self.init()
        users.create(self.conn, 'alice', PW, 'admin')                                  # Werkzeug scrypt: cannot move
        users.create(self.conn, 'bob', PW, 'viewer')
        self.conn.execute("UPDATE users SET password_hash = :h WHERE username = 'bob'", {'h': authelia.hash_password('bobs own password')})
        users.create(self.conn, 'carol', PW, 'operator')
        self.sha512 = '$6$rounds=5000$saltsalt$' + 'a' * 86
        self.conn.execute("UPDATE users SET password_hash = :h WHERE username = 'carol'", {'h': self.sha512})
        users.save_role(self.conn, 'auditor', '', ['audit.view'], 'test', True)
        users.create(self.conn, 'dave', PW, 'auditor')
        identity.set_mapping(self.conn, identity.DEFAULT_GROUPS, 'test')               # the harness gave auditor a group: take it away
        users.create(self.conn, 'erin', PW, 'search')
        users.set_disabled(self.conn, 'erin', True)
        self.conn.execute("INSERT INTO security_webauthn (username, credential_id, public_key, sign_count, name, created_at) "
                          "VALUES ('alice', 'cred', 'pk', 0, 'yubikey', 1)")

    def test_a_dry_run_writes_nothing(self):
        code, out, err = self.cli('authelia', 'migrate', '--dry-run', '--json')
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)['moved'], ['alice', 'bob', 'carol', 'erin'])
        self.assertEqual(authelia.list_users(self.where), [])

    def test_names_roles_and_the_hashes_that_can_move_move(self):
        code, out, err = self.cli('authelia', 'migrate')
        self.assertEqual(code, 0, err)
        self.assertIn('moved 4 account(s)', out)
        self.assertIn('could not carry over', out)
        self.assertIn('authelia user passwd NAME', out)
        self.assertIn('security keys cannot move', out)
        self.assertIn('dave (auditor)', out)
        stored = yaml.safe_load((self.where / 'users_database.yml').read_text())['users']
        self.assertEqual({n: u['groups'] for n, u in stored.items()}, {'alice': ['admins'], 'bob': ['viewers'], 'carol': ['operators'], 'erin': ['searchers']})
        self.assertTrue(authelia.check_hash('bobs own password', stored['bob']['password']), 'argon2id carries over')
        self.assertEqual(stored['carol']['password'], self.sha512, 'SHA-512 crypt carries over')
        self.assertFalse(authelia.check_hash(PW, stored['alice']['password']), 'scrypt cannot: a hash nothing matches until a new password')
        self.assertTrue(stored['alice']['password'].startswith('$argon2id$'))
        self.assertTrue(stored['erin']['disabled'])
        code, out, _ = self.cli('authelia', 'migrate', '--json')
        got = json.loads(out)
        self.assertEqual((got['moved'], sorted(got['skipped'])), ([], ['alice', 'bob', 'carol', 'erin']), 'a second run moves nothing again')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'authelia.migrate'"), 2)

    def test_the_report_names_whose_keys_must_be_registered_again(self):
        got = authelia.migrate(self.where, self.conn, identity.groups_of_role(self.conn), dry_run=True)
        self.assertEqual(got['security_keys'], {'alice': 1})
        self.assertEqual(sorted(got['needs_password']), ['alice', 'erin'])
        self.assertEqual(sorted(got['kept_hash']), ['bob', 'carol'])
        self.assertEqual(got['no_group'], [{'username': 'dave', 'role': 'auditor'}])


# ── break-glass ─────────────────────────────────────────────────────
class _UnixHTTP:
    """HTTP/1.1 over a Unix socket, one request per connection, as ssh -L hands a browser's requests to it."""

    def __init__(self, path):
        self.path, self.cookie = path, ''

    def request(self, method, target, body=None, headers=None):
        import http.client

        class Conn(http.client.HTTPConnection):
            def connect(inner):
                inner.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                inner.sock.settimeout(10)
                inner.sock.connect(str(self.path))
        c = Conn('localhost')
        h = {'Host': 'localhost:8442', **({'Cookie': self.cookie} if self.cookie else {}), **(headers or {})}
        data = None
        if body is not None:
            data, h['Content-Type'] = json.dumps(body).encode(), 'application/json'
        c.request(method, target, body=data, headers=h)
        r = c.getresponse()
        got = r.read()
        set_cookie = r.getheader('Set-Cookie')
        if set_cookie:
            self.cookie = set_cookie.split(';')[0]
        c.close()
        return r.status, (json.loads(got) if got[:1] in (b'{', b'[') else got)


class BreakGlass(Base):
    def test_the_web_ui_has_no_break_glass_route_and_no_password_sign_in(self):
        c = self.web.test_client()
        for path in ('/api/breakglass', '/api/login', '/api/enroll', '/api/me/password'):
            self.assertEqual(c.post(path, json={'code': 'x'}).status_code, 404, path)
        self.assertEqual(c.get('/login').status_code, 302)

    def test_codes_last_their_minutes_and_work_once(self):
        for bad in (0, 61):
            self.assertEqual(self.cli('breakglass', '--minutes', str(bad))[0], 2, bad)
        code, until = breakglass.make(self.conn, 1)
        self.assertNotIn(code, json.dumps(breakglass._live(self.conn)), 'only its hash is kept')
        self.assertIsNone(breakglass.redeem(self.conn, 'not a code'))
        self.assertEqual(breakglass.redeem(self.conn, code), until)
        self.assertIsNone(breakglass.redeem(self.conn, code), 'once')
        old, _ = breakglass.make(self.conn, 1)
        with mock.patch.object(breakglass.time, 'time', return_value=time.time() + 61):
            self.assertIsNone(breakglass.redeem(self.conn, old), 'and not after its time')
        u = breakglass.user(until)
        self.assertEqual((u.username, u.role, u.user_id), (breakglass.USERNAME, 'admin', 0))
        self.assertEqual(u.permissions, permissions.ALL)
        self.assertIsNone(self.conn.scalar("SELECT user_id FROM users WHERE username = :n", {'n': breakglass.USERNAME}),
                          'not an account: it counts toward no quorum of admins')

    def test_a_code_used_twice_at_the_same_moment_works_once(self):
        """redeem read the codes, then wrote them back without the one taken: two tries in between both found it. Now the write is a
        compare-and-swap. Many threads, each on its own connection, try the same code at once; exactly one gets a session."""
        for _ in range(5):
            code, _until = breakglass.make(self.conn, 5)
            start, got = threading.Barrier(8), []

            def take():
                c = self.db.connect()
                try:
                    start.wait()
                    got.append(breakglass.redeem(c, code))
                finally:
                    c.close()
            threads = [threading.Thread(target=take) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
            self.assertEqual(len([u for u in got if u]), 1, got)
            self.assertIsNone(breakglass.redeem(self.conn, code))

    def test_a_code_taken_while_another_is_made_still_works_once(self):
        code, _ = breakglass.make(self.conn, 5)
        real = self.conn.execute
        calls = []

        def racing(sql, params=None):
            if sql.startswith('UPDATE settings') and not calls:          # another code is made between the read and the swap
                calls.append(1)
                breakglass.make(self.conn, 5)
            return real(sql, params)
        with mock.patch.object(self.conn, 'execute', racing):
            self.assertIsNotNone(breakglass.redeem(self.conn, code), 'read again, then taken')
        self.assertIsNone(breakglass.redeem(self.conn, code))
        self.assertEqual(len(breakglass._live(self.conn)), 1, 'the code made in between is kept')

    def test_signing_out_ends_the_session_for_a_copy_of_its_cookie_too(self):
        bg = server.create_app(server.App(self.db), 'b' * 48, breakglass_mode=True)
        c = bg.test_client()
        code, _ = breakglass.make(self.conn, 30)
        self.assertEqual(c.post('/api/breakglass', json={'code': code}).status_code, 200)
        self.assertEqual(c.get('/api/me').status_code, 200)
        cookie = c.get_cookie(bg.config['SESSION_COOKIE_NAME'])
        copy = bg.test_client()
        copy.set_cookie(cookie.key, cookie.value)
        self.assertEqual(copy.get('/api/me').status_code, 200, 'the copy works while the session is open')
        self.assertEqual(c.post('/api/logout').status_code, 200)
        self.assertEqual(c.get('/api/me').status_code, 401)
        self.assertEqual(copy.get('/api/me').status_code, 401, 'and not after the sign-out, though its cookie still says until when')

    def test_it_is_served_on_a_socket_only_its_owner_opens_and_on_no_network(self):
        sock_dir = Path(tempfile.mkdtemp(prefix='sfbg-', dir='/tmp'))          # AF_UNIX paths are short
        self.addCleanup(shutil.rmtree, sock_dir, True)
        sock = sock_dir / 'breakglass.sock'
        srv = server.breakglass_listener(server.App(self.db), str(sock))
        self.addCleanup(srv.close)
        st = sock.stat()
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(st.st_uid, os.getuid())
        self.assertEqual(srv.socket.family, socket.AF_UNIX, 'no TCP listener')
        h = _UnixHTTP(sock)
        status, got = h.request('GET', '/api/me')
        self.assertEqual(status, 401)
        status, got = h.request('GET', '/api/me', headers={'Remote-User': 'root', 'Remote-Groups': 'admins'})
        self.assertEqual(status, 403, 'identity headers mean nothing here')
        status, page = h.request('GET', '/login')
        self.assertEqual(status, 200)
        self.assertIn(b'Break-glass sign-in', page)
        self.assertNotIn(b'storageforge', page.lower())
        self.assertEqual(h.request('POST', '/api/breakglass', {'code': 'guess'})[0], 403)
        code, out, err = self.cli('breakglass', '--minutes', '5')
        self.assertEqual(code, 0, err)
        one_time = re.search(r'^    (\S+)$', out, re.M)[1]
        self.assertIn('ssh -L 8442:', out)
        status, got = h.request('POST', '/api/breakglass', {'code': one_time})
        self.assertEqual((status, got['username']), (200, breakglass.USERNAME))
        status, me = h.request('GET', '/api/me')
        self.assertEqual((status, me['username'], me['breakglass'], me['role']), (200, breakglass.USERNAME, True, 'admin'))
        self.assertEqual(set(me['permissions']), set(permissions.ALL))
        status, got = h.request('DELETE', '/api/keys/nothing')
        self.assertFalse(isinstance(got, dict) and got.get('reauth'), 'its code was made by root on the machine minutes ago: no further confirmation')
        other = _UnixHTTP(sock)
        self.assertEqual(other.request('POST', '/api/breakglass', {'code': one_time})[0], 403, 'once')
        actions = [r[0] for r in self.conn.all("SELECT outcome FROM audit_log WHERE action = 'web.breakglass' ORDER BY audit_id")]
        self.assertEqual(actions, ['denied', 'ok', 'denied'])

    def test_no_network_path_reaches_it(self):
        compose = yaml.safe_load((ROOT / 'docker-compose.yml').read_text())
        mounting = sorted(n for n, s in compose['services'].items() if any(str(v).startswith('sf-breakglass:') for v in s.get('volumes', [])))
        self.assertEqual(mounting, ['init-secrets', 'storageforge'], 'only the app (and the one-shot that owns its folder) mounts it')
        app = compose['services']['storageforge']
        self.assertEqual(app['environment']['STORAGEFORGE_BREAKGLASS_SOCKET'], '/run/sf-breakglass/breakglass.sock')
        self.assertNotIn('ports', app)
        for f in DOCKER.glob('nginx*.conf'):
            self.assertNotIn('breakglass', f.read_text(), f.name)
        src = (ROOT / 'storageforge_index' / 'server.py').read_text()
        body = src[src.index('def breakglass_listener'):]
        self.assertIn('unix_socket=str(sock)', body)
        self.assertNotRegex(body.split('\ndef ')[0], r"\b(host|port|listen)\s*=")


# ── the portal: the operator's logo and name, no product's ─────────
class Portal(Base):
    def test_no_brand_means_transparent_images_and_the_address_as_the_name(self):
        self.init(domain='lab.example.org')
        self.assertEqual((self.where / 'assets' / 'logo.png').read_bytes(), authelia.transparent_png(1))
        self.assertEqual((self.where / 'assets' / 'favicon.ico').read_bytes()[:4], b'\x00\x00\x01\x00')
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertEqual((cfg['totp']['issuer'], cfg['webauthn']['display_name']), ('lab.example.org', 'lab.example.org'))
        self.assertNotIn('storageforge', json.dumps(cfg).lower())

    def test_the_operators_png_logo_name_and_icon_are_the_portals(self):
        users.create(self.conn, 'root', PW, 'admin')
        self.init()
        c = self.web.test_client()
        sign_in(c, 'root')
        logo, icon = png(3, 2), png(16, 16)
        r = c.put('/api/settings/branding', json={'name': 'Acme Lab', 'logo': {'type': 'image/png', 'data': base64.b64encode(logo).decode()},
                                                  'favicon': {'type': 'image/png', 'data': base64.b64encode(icon).decode()}})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual((self.where / 'assets' / 'logo.png').read_bytes(), base64.b64decode(branding.get(self.conn)['logo']['data']))
        ico = (self.where / 'assets' / 'favicon.ico').read_bytes()
        self.assertEqual(ico[:4], b'\x00\x00\x01\x00')
        self.assertIn(b'\x89PNG', ico)
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertEqual((cfg['totp']['issuer'], cfg['webauthn']['display_name']), ('Acme Lab', 'Acme Lab'))

    SAMPLE = {'Powered by {{authelia}}': 'Bereitgestellt von {{authelia}}', 'Login - {{authelia}}': 'Anmelden - {{authelia}}',
              'Sign in': 'Anmelden', 'nested': {'x': 'Authelia says hi'}}

    def test_the_portals_text_names_the_operator_and_no_product(self):
        got = authelia.white_label_text(self.SAMPLE, 'Acme Lab')
        self.assertEqual(got, {'Powered by {{authelia}}': '', 'Login - {{authelia}}': 'Anmelden - Acme Lab', 'Sign in': 'Anmelden',
                               'nested': {'x': 'Acme Lab says hi'}})
        authelia._portal_cache.clear()
        self.addCleanup(authelia._portal_cache.clear)
        asked = []

        def send(method, url, headers, body):
            asked.append(url)
            return 200, self.SAMPLE, []
        self.web.config['SF_AUTHELIA_SEND'] = send
        self.init(domain='lab.example.org')
        c = self.web.test_client()
        r = c.get('/sign-in/locales/de/portal.json')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(asked, ['https://authelia:9091/authelia/locales/de/portal.json'])
        values = json.dumps(list(r.get_json().values()))
        self.assertNotIn('authelia', values.lower())
        self.assertIn('Anmelden - lab.example.org', values, 'no name set: the address')
        c.get('/sign-in/locales/de/portal.json')
        self.assertEqual(len(asked), 1, 'asked once an hour')
        for bad in ('/sign-in/locales/de/other.json', '/sign-in/locales/..%2f..%2fetc/portal.json', '/sign-in/locales/x_y/portal.json'):
            self.assertEqual(c.get(bad).status_code, 404, bad)
        self.assertEqual(len(asked), 1)
        m = c.get('/sign-in/manifest.json')
        self.assertEqual((m.status_code, m.get_json()['name']), (200, 'lab.example.org'))
        self.assertNotIn('authelia', m.get_data(as_text=True).lower())
        self.web.config['SF_AUTHELIA_SEND'] = lambda *a: (0, {}, [])
        authelia._portal_cache.clear()
        self.assertEqual(c.get('/sign-in/locales/fr/portal.json').status_code, 404, 'Authelia not answering: nothing, not its own text')

    def test_an_svg_logo_leaves_the_portal_without_one(self):
        self.init()
        users.create(self.conn, 'root', PW, 'admin')
        c = self.web.test_client()
        sign_in(c, 'root')
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 4 4"><rect width="4" height="4"/></svg>'
        self.assertEqual(c.put('/api/settings/branding', json={'logo': {'type': 'image/svg+xml', 'data': base64.b64encode(svg).decode()}}).status_code, 200)
        self.assertEqual((self.where / 'assets' / 'logo.png').read_bytes(), authelia.transparent_png(1))
        self.assertIn('an SVG logo', self.cli('authelia', 'assets')[1])


# ── its own PostgreSQL login ────────────────────────────────────────
class PostgresPassword(Base):
    def test_the_sign_in_service_gets_a_password_of_its_own(self):
        (self.where / 'secrets').mkdir(parents=True)
        made = authelia.postgres_password(self.where, 'the-servers-password')
        self.assertEqual(len(made), 64)
        (self.where / 'secrets' / 'postgres_password').write_text('the-servers-password')
        self.assertNotEqual(authelia.postgres_password(self.where, 'the-servers-password'), 'the-servers-password',
                            'what init wrote there before, this server\'s own password, is replaced')
        (self.where / 'secrets' / 'postgres_password').write_text('its-own')
        self.assertEqual(authelia.postgres_password(self.where, 'the-servers-password'), 'its-own', 'and its own one is kept')


@unittest.skipUnless(dbfactory.PG, 'needs STORAGEFORGE_TEST_PG')
class PostgresLogin(unittest.TestCase):
    """With PostgreSQL, Authelia logged in as this server's role, the stack's superuser. Now it has a login of its own, which owns its
    database and nothing else. Each test uses names of its own on the shared server, and drops them."""

    def setUp(self):
        import psycopg
        self.psycopg = psycopg
        tag = secrets.token_hex(4)
        self.database, self.role = f'authelia_t{tag}', f'authelia_t{tag}'
        self.addCleanup(self.drop)

    def drop(self):
        with self.psycopg.connect(dbfactory.PG, autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS {self.database} WITH (FORCE)')
            c.execute(f'DROP TABLE IF EXISTS app_only_{self.role}')
            c.execute(f'DROP ROLE IF EXISTS {self.role}')

    def test_an_installation_from_before_is_moved_to_a_login_that_owns_its_database_and_nothing_else(self):
        from psycopg.conninfo import make_conninfo
        psycopg = self.psycopg
        with psycopg.connect(dbfactory.PG, autocommit=True) as c:          # as 0.6.12 left it: the server's role owns it all
            c.execute(f'CREATE DATABASE {self.database}')
            c.execute(f'CREATE TABLE app_only_{self.role} (x int)')
        with psycopg.connect(make_conninfo(dbfactory.PG, dbname=self.database), autocommit=True) as c:
            c.execute('CREATE TABLE totp_configurations (id serial PRIMARY KEY, secret bytea)')
        pw = secrets.token_hex(32)
        done = cli._authelia_database(dbfactory.PG, pw, self.database, self.role)
        self.assertTrue(any('made the PostgreSQL login' in d for d in done), done)
        self.assertTrue(any('gave the PostgreSQL database' in d for d in done), done)
        self.assertTrue(any('tables and sequences' in d for d in done), done)
        as_it = make_conninfo(dbfactory.PG, user=self.role, password=pw, dbname=self.database)
        with psycopg.connect(as_it, autocommit=True) as c:
            self.assertEqual(c.execute('SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user').fetchone(),
                             (False, False, False))
            c.execute('INSERT INTO totp_configurations (secret) VALUES (%s)', (b'x',))
            c.execute('ALTER TABLE totp_configurations ADD COLUMN y int')        # Authelia migrates its own tables
        with psycopg.connect(make_conninfo(dbfactory.PG, user=self.role, password=pw), autocommit=True) as c:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege, msg='the index is not its to read'):
                c.execute(f'SELECT * FROM app_only_{self.role}')
        # again, as at each start: nothing to do, and the password is not sent again
        self.assertEqual(cli._authelia_database(dbfactory.PG, pw, self.database, self.role), [])
        # a new password in its secrets is set
        pw2 = secrets.token_hex(32)
        self.assertTrue(any('set the password' in d for d in cli._authelia_database(dbfactory.PG, pw2, self.database, self.role)))
        psycopg.connect(make_conninfo(dbfactory.PG, user=self.role, password=pw2, dbname=self.database)).close()

    def test_init_writes_the_login_into_the_configuration(self):
        tmp = Path(tempfile.mkdtemp(prefix='sfauthpg-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        where = tmp / 'authelia'
        db = dbfactory.make(self, tmp / 'x.db')
        conn = db.connect()
        db.migrate(conn)
        conn.close()
        calls = []
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(where), 'PGPASSWORD': 'the-servers-password'}), \
                mock.patch.object(cli, '_authelia_database', lambda url, pw, *a: calls.append(pw) or []), \
                contextlib.redirect_stdout(io.StringIO()):
            os.environ.pop('STORAGEFORGE_AUTHELIA_TLS_DIR', None)
            self.assertEqual(cli.main(['--db', db.url, 'authelia', 'init', '--domain', 'sf.home.lan']), 0)
        cfg = yaml.safe_load((where / 'configuration.yml').read_text())
        self.assertEqual(cfg['storage']['postgres']['username'], 'authelia')
        stored = (where / 'secrets' / 'postgres_password').read_text()
        self.assertEqual(calls, [stored])
        self.assertNotEqual(stored, 'the-servers-password')
        self.assertEqual(stat.S_IMODE((where / 'secrets' / 'postgres_password').stat().st_mode), 0o600)


# ── Authelia itself ─────────────────────────────────────────────────
def _docker_image_here() -> bool:
    if not shutil.which('docker'):
        return False
    r = subprocess.run(['docker', 'image', 'inspect', IMAGE], capture_output=True, timeout=30)
    return r.returncode == 0


def _env(storage='sqlite'):
    out = []
    for k, v in authelia.env_for_container(storage).items():
        out += ['-e', f'{k}={v}']
    return out


@unittest.skipUnless(_docker_image_here(), f'needs docker and {IMAGE} here')
class AutheliaChecksTheConfiguration(Base):
    def test_validate_config_takes_what_init_writes(self):
        self.init()
        authelia.add_user(self.where, 'alice', PW, ['admins'])
        self.validate()

    def test_validate_config_takes_the_code_receiver(self):
        with mock.patch.dict(os.environ, {'STORAGEFORGE_CODECATCH': '1'}):
            self.init()
        self.assertIn('smtp', (self.where / 'configuration.yml').read_text())
        self.validate()

    def test_validate_the_separate_files_configuration(self):
        from storageforge_common import tls
        from storageforge_files import authn
        authn.write_config(self.where, 'files.example.net', 8480, authn.DEFAULT_GROUPS)
        authn.add_user(self.where, 'alice', PW, ['files-admins'])
        tls.make_self_signed(self.where / 'tls', ['files', 'authelia'], cert_name=tls.INTERNAL_CERT, key_name=tls.INTERNAL_KEY)
        self.validate()

    def validate(self):
        name = f'sf-auth-test-validate-{os.getpid()}'
        r = subprocess.run(['docker', 'run', '--rm', '--name', name, '--network', 'none', '--read-only', '--user', f'{os.getuid()}:{os.getgid()}',
                            '-v', f'{self.where}:/config:ro', '-v', f'{self.where / "tls"}:/tls:ro', *_env(), IMAGE,
                            'authelia', 'validate-config', '--config', '/config/configuration.yml'],
                           capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('Configuration parsed and loaded successfully without errors', r.stdout + r.stderr)


# ── the three together: the stack's proxy, Authelia and the app on a throwaway network ─
LIVE_CLIENT = r"""
import base64, hashlib, hmac, http.cookiejar, json, os, ssl, struct, sys, time, urllib.error, urllib.request
BASE = os.environ['BASE']
ALSO, TAIL, OTHER = os.environ['ALSO'], os.environ['TAIL'], os.environ['OTHER']
PORT = BASE.rsplit(':', 1)[1]
ctx = ssl.create_default_context(cafile='/live/proxy.crt')
# the tailscale container's own connection to the proxy checks no certificate (https+insecure://proxy:8444): the tailnet's is in front
loose = ssl.create_default_context()
loose.check_hostname = False
loose.verify_mode = ssl.CERT_NONE
out = {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def browser(context=ctx):
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar), NoRedirect()), jar


def call(op, method, path, body=None, headers=None, base=None, host=None, origin=None):
    # host: the Host the proxy is sent, when it is not the address connected to (tailscale serve passes the tailnet browser's on)
    base = base or BASE
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers={**({'Content-Type': 'application/json'} if data else {}),
                                                                                 'Origin': origin or base, **({'Host': host} if host else {}),
                                                                                 **(headers or {})})
    try:
        r = op.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        r = e
    raw = r.read()
    try:
        got = json.loads(raw)
    except ValueError:
        got = raw[:200].decode(errors='replace')
    return {'status': r.status, 'location': r.headers.get('Location', ''), 'body': got}


def totp(secret, step):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)


def sign_in(user, step, context=ctx, **where):
    op, jar = browser(context)
    a = call(op, 'POST', '/authelia/api/firstfactor', {'username': user, 'password': os.environ['PW'], 'keepMeLoggedIn': False}, **where)
    b = call(op, 'POST', '/authelia/api/secondfactor/totp', {'token': totp(os.environ['SECRET_' + user], step)}, **where)
    return op, jar, a['status'], b['status']


now = int(time.time()) // 30
anon, _ = browser()
out['portal_text'] = {f'{lang}/{ns}': call(anon, 'GET', f'/authelia/locales/{lang}/{ns}.json') for lang in ('en', 'de', 'fr')
                      for ns in ('portal', 'settings', 'consent')}
out['portal_manifest'] = call(anon, 'GET', '/authelia/manifest.json')
out['page'] = call(anon, 'GET', '/planner')
out['api'] = call(anon, 'GET', '/api/me')
out['spoof_anon'] = call(anon, 'GET', '/api/me', headers={'Remote-User': 'alice', 'Remote-Groups': 'admins'})
out['report'] = call(anon, 'POST', '/api/jobs/report', {'x': 1}, headers={'Remote-User': 'alice', 'Remote-Groups': 'admins'})
out['health'] = call(anon, 'GET', '/healthz')
op, jar, out['alice_first'], out['alice_second'] = sign_in('alice', now)
out['alice_me'] = call(op, 'GET', '/api/me')
out['alice_page'] = call(op, 'GET', '/planner')
out['alice_needs'] = call(op, 'DELETE', '/api/keys/nothing')
out['alice_same_code'] = call(op, 'POST', '/api/reauth', {'method': 'totp', 'code': totp(os.environ['SECRET_alice'], now)})
out['alice_wrong'] = call(op, 'POST', '/api/reauth', {'method': 'totp', 'code': '000000' if totp(os.environ['SECRET_alice'], now + 1) != '000000' else '111111'})
out['alice_fresh'] = call(op, 'POST', '/api/reauth', {'method': 'totp', 'code': totp(os.environ['SECRET_alice'], now + 1)})
out['alice_after'] = call(op, 'DELETE', '/api/keys/nothing')
op2, _, out['victor_first'], out['victor_second'] = sign_in('victor', now)
out['victor_me'] = call(op2, 'GET', '/api/me', headers={'Remote-User': 'alice', 'Remote-Groups': 'admins'})
out['victor_post'] = call(op2, 'POST', '/api/scan', {'host': 'nas'})
out['victor_own_secret'] = call(op2, 'GET', '/api/me', headers={'X-SF-Proxy-Auth': 'from-the-browser'})
out['spoof_secret'] = call(anon, 'GET', '/api/me', headers={'Remote-User': 'alice', 'Remote-Groups': 'admins', 'X-SF-Proxy-Auth': 'guess'})
direct = urllib.request.build_opener(NoRedirect())
try:
    r = direct.open(urllib.request.Request('http://127.0.0.1:8080/api/me', headers={'Remote-User': 'alice', 'Remote-Groups': 'admins'}), timeout=10)
    out['direct'] = r.status
except urllib.error.HTTPError as e:
    out['direct'] = e.code
try:
    r = direct.open(urllib.request.Request('http://127.0.0.1:8080/api/me', headers={'Remote-User': 'alice', 'Remote-Groups': 'admins',
                                                                                 'X-SF-Proxy-Auth': 'guess'}), timeout=10)
    out['direct_guess'] = r.status
except urllib.error.HTTPError as e:
    out['direct_guess'] = e.code

# ── more names than one: another LAN name on the published port, and the tailnet's through the sidecar's listener ──
also = {'base': f'https://{ALSO}:{PORT}'}
tail = {'base': f'https://{TAIL}:8444', 'host': TAIL, 'origin': f'https://{TAIL}'}       # as tailscale serve passes it on: the Host without a port
other = {'base': f'https://{OTHER}:{PORT}'}
anon_tail, _ = browser(loose)
out['also_page'] = call(anon, 'GET', '/planner', **also)
out['tail_page'] = call(anon_tail, 'GET', '/planner', **tail)
out['tail_api'] = call(anon_tail, 'GET', '/api/me', **tail)
# a name that is not a sign-in name, and an address: nothing that needs a sign-in, whatever identity the client claims
spoof = {'Remote-User': 'alice', 'Remote-Groups': 'admins'}
out['other_page'] = call(anon, 'GET', '/planner?x=1', headers=spoof, **other)
out['other_api'] = call(anon, 'GET', '/api/me', headers=spoof, **other)
out['other_portal'] = call(anon, 'GET', '/authelia/api/state', **other)
out['other_health'] = call(anon, 'GET', '/healthz', **other)
out['other_report'] = call(anon, 'POST', '/api/jobs/report', {'x': 1}, headers=spoof, **other)
out['other_on_tail_listener'] = call(anon_tail, 'GET', '/api/me', base=tail['base'], host=OTHER)
# the tailnet's name on the published port: not a sign-in name there (a name the tailnet has since given another machine must sign
# nobody in by this port), and the main names are not on the tailscale container's listener either
tail_on_lan = {'base': f'https://{TAIL}:{PORT}'}
out['tail_on_lan_api'] = call(anon_tail, 'GET', '/api/me', **tail_on_lan)
out['tail_on_lan_page'] = call(anon_tail, 'GET', '/planner', **tail_on_lan)
out['tail_on_lan_portal'] = call(anon_tail, 'GET', '/authelia/api/state', **tail_on_lan)
out['tail_on_lan_signin'] = call(anon_tail, 'POST', '/authelia/api/firstfactor', {'username': 'tess', 'password': os.environ['PW']}, **tail_on_lan)
out['main_on_tail_listener'] = call(anon_tail, 'GET', '/api/me', base=tail['base'], host=BASE.split('//')[1].split(':')[0])
out['wild_host'] = call(anon, 'GET', '/api/me', host='x.' + BASE.split('//')[1])
# alice's session at the main name is none at another name: her browser sends no cookie there
out['alice_at_also'] = call(op, 'GET', '/api/me', **also)
out['cookie_domains'] = sorted({c.domain for c in jar if c.name == 'sf_auth'})
out['redirect_evil'] = call(op, 'POST', '/authelia/api/checks/safe-redirection', {'uri': 'https://evil.example/'})
out['redirect_own'] = call(op, 'POST', '/authelia/api/checks/safe-redirection', {'uri': BASE + '/planner'})
out['redirect_other_name'] = call(op, 'POST', '/authelia/api/checks/safe-redirection', {'uri': also['base'] + '/planner'})
out['redirect_inside'] = call(op, 'POST', '/authelia/api/checks/safe-redirection', {'uri': 'https://' + BASE.split('//')[1].split(':')[0] + '.evil.example/'})
out['redirect_tailnet'] = call(op, 'POST', '/authelia/api/checks/safe-redirection', {'uri': 'https://other.' + TAIL.split('.', 1)[1] + '/'})
carry = lambda j: {'Cookie': 'sf_auth=' + [c.value for c in j if c.name == 'sf_auth'][0]}
# tess signs in at each of the other two, with the same account
op3, jar3, out['tess_also_first'], out['tess_also_second'] = sign_in('tess', now - 1, **also)
out['tess_also_me'] = call(op3, 'GET', '/api/me', **also)
out['tess_also_domains'] = sorted({c.domain for c in jar3 if c.name == 'sf_auth'})
op4, jar4, out['tess_tail_first'], out['tess_tail_second'] = sign_in('tess', now, context=loose, **tail)
out['tess_tail_me'] = call(op4, 'GET', '/api/me', **tail)
out['tess_tail_page'] = call(op4, 'GET', '/planner', **tail)
out['tess_tail_cookie_on_lan'] = call(anon_tail, 'GET', '/api/me', headers=carry(jar4), **tail_on_lan)
out['tess_tail_domains'] = sorted({c.domain for c in jar4 if c.name == 'sf_auth'})
out['tess_tail_cross'] = call(op4, 'POST', '/api/logout', {}, **{**tail, 'origin': BASE})
out['tess_tail_still'] = call(op4, 'GET', '/api/me', **tail)
out['tess_tail_fresh'] = call(op4, 'POST', '/api/reauth', {'method': 'totp', 'code': totp(os.environ['SECRET_tess'], now + 1)}, **tail)
# last, as the sign-in service ends a session whose cookie turns up at another name: a cookie carried over by hand is not taken there
out['alice_cookie_at_main'] = call(anon, 'GET', '/api/me', headers=carry(jar))
out['alice_cookie_at_also'] = call(anon, 'GET', '/api/me', headers=carry(jar), **also)
out['alice_cookie_after'] = call(anon, 'GET', '/api/me', headers=carry(jar))
out['tess_also_cookie_at_tail'] = call(anon_tail, 'GET', '/api/me', headers=carry(jar3), **tail)
out['tess_tail_cookie_at_main'] = call(anon, 'GET', '/api/me', headers=carry(jar4))
print(json.dumps(out))
"""


def _strings(data) -> list[str]:
    if isinstance(data, dict):
        return [s for v in data.values() for s in _strings(v)]
    return [data] if isinstance(data, str) else []


def _site_packages() -> str:
    import waitress
    return str(Path(waitress.__file__).resolve().parent.parent)


@unittest.skipUnless(os.environ.get('STORAGEFORGE_TEST_LIVE_AUTH') == '1' and _docker_image_here(),
                     'STORAGEFORGE_TEST_LIVE_AUTH=1 and docker with the pinned Authelia image')
class LiveStack(unittest.TestCase):
    """nginx (the stack's proxy image, built here: sf-auth-smoke-proxy:test), Authelia and the app on an internal network of their own.
    Every object is made by name and removed by that name at the end, the proxy image included."""
    DOMAIN, PORT = 'sf.live.test', 8443
    # more names than one (test_signin_names.py): another on the same port, the stack's name on a tailnet (through the listener the
    # tailscale container uses, with the Host it passes on), and a name the machine has that nobody signs in by
    ALSO, TAILNET, OTHER = 'nas.live.test', 'sf-live.tail1234.ts.net', 'other.live.test'
    # the names of what it makes, for a run that must be told apart from another's (STORAGEFORGE_TEST_LIVE_NAME, _PROXY_IMAGE)
    NAME = os.environ.get('STORAGEFORGE_TEST_LIVE_NAME') or 'sf-auth-live'
    PROXY_IMAGE = os.environ.get('STORAGEFORGE_TEST_LIVE_PROXY_IMAGE') or 'sf-auth-smoke-proxy:test'
    PY_IMAGE = 'python:3.13-slim'

    def docker(self, *args, check=True, timeout=300):
        r = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)
        if check and r.returncode:
            self.fail(f'docker {" ".join(args[:3])}: {r.stdout}{r.stderr}')
        return r

    def setUp(self):
        n = f'{self.NAME}-{os.getpid()}'
        self.net, self.app, self.auth, self.proxy = n, f'{n}-app', f'{n}-authelia', f'{n}-proxy'
        self.made: list[tuple[str, str]] = []
        self.tmp = Path(tempfile.mkdtemp(prefix='sfauthlive-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.remove)
        if self.docker('image', 'inspect', self.PY_IMAGE, check=False).returncode:
            self.skipTest(f'{self.PY_IMAGE} is not here')
        built = self.docker('image', 'inspect', self.PROXY_IMAGE, check=False).returncode == 0
        if not built:                                   # built here, so removed here; one that was here already stays
            self.made.append(('image', self.PROXY_IMAGE))
            self.docker('build', '--target', 'proxy', '-t', self.PROXY_IMAGE, str(ROOT), timeout=1800)

    def remove(self):
        for kind, name in reversed(self.made):
            subprocess.run(['docker', *(['rm', '-f'] if kind == 'container' else [kind, 'rm']), name], capture_output=True, timeout=120)
        print('\nremoved docker objects:', ', '.join(f'{k} {n}' for k, n in self.made))

    def run_container(self, name, *args):
        self.made.append(('container', name))
        self.docker('run', '-d', '--name', name, '--network', self.net, *args)

    def test_signed_out_redirect_signed_in_200_viewer_refused_and_a_fresh_code_to_confirm(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        import datetime
        uid = f'{os.getuid()}:{os.getgid()}'
        where, data, live = self.tmp / 'authelia', self.tmp / 'data', self.tmp / 'live'
        data.mkdir()
        live.mkdir()
        for d in (self.tmp, data, live):
            d.chmod(0o755)
        # the proxy's own certificate, for the name the client opens
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, self.DOMAIN)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in (self.DOMAIN, self.ALSO, self.OTHER)]), False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
        (live / 'proxy.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (live / 'proxy.key').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (live / 'proxy.key').chmod(0o644)               # the proxy's uid 101 reads it; a throwaway key
        (live / 'client.py').write_text(LIVE_CLIENT)
        # the proxy's secret, as init-secrets makes it: the app's copy, its own and private, and the line nginx includes
        proxy_secret = secrets.token_urlsafe(48)
        (live / 'proxy_auth').write_text(proxy_secret)
        (live / 'proxy_auth').chmod(0o600)
        (live / 'proxy_auth.conf').write_text(f'proxy_set_header X-SF-Proxy-Auth "{proxy_secret}";\n')
        (live / 'proxy_auth.conf').chmod(0o644)          # the proxy's uid 101 reads it; a throwaway secret
        # the proxy's names, as init-secrets writes them from the same settings the app and the sign-in service get
        names = authelia.sites(self.DOMAIN, self.PORT, self.ALSO, self.TAILNET)
        for fname, body in authelia.proxy_names(names, self.TAILNET).items():
            (live / fname).write_text(body)
            (live / fname).chmod(0o644)
        # the sign-in service's files, as `authelia init` and `authelia user add` write them
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(where)}):
            os.environ.pop('STORAGEFORGE_AUTHELIA_TLS_DIR', None)
            authelia.write(where, self.DOMAIN, self.PORT, identity.DEFAULT_GROUPS, extra=self.ALSO, tailnet=self.TAILNET)
            authelia.add_user(where, 'alice', PW, ['admins'])
            authelia.add_user(where, 'victor', PW, ['viewers'])
            authelia.add_user(where, 'tess', PW, ['admins'])
            db = Database(f'sqlite:///{self.tmp}/branding.db')
            conn = db.connect()
            db.migrate(conn)
            authelia.write_assets(where, conn)
            conn.close()
        (where / 'tls').chmod(0o755)
        (where / 'tls' / 'authelia.crt').chmod(0o644)
        self.made.append(('network', self.net))
        self.docker('network', 'create', '--internal', self.net)
        cfg = ['-v', f'{where}:/config', '-v', f'{where / "tls"}:/tls:ro', *_env()]
        secrets_ = {}
        self.docker('run', '--rm', '--name', f'{self.auth}-migrate', '--network', 'none', '--user', uid, *cfg, IMAGE,
                    'authelia', 'storage', 'migrate', 'up', '--config', '/config/configuration.yml')
        for user in ('alice', 'victor', 'tess'):
            secrets_[user] = base64.b32encode(os.urandom(20)).decode().rstrip('=')
            r = self.docker('run', '--rm', '--name', f'{self.auth}-totp', '--network', 'none', '--user', uid, *cfg, IMAGE,
                            'authelia', 'storage', 'user', 'totp', 'generate', user, '--secret', secrets_[user], '--config', '/config/configuration.yml')
            self.assertIn('Successfully generated', r.stdout + r.stderr)
        self.run_container(self.auth, '--network-alias', 'authelia', '--user', uid, '--read-only', '--tmpfs', '/tmp', *cfg, IMAGE,
                           'authelia', '--config', '/config/configuration.yml')
        src = ROOT
        self.run_container(self.app, '--network-alias', 'storageforge', '--user', uid, '--read-only', '--tmpfs', '/tmp',
                           '-v', f'{src}:/src:ro', '-v', f'{_site_packages()}:/sp:ro', '-v', f'{data}:/data', '-v', f'{where}:/auth:ro',
                           '-v', f'{live}:/live:ro', '-e', 'PYTHONPATH=/src:/sp', '-e', 'HOME=/data', '-e', 'STORAGEFORGE_DATA_DIR=/data',
                           '-e', 'STORAGEFORGE_PROXY_HOST=proxy', '-e', 'STORAGEFORGE_PROXY_HOPS=1', '-e', f'STORAGEFORGE_AUTH_DOMAIN={self.DOMAIN}',
                           '-e', f'STORAGEFORGE_AUTH_DOMAINS={self.ALSO}', '-e', f'STORAGEFORGE_TS_DOMAIN={self.TAILNET}',
                           '-e', f'STORAGEFORGE_HTTPS_PORT={self.PORT}', '-e', 'STORAGEFORGE_AUTHELIA_DIR=/auth',
                           '-e', 'STORAGEFORGE_SESSION_SECRET=' + 'l' * 48, '-e', 'STORAGEFORGE_AUTH_PROXY_SECRET_FILE=/live/proxy_auth',
                           self.PY_IMAGE, 'python', '-c',
                           'import sys; from storageforge_index.cli import main; '
                           'main(["--db", "sqlite:////data/idx.db", "migrate"]); '
                           'sys.exit(main(["--db", "sqlite:////data/idx.db", "serve", "--listen", "0.0.0.0", "--port", "8080"]))')
        self.run_container(self.proxy, '--network-alias', 'proxy', *[x for n in (self.DOMAIN, self.ALSO, self.TAILNET, self.OTHER) for x in ('--network-alias', n)],
                           '--read-only', '--tmpfs', '/tmp:uid=101,gid=101',
                           '-v', f'{live / "proxy.crt"}:/run/secrets/tls_cert:ro', '-v', f'{live / "proxy.key"}:/run/secrets/tls_key:ro',
                           '-v', f'{live / "proxy_auth.conf"}:/run/secrets/proxy_auth.conf:ro',
                           '-v', f'{live / "signin_names.conf"}:/run/secrets/signin_names.conf:ro',
                           '-v', f'{live / "signin_tail.conf"}:/run/secrets/signin_tail.conf:ro',
                           '-v', f'{live / "signin_else.conf"}:/run/secrets/signin_else.conf:ro',
                           '-v', f'{where / "tls"}:/run/authelia-tls:ro', self.PROXY_IMAGE, '-c', '/etc/nginx/nginx.conf')
        for _ in range(90):
            r = self.docker('exec', self.app, 'python', '-c', 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8080/healthz", timeout=2)', check=False)
            if r.returncode == 0:
                break
            time.sleep(1)
        else:
            self.fail('the app did not start: ' + self.docker('logs', self.app, check=False).stderr[-3000:])
        time.sleep(2)                                    # Authelia is up within a second or two of its container
        # far enough from a 30-second edge that the codes the client works out are still the window's
        if time.time() % 30 > 22:
            time.sleep(31 - time.time() % 30)
        r = self.docker('exec', '-e', f'BASE=https://{self.DOMAIN}:{self.PORT}', '-e', f'ALSO={self.ALSO}', '-e', f'TAIL={self.TAILNET}',
                        '-e', f'OTHER={self.OTHER}', '-e', f'PW={PW}', *[x for u, s in secrets_.items() for x in ('-e', f'SECRET_{u}={s}')],
                        self.app, 'python', '/live/client.py', check=False, timeout=120)
        if r.returncode:
            self.fail(f'client: {r.stdout}{r.stderr}\nauthelia: {self.docker("logs", self.auth, check=False).stderr[-3000:]}'
                      f'\nproxy: {self.docker("logs", self.proxy, check=False).stderr[-2000:]}')
        got = json.loads(r.stdout.strip().splitlines()[-1])
        def logs():
            a = self.docker('logs', self.auth, check=False)
            return f'\n{json.dumps(got, indent=1)}\nauthelia: {(a.stdout + a.stderr)[-4000:]}'
        # not signed in: a page goes to the portal, an API call is a 401, identity headers from the client change nothing
        self.assertEqual(got['page']['status'], 302, logs())
        self.assertIn(f'https://{self.DOMAIN}:{self.PORT}/authelia/', got['page']['location'])
        self.assertEqual((got['api']['status'], got['api']['body'].get('signin')), (401, '/authelia/'))
        self.assertEqual(got['spoof_anon']['status'], 401)
        self.assertEqual(got['report']['status'], 401, 'the report route reaches the app, which wants its bearer token, not a person')
        self.assertEqual(got['health']['status'], 200)
        # the portal's text and manifest, through the proxy: Authelia's own, with no product's name in anything a person reads
        for where, r in got['portal_text'].items():
            self.assertEqual(r['status'], 200, where)
            self.assertGreater(len(r['body']), 20, where)
            self.assertEqual([v for v in _strings(r['body']) if 'authelia' in v.lower()], [], where)     # what is shown; keys are not
        self.assertEqual(got['portal_text']['en/portal']['body']['Powered by {{authelia}}'], '')
        self.assertEqual(got['portal_text']['en/portal']['body']['Login - {{authelia}}'], f'Login - {self.DOMAIN}')
        self.assertNotIn('authelia', json.dumps(got['portal_manifest']['body']).lower())
        # signed in with a password and a TOTP code: 200, as the person and role Authelia says
        self.assertEqual((got['alice_first'], got['alice_second']), (200, 200), logs())
        self.assertEqual((got['alice_me']['status'], got['alice_me']['body']['username'], got['alice_me']['body']['role']), (200, 'alice', 'admin'))
        self.assertEqual(got['alice_page']['status'], 200)
        # what asked for the password again asks for a fresh second factor: not the code just used, not a wrong one
        self.assertEqual((got['alice_needs']['status'], got['alice_needs']['body'].get('reauth')), (403, True), logs())
        self.assertEqual(got['alice_same_code']['status'], 403, 'a code Authelia has seen is not taken again')
        self.assertEqual(got['alice_wrong']['status'], 403)
        self.assertEqual(got['alice_fresh']['status'], 200, logs())
        self.assertNotEqual(got['alice_after']['body'].get('reauth') if isinstance(got['alice_after']['body'], dict) else None, True)
        # a viewer is refused a change, and the identity headers a browser sends are replaced by the proxy's
        self.assertEqual((got['victor_first'], got['victor_second']), (200, 200))
        self.assertEqual((got['victor_me']['body']['username'], got['victor_me']['body']['role']), ('victor', 'viewer'))
        self.assertEqual(got['victor_post']['status'], 403)
        # a browser's own X-SF-Proxy-Auth is replaced by the proxy's: signed in still, and no use to anyone not signed in
        self.assertEqual((got['victor_own_secret']['status'], got['victor_own_secret']['body']['username']), (200, 'victor'))
        self.assertEqual(got['spoof_secret']['status'], 401)
        # past the proxy, straight to the app (from inside its own container, loopback): the headers are not believed, with a guessed
        # secret neither
        self.assertEqual(got['direct'], 403)
        self.assertEqual(got['direct_guess'], 403)
        self.more_names(got, logs)

    def more_names(self, got, logs):
        main, also, tail = f'https://{self.DOMAIN}:{self.PORT}', f'https://{self.ALSO}:{self.PORT}', f'https://{self.TAILNET}'
        # not signed in: each name sends a browser to the portal on that same name, the tailnet's on 443, and back to where it was
        self.assertEqual(got['also_page']['status'], 302, logs())
        self.assertTrue(got['also_page']['location'].startswith(f'{also}/authelia/?rd='), got['also_page'])
        self.assertIn(f'https%3A%2F%2F{self.ALSO}%3A{self.PORT}%2Fplanner', got['also_page']['location'])
        self.assertEqual(got['tail_page']['status'], 302, logs())
        self.assertTrue(got['tail_page']['location'].startswith(f'{tail}/authelia/?rd='), got['tail_page'])
        self.assertIn(f'https%3A%2F%2F{self.TAILNET}%2Fplanner', got['tail_page']['location'])
        self.assertEqual((got['tail_api']['status'], got['tail_api']['body'].get('signin')), (401, '/authelia/'))
        # a name nobody signs in by: a page goes to the main name, with nothing of the request choosing where; the API and the portal
        # are not there; what needs no sign-in answers as before
        self.assertEqual((got['other_page']['status'], got['other_page']['location']), (302, f'{main}/planner?x=1'))
        self.assertEqual(got['other_api']['status'], 421)
        self.assertEqual((got['other_portal']['status'], got['other_portal']['location']), (302, f'{main}/authelia/api/state'))
        self.assertEqual(got['other_health']['status'], 200)
        self.assertEqual(got['other_report']['status'], 401, 'the app, which wants the report\'s own token')
        self.assertEqual(got['other_on_tail_listener']['status'], 421)
        # the tailnet's name by the LAN port, and the main name by the tailscale container's listener: the server for everything else
        self.assertEqual(got['tail_on_lan_api']['status'], 421, logs())
        self.assertEqual((got['tail_on_lan_page']['status'], got['tail_on_lan_page']['location']), (302, f'{main}/planner'))
        self.assertEqual((got['tail_on_lan_portal']['status'], got['tail_on_lan_portal']['location']), (302, f'{main}/authelia/api/state'))
        self.assertEqual(got['tail_on_lan_signin']['status'], 302, 'no sign-in reaches the sign-in service by that name')
        self.assertEqual(got['main_on_tail_listener']['status'], 421)
        self.assertEqual(got['tess_tail_me']['status'], 200, logs())
        self.assertEqual(got['tess_tail_cookie_on_lan']['status'], 421, 'a tailnet session is worth nothing on the LAN port')
        self.assertEqual(got['wild_host']['status'], 421, 'a name inside a sign-in name is not one')
        # one session per name: signed in at the main name is not signed in at another, by the browser or by hand
        self.assertEqual(got['cookie_domains'], ['.' + self.DOMAIN], 'the cookie is for the name itself')
        self.assertEqual(got['alice_at_also']['status'], 401)
        self.assertEqual(got['alice_cookie_at_main']['status'], 200, 'the cookie carried by hand is a live one')
        self.assertEqual(got['alice_cookie_at_also']['status'], 401, logs())
        self.assertEqual(got['alice_cookie_after']['status'], 401, 'and the sign-in service ended the session it was moved from')
        self.assertEqual(got['tess_also_cookie_at_tail']['status'], 401, logs())
        self.assertEqual(got['tess_tail_cookie_at_main']['status'], 401, logs())
        # after signing in, the portal sends a person on only to one of the sign-in names (Authelia 4.39 takes each of its cookie
        # domains as safe: another of the operator's own names, where the person is asked to sign in again), never anywhere else
        self.assertEqual(got['redirect_own']['body'].get('data'), {'ok': True}, got['redirect_own'])
        self.assertEqual(got['redirect_evil']['body'].get('data'), {'ok': False}, got['redirect_evil'])
        self.assertEqual(got['redirect_other_name']['body'].get('data'), {'ok': True}, got['redirect_other_name'])
        self.assertEqual(got['redirect_inside']['body'].get('data'), {'ok': False}, got['redirect_inside'])
        self.assertEqual(got['redirect_tailnet']['body'].get('data'), {'ok': False}, 'another machine of the same tailnet is not one of the names')
        # the same account signs in at the other two names, each with a cookie for that name alone
        self.assertEqual((got['tess_also_first'], got['tess_also_second']), (200, 200), logs())
        self.assertEqual((got['tess_also_me']['status'], got['tess_also_me']['body'].get('username')), (200, 'tess'), logs())
        self.assertEqual(got['tess_also_domains'], ['.' + self.ALSO])
        self.assertEqual((got['tess_tail_first'], got['tess_tail_second']), (200, 200), logs())
        self.assertEqual((got['tess_tail_me']['status'], got['tess_tail_me']['body'].get('username'), got['tess_tail_me']['body'].get('role')),
                         (200, 'tess', 'admin'), logs())
        self.assertEqual(got['tess_tail_page']['status'], 200)
        self.assertEqual(got['tess_tail_domains'], ['.' + self.TAILNET], 'the machine\'s full name, never the tailnet\'s')
        # a change from a page of another sign-in name is refused by the app, and a fresh second factor goes to this name's session
        self.assertEqual((got['tess_tail_cross']['status'], got['tess_tail_cross']['body'].get('error')), (403, 'this request came from another site'))
        self.assertEqual(got['tess_tail_still']['status'], 200)
        self.assertEqual(got['tess_tail_fresh']['status'], 200, logs())


if __name__ == '__main__':
    unittest.main()
