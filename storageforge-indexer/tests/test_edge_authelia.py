"""The sign-in service beside the edge controller: init writes Authelia's configuration (deny by default, two factors, file users,
SQLite), its secrets and the first user; the break-glass CLI edits the users file with argon2id; the controller talks to Authelia
over TLS that trusts the internal certificate alone. With Docker and the pinned image, Authelia itself checks the configuration."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import yaml

from storageforge_edge import authelia, cli, tls

AUTHELIA_IMAGE = 'docker.io/authelia/authelia:4.39.28@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54'
PASSWORD = 'correct horse battery staple'


def run_cli(*argv, stdin=''):
    out, err = io.StringIO(), io.StringIO()
    old = os.sys.stdin
    os.sys.stdin = io.StringIO(stdin)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
    finally:
        os.sys.stdin = old
    return code, out.getvalue(), err.getvalue()


class Init(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.data = Path(self._tmp.name) / 'data'
        code, self.out, err = run_cli('--data', str(self.data), 'init', '--domain', 'edge.example.net', '--port', '8470',
                                      '--admin', 'alice', '--password-stdin', stdin=PASSWORD + '\n')
        self.assertEqual(code, 0, err)
        self.where = self.data / 'authelia'

    def test_init_writes_a_deny_by_default_two_factor_configuration(self):
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertEqual(cfg['access_control']['default_policy'], 'deny')
        staff = ['group:edge-admins', 'group:edge-operators', 'group:edge-viewers']
        # the page's own name and the name remote devices reach it by through an exit: the same two factors, the same groups
        self.assertEqual(cfg['access_control']['rules'], [{'domain': 'edge.example.net', 'policy': 'two_factor', 'subject': staff},
                                                          {'domain': 'edge-admin.edge.internal', 'policy': 'two_factor', 'subject': staff}])
        self.assertEqual(cfg['session']['cookies'][1], {'domain': 'edge-admin.edge.internal', 'authelia_url': 'https://edge-admin.edge.internal:8443/authelia',
                                                        'default_redirection_url': 'https://edge-admin.edge.internal:8443/'})
        self.assertEqual(cfg['authentication_backend']['file']['path'], '/config/users_database.yml')
        self.assertTrue(cfg['authentication_backend']['password_reset']['disable'])
        self.assertEqual(cfg['authentication_backend']['file']['password']['argon2']['variant'], 'argon2id')
        self.assertEqual(cfg['storage'], {'local': {'path': '/config/db.sqlite3'}})
        self.assertEqual(cfg['session']['cookies'][0]['domain'], 'edge.example.net')
        self.assertEqual(cfg['session']['cookies'][0]['authelia_url'], 'https://edge.example.net:8470/authelia')
        self.assertEqual(cfg['session']['name'], authelia.COOKIE)
        self.assertEqual(cfg['server']['address'], 'tcp://:9091/authelia')
        self.assertEqual(cfg['server']['asset_path'], '/config/assets/')
        self.assertEqual(cfg['server']['tls'], {'certificate': '/tls/internal.crt', 'key': '/tls/internal.key'})
        self.assertIn('theme', cfg)
        self.assertNotIn('secret', (self.where / 'configuration.yml').read_text().replace('_secret', ''), 'secrets are files, not in it')

    def test_the_secrets_are_random_and_only_the_owner_reads_them(self):
        seen = set()
        for name in authelia.SECRETS:
            f = self.where / 'secrets' / name
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600, name)
            self.assertRegex(f.read_text(), r'^[0-9a-f]{64}$')
            seen.add(f.read_text())
        self.assertEqual(len(seen), 3)
        self.assertEqual(stat.S_IMODE(self.where.stat().st_mode), 0o700)
        for f in ('configuration.yml', 'users_database.yml'):
            self.assertEqual(stat.S_IMODE((self.where / f).stat().st_mode), 0o600, f)
        before = {n: (self.where / 'secrets' / n).read_text() for n in authelia.SECRETS}
        self.assertEqual(run_cli('--data', str(self.data), 'init', '--domain', 'edge.example.net')[0], 0)
        self.assertEqual(before, {n: (self.where / 'secrets' / n).read_text() for n in authelia.SECRETS}, 'a rerun keeps them')

    def test_the_first_admin_is_in_the_users_file_with_an_argon2id_hash(self):
        users = yaml.safe_load((self.where / 'users_database.yml').read_text())['users']
        self.assertEqual(list(users), ['alice'])
        self.assertEqual(users['alice']['groups'], ['edge-admins'])
        self.assertTrue(users['alice']['password'].startswith('$argon2id$v=19$m=65536,t=3,p=4$'))
        self.assertTrue(authelia.check_hash(PASSWORD, users['alice']['password']))
        self.assertFalse(authelia.check_hash('wrong password!', users['alice']['password']))
        self.assertNotIn(PASSWORD, self.out)
        self.assertIn('authelia codes', self.out)

    def test_the_break_glass_cli_adds_changes_and_removes_users(self):
        d = ('--data', str(self.data))
        self.assertEqual(run_cli(*d, 'authelia', 'user', 'add', 'bob', '--role', 'operator', '--password-stdin', stdin=PASSWORD + '\n')[0], 0)
        self.assertEqual(run_cli(*d, 'authelia', 'user', 'add', 'bob', '--role', 'viewer', '--password-stdin', stdin=PASSWORD + '\n')[0], 1)
        self.assertEqual(run_cli(*d, 'authelia', 'user', 'add', 'carl', '--role', 'viewer', '--password-stdin', stdin='short\n')[0], 1)
        self.assertEqual(run_cli(*d, 'authelia', 'user', 'add', 'Not Valid', '--role', 'viewer', '--password-stdin', stdin=PASSWORD + '\n')[0], 1)
        old = authelia.list_users(self.where)
        self.assertEqual([(u['username'], u['groups']) for u in old], [('alice', ['edge-admins']), ('bob', ['edge-operators'])])
        self.assertEqual(run_cli(*d, 'authelia', 'user', 'passwd', 'bob', '--password-stdin', stdin='another long password\n')[0], 0)
        bob = yaml.safe_load((self.where / 'users_database.yml').read_text())['users']['bob']
        self.assertTrue(authelia.check_hash('another long password', bob['password']))
        code, out, _ = run_cli(*d, 'authelia', 'user', 'list', '--json')
        self.assertEqual([u['username'] for u in json.loads(out)], ['alice', 'bob'])
        self.assertNotIn('argon2', out)
        self.assertEqual(run_cli(*d, 'authelia', 'user', 'remove', 'bob')[0], 0)
        self.assertEqual(run_cli(*d, 'authelia', 'user', 'remove', 'bob')[0], 1)
        code, out, _ = run_cli(*d, 'audit', 'verify')
        self.assertEqual(code, 0, out)
        from storageforge_edge.controller import Controller
        with Controller(self.data).connect() as conn:
            actions = [r[0] for r in conn.execute('SELECT action FROM edge_audit ORDER BY audit_id')]
        self.assertEqual(actions, ['init', 'authelia-user-add', 'authelia-user-add', 'authelia-user-passwd', 'authelia-user-remove'])

    def test_a_domain_is_a_name_not_an_address(self):
        for bad in ('192.0.2.1', 'localhost', 'edge_lan.example', '-x.example'):
            with self.assertRaises(authelia.AutheliaError, msg=bad):
                authelia.config(bad, 443, {})
        code, _, err = run_cli('--data', str(Path(self._tmp.name) / 'other'), 'init', '--domain', '192.0.2.1')
        self.assertEqual(code, 1, err)

    def test_without_a_domain_there_is_no_sign_in_service_and_admin_is_refused(self):
        other = Path(self._tmp.name) / 'plain'
        code, _, err = run_cli('--data', str(other), 'init', '--admin', 'x', '--password-stdin', stdin=PASSWORD + '\n')
        self.assertEqual(code, 1)
        self.assertIn('--domain', err)
        self.assertFalse((other / 'authelia' / 'configuration.yml').exists())


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        ok = body == {'token': '123456'} and self.headers['Cookie'] == f'{authelia.COOKIE}=s'
        data = json.dumps({'status': 'OK' if ok else 'KO'}).encode()
        self.send_response(200 if ok else 401)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class TalkingToAuthelia(unittest.TestCase):
    def test_the_controller_trusts_the_internal_certificate_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as tmp:
            good, other = Path(tmp) / 'good', Path(tmp) / 'other'
            for d in (good, other):
                tls.make_self_signed(d, list(tls.INTERNAL_NAMES), cert_name=tls.INTERNAL_CERT, key_name=tls.INTERNAL_KEY)
            from http.server import HTTPServer
            srv = HTTPServer(('127.0.0.1', 0), Handler)
            srv.socket = tls.server_context(good, internal=True).wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            base = f'https://localhost:{srv.server_address[1]}/authelia'
            el = authelia.Elevation(base, 'https://edge.example.net', cafile=good / tls.INTERNAL_CERT)
            self.assertTrue(el.totp('s', '123456', '192.0.2.5'))
            self.assertFalse(el.totp('s', '654321', '192.0.2.5'))
            self.assertFalse(el.totp('', '123456', '192.0.2.5'), 'no session, no call')
            impostor = authelia.Elevation(base, 'https://edge.example.net', cafile=other / tls.INTERNAL_CERT)
            self.assertFalse(impostor.totp('s', '123456', '192.0.2.5'), 'another certificate is not Authelia')


@unittest.skipUnless(shutil.which('docker'), 'docker is not installed')
class AutheliaChecksIt(unittest.TestCase):
    """authelia validate-config, run by the pinned image on what init wrote."""

    def test_the_pinned_authelia_takes_the_configuration(self):
        if subprocess.run(['docker', 'image', 'inspect', AUTHELIA_IMAGE], capture_output=True).returncode != 0:
            pulled = subprocess.run(['docker', 'pull', AUTHELIA_IMAGE], capture_output=True, timeout=600)
            if pulled.returncode != 0:
                self.skipTest('the pinned Authelia image cannot be pulled here')
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / 'data'
            code, _, err = run_cli('--data', str(data), 'init', '--domain', 'edge.example.net', '--port', '8470', '--admin', 'alice',
                                   '--password-stdin', '--display-name', 'Acme Gate', stdin=PASSWORD + '\n')
            self.assertEqual(code, 0, err)
            env = [a for k, v in authelia.env_for_container().items() for a in ('-e', f'{k}={v}')]
            out = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--user', f'{os.getuid()}:{os.getgid()}',
                                  '-v', f'{data / "authelia"}:/config:ro', '-v', f'{data}:/tls:ro', *env,
                                  '--entrypoint', 'authelia', AUTHELIA_IMAGE, 'validate-config', '--config', '/config/configuration.yml'],
                                 capture_output=True, text=True, timeout=120)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertIn('Configuration parsed and loaded successfully without errors', out.stdout + out.stderr)


if __name__ == '__main__':
    unittest.main()
