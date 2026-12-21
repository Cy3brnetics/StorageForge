"""SF Files' compose stack as text: the virus scanner runs apart from the web app (the security review of phase 2, H1). clamd parses
whatever an upload holds; were it taken over, it must not hold what the web app holds (the SSH CA key that logs into every host)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import unittest
from pathlib import Path

import yaml

from storageforge_files import authn
from storageforge_index import authelia

ROOT = Path(__file__).resolve().parent.parent


class Stack(unittest.TestCase):
    def setUp(self):
        self.compose = yaml.safe_load((ROOT / 'docker-compose.files.yml').read_text())
        self.services = self.compose['services']

    def test_sign_in_has_its_own_cookie_groups_and_internal_certificate(self):
        env = self.services['files']['environment']
        self.assertEqual(env['STORAGEFORGE_FILES_PROXY_HOST'], 'proxy')
        self.assertNotIn('STORAGEFORGE_FILES_TRUSTED_PROXIES', env)
        service = self.services['authelia']
        self.assertTrue(service['read_only'] and service['healthcheck']['disable'])
        self.assertEqual(service['environment'], dict(authelia.env_for_container(), X_AUTHELIA_CONFIG='/config/configuration.yml'))
        cfg = authn.config('files.example.net', 8480, authn.DEFAULT_GROUPS)
        self.assertTrue(cfg['server']['disable_healthcheck'])
        self.assertEqual(cfg['server']['tls']['certificate'], '/tls/internal.crt')
        self.assertEqual(cfg['session']['same_site'], 'strict')
        self.assertNotEqual(cfg['session']['name'], authelia.COOKIE)
        self.assertEqual(cfg['access_control'], {'default_policy': 'deny', 'rules': [
            {'domain': ['files.example.net'], 'policy': 'two_factor',
             'subject': ['group:files-admins', 'group:files-editors', 'group:files-viewers']}]})
        # its own project: no app, no code receiver there, so the codes stay in a file (a mail server that is not there stops sign-in)
        self.assertEqual(cfg['notifier'], {'filesystem': {'filename': '/config/notification.txt'}})
        self.assertNotIn('certificates_directory', cfg)
        with self.assertRaises(authn.AutheliaError):
            authn.config('files.example.net', 8480, {})

    def test_proof_is_shared_only_with_nginx_and_overwrites_client_headers(self):
        env = self.services['files']['environment']
        self.assertEqual(env[authn.SECRET_ENV], '/var/lib/storageforge-files/proxy_auth')
        self.assertEqual(env['STORAGEFORGE_FILES_PROXY_INCLUDE_DIR'], '/proxy-auth')
        mounts = [(name, v) for name, svc in self.services.items() for v in svc['volumes'] if v.startswith('sf-files-proxy-auth:')]
        self.assertCountEqual(mounts, [('files', 'sf-files-proxy-auth:/proxy-auth'), ('proxy', 'sf-files-proxy-auth:/proxy-auth:ro')])
        nginx = (ROOT / 'docker/files/nginx.conf').read_text()
        for route in ('= /api/upload', '/'):
            block = nginx.split('location ' + route + ' {')[1].split('}')[0]
            self.assertIn('include /proxy-auth/proxy_auth.conf;', block)
            for h in authn.HEADERS:
                self.assertIn(f'proxy_set_header {h} $authelia_', block)
        for route in ('= /_authz', '/authelia'):
            block = nginx.split('location ' + route + ' {')[1].split('}')[0]
            for h in (*authn.HEADERS, 'X-SF-Proxy-Auth'):
                self.assertIn(f'proxy_set_header {h} "";', block)

    def test_either_image_can_seed_the_socket_volume(self):
        dockerfile = (ROOT / 'Dockerfile').read_text()
        for stage, user in [('files', '10004:10004'), ('filesscan', '10005:10004')]:
            image = dockerfile.split(f'AS {stage}\n', 1)[1].split('\nFROM ', 1)[0]
            self.assertIn('install -d -o 10005 -g 10004 -m 0750 /run/clamd', image)
            self.assertIn(f'USER {user}', image)
        self.assertEqual(self.services['scanner']['user'], '10005:10004')

    def test_scanner_has_room_for_the_stream_and_expansion_and_shares_the_cap(self):
        key = 'STORAGEFORGE_FILES_SCAN_MOST_MB'
        for service in ('files', 'scanner'):
            self.assertEqual(self.services[service]['environment'][key], '${' + key + ':-2000}')
        scan = self.services['scanner']
        self.assertIn('size=6144m', scan['tmpfs'][0])
        self.assertEqual(scan['deploy']['resources']['limits']['memory'], '9g')
        import os
        import subprocess
        for invalid in ('0', '2001', '-1', '01', '1M', '9999999999999999999999'):
            env = dict(os.environ, STORAGEFORGE_FILES_SCAN_MOST_MB=invalid, PATH='')
            result = subprocess.run(['/bin/sh', ROOT / 'docker/files/scanner.sh'], env=env, capture_output=True)
            self.assertEqual(result.returncode, 64, (invalid, result.stderr))

    def test_the_scanner_is_a_container_of_its_own_with_another_user_and_none_of_the_apps_volumes(self):
        self.assertIn('scanner', self.services)
        scan, app = self.services['scanner'], self.services['files']
        self.assertNotEqual(scan.get('user'), app.get('user'))
        self.assertNotEqual(scan['build']['target'], app['build']['target'])
        mine = {v.split(':')[0] for v in scan.get('volumes', [])}
        self.assertFalse(mine & {'sf-files-data', 'sf-files-tls', 'sf-files-authelia', 'sf-files-staging'}, mine)
        shared = mine & {v.split(':')[0] for v in app.get('volumes', [])}
        self.assertEqual(shared, {'sf-files-clamd'})                 # the socket is the only way between them
        # a network of its own, for freshclam's mirror alone: none of the app's, the proxy's or Authelia's
        others = set().union(*(set(s.get('networks') or ['default']) for n, s in self.services.items() if n != 'scanner'))
        self.assertTrue(scan.get('networks'))
        self.assertFalse(set(scan['networks']) & others)
        self.assertTrue(scan.get('read_only'))
        self.assertEqual(scan.get('cap_drop'), ['ALL'])

    def test_the_app_neither_runs_nor_carries_clamav(self):
        entry = (ROOT / 'docker' / 'files' / 'entrypoint.sh').read_text()
        import re
        self.assertIsNone(re.search(r'^\s*(exec\s+)?(clamd|freshclam)\b', entry, re.M), 'the app runs no scanner itself')
        dockerfile = (ROOT / 'Dockerfile').read_text()
        files_stage = dockerfile.split('AS files\n', 1)[1].split('\nFROM ', 1)[0]
        self.assertNotIn('clamav', files_stage)
        self.assertNotIn('sf-files-clamav', str(self.services['files'].get('volumes')))


if __name__ == '__main__':
    unittest.main()
