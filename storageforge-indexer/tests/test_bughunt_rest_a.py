"""Regressions from the bug hunt (rest, set A): the container label, the egress firewall's port list."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import re
import subprocess
import unittest
from pathlib import Path

import storageforge_index

ROOT = Path(__file__).resolve().parents[1]


class Versions(unittest.TestCase):
    def test_runtime_image_label_names_the_release(self):
        text = (ROOT / 'Dockerfile').read_text()
        arg = re.search(r'^FROM \$\{BASE_IMAGE\} AS runtime\n(?:#.*\n)*ARG VERSION=(\S+)$', text, re.M)
        self.assertIsNotNone(arg, 'the runtime stage takes its version from an ARG')
        self.assertEqual(arg.group(1), storageforge_index.__version__)
        self.assertIn('org.opencontainers.image.version="${VERSION}"', text)
        self.assertNotIn('0.3.2', text)
        for compose in ROOT.glob('docker-compose*.yml'):
            for tag in re.findall(r'^\s*image: storageforge[\w-]*:(\S+)$', compose.read_text(), re.M):
                self.assertEqual(tag, storageforge_index.__version__, compose.name)


class Firewall(unittest.TestCase):
    def test_udp_ports_are_accepted_and_bad_ones_refused_before_any_rule_changes(self):
        script = (ROOT / 'docker' / 'egress-firewall.sh').read_text()
        self.assertIn('*/udp', script)
        # the port check alone, run as the script runs it
        check = script[script.index('for p in $PORTS; do     # all checked'):script.index('hook() {')]

        def run(ports):
            return subprocess.run(['sh', '-c', 'PORTS=$1\n' + check + '\necho ok', '_', ports], capture_output=True, text=True).returncode
        self.assertEqual(run('22 443/tcp 51820/udp'), 0)
        for bad in ('22/foo', '99999', 'x/udp', '0/udp', '/udp'):
            self.assertEqual(run(bad), 2, bad)


class InitVolumes(unittest.TestCase):
    def test_a_wildcard_tls_name_is_a_name_and_not_a_pattern_of_files(self):
        """STORAGEFORGE_TLS_NAMES=*.home.lan went through the shell's globbing: a file x.home.lan in the folder the script ran in became
        the certificate's name instead. Both scripts that make the certificate (init-secrets.sh on the host, init-volumes.sh in the
        init-secrets service, which hands the names to tlssigner.py) keep them away from the shell's globbing."""
        import os
        import shutil
        import tempfile
        for name in ('init-secrets.sh', 'init-volumes.sh'):
            tmp = Path(tempfile.mkdtemp(prefix='sftls-'))
            self.addCleanup(shutil.rmtree, tmp, True)
            (tmp / 'x.home.lan').write_text('')
            (tmp / 'docker').mkdir()
            script = (ROOT / 'docker' / name).read_text()
            if name == 'init-volumes.sh':
                for old, new in (('/secrets/', f'{tmp}/secrets/'), ('SEED=/seed', f'SEED={tmp}/seed'), ('/app/data/', f'{tmp}/data/')):
                    script = script.replace(old, new)
                script = script.replace('set -eu\n', 'set -eu\nchown() { :; }\n', 1)
                for d in ('secrets/app', 'secrets/proxy', 'seed', 'data'):
                    (tmp / d).mkdir(parents=True)
                cert = tmp / 'secrets' / 'proxy' / 'tls_cert'
            else:
                cert = tmp / 'secrets' / 'tls_cert'
            (tmp / 'docker' / name).write_text(script)
            env = {**os.environ, 'STORAGEFORGE_TLS_NAMES': '*.home.lan,nas.home'}
            r = subprocess.run(['sh', str(tmp / 'docker' / name)], capture_output=True, text=True, timeout=60, cwd=str(tmp), env=env)
            self.assertEqual(r.returncode, 0, f'{name}: {r.stdout}{r.stderr}')
            if not os.access(cert, os.R_OK):
                cert.chmod(0o600)
            sans = subprocess.run(['openssl', 'x509', '-in', str(cert), '-noout', '-ext', 'subjectAltName'], capture_output=True, text=True).stdout
            # the web authority (init-volumes.sh, tlssigner.py) vouches for exact names only: a wildcard is left off its certificate
            if name == 'init-volumes.sh':
                self.assertNotIn('*.home.lan', sans, name)
            else:
                self.assertIn('DNS:*.home.lan', sans, name)
            self.assertIn('DNS:nas.home', sans, name)
            self.assertNotIn('x.home.lan', sans, name)

    def run_block(self, app_secret, vault_secret):
        import tempfile
        script = (ROOT / 'docker' / 'init-volumes.sh').read_text()
        block = script[script.index('VAULT=$APP'):script.index('if [ ! -s "$VAULT/vault_secret" ]; then')]
        with tempfile.TemporaryDirectory() as tmp:
            app, vault = Path(tmp, 'app'), Path(tmp, 'vault')
            app.mkdir()
            vault.mkdir()
            if app_secret is not None:
                (app / 'vault_secret').write_text(app_secret)
            if vault_secret is not None:
                (vault / 'vault_secret').write_text(vault_secret)
            block = block.replace('/secrets/vault', str(vault))
            got = subprocess.run(['sh', '-c', 'set -eu\nAPP=$1\nlog() { :; }\n' + block + '\necho done', '_', str(app)], capture_output=True, text=True)
            return got.returncode, (app / 'vault_secret').exists(), (vault / 'vault_secret').read_text() if (vault / 'vault_secret').exists() else None

    def test_a_different_secret_beside_the_enclaves_is_not_deleted(self):
        self.assertEqual(self.run_block('new', 'old'), (64, True, 'old'))

    def test_the_same_secret_or_none_beside_it_is_moved_as_before(self):
        self.assertEqual(self.run_block('same', 'same'), (0, False, 'same'))
        self.assertEqual(self.run_block('moved', None), (0, False, 'moved'))


if __name__ == '__main__':
    unittest.main()
