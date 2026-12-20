"""storageforge-files: init keeps every key on a rerun, hosts and rules are checked before they are kept, every change is audited, and
the audit chain verifies."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from storageforge_files import authn, cli, sshcert, store

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sff-cli-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_FILES_DATA': str(self.tmp / 'data'), 'STORAGEFORGE_FILES_TLS_DIR': str(self.tmp / 'tls'),
                                           'STORAGEFORGE_FILES_AUTHELIA_DIR': str(self.tmp / 'authelia')})
        env.start()
        self.addCleanup(env.stop)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_compose_init_keeps_the_proxy_key_and_rewrites_the_private_include(self):
        key = self.tmp / 'data' / 'proxy_auth'
        include = self.tmp / 'proxy_auth.conf'
        with mock.patch.dict(os.environ, {authn.SECRET_ENV: str(key), 'STORAGEFORGE_FILES_PROXY_INCLUDE_DIR': str(self.tmp)}):
            self.assertEqual(self.run_cli('init')[0], 0)
            secret = key.read_bytes()
            include.write_bytes(b'stale')
            rc, out, err = self.run_cli('init')
            self.assertEqual(rc, 0)
            self.assertTrue(secret == key.read_bytes() and secret.decode() not in out + err)
            self.assertTrue(include.read_bytes() == b'proxy_set_header X-SF-Proxy-Auth "' + secret + b'";\n')
            for path in (key, include):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            key.chmod(0o644)
            self.assertEqual(self.run_cli('init')[0], 2)

    def test_init_twice_keeps_every_key(self):
        self.assertEqual(self.run_cli('init', '--domain', 'files.example.net')[0], 0)
        data = store.Data()
        ca1, audit1 = data.ca_key_path.read_bytes(), data.audit_key_path.read_bytes()
        cert1 = (self.tmp / 'tls' / 'tls.crt').read_bytes()
        self.assertEqual(self.run_cli('init', '--domain', 'files.example.net')[0], 0)
        self.assertEqual((data.ca_key_path.read_bytes(), data.audit_key_path.read_bytes(), (self.tmp / 'tls' / 'tls.crt').read_bytes()),
                         (ca1, audit1, cert1))
        self.assertEqual(oct(data.ca_key_path.stat().st_mode & 0o777), '0o600')
        conf = (self.tmp / 'authelia' / 'configuration.yml').read_text()
        self.assertIn('files_session', conf)
        self.assertIn('group:files-viewers', conf)
        self.assertIn('default_policy: deny', conf)
        self.assertIn('Made by SF Files', conf)

    def test_user_add_uses_the_files_mapping_and_keeps_the_users_file_private(self):
        self.assertEqual(self.run_cli('init', '--domain', 'files.example.net')[0], 0)
        with contextlib.closing(store.Data().connect()) as c:
            store.set_setting(c, 'role_groups', '{"staff":"editor"}')
        with mock.patch('sys.stdin', io.StringIO('a test password here\n' * 2)):
            self.assertEqual(self.run_cli('authelia', 'user', 'add', 'alice', '--role', 'editor')[0], 0)
            self.assertEqual(self.run_cli('authelia', 'user', 'add', 'bob', '--role', 'admin')[0], 2)
        where = self.tmp / 'authelia'
        self.assertEqual([(u['username'], u['groups']) for u in authn.list_users(where)], [('alice', ['staff'])])
        (where / 'users_database.yml').chmod(0o644)
        with self.assertRaisesRegex(ValueError, '0600'):
            authn.list_users(where)

    def test_hosts_rules_and_the_audit(self):
        self.run_cli('init')
        self.assertEqual(self.run_cli('host', 'add', 'nas', '--address', 'nas.lan', '--host-key', KEY)[0], 0)
        self.assertEqual(self.run_cli('host', 'add', 'bad', '--address=-oProxyCommand=x', '--host-key', KEY)[0], 2)
        self.assertEqual(self.run_cli('host', 'add', 'nokey', '--address', 'x.lan', '--host-key', 'not a key')[0], 2)
        self.assertEqual(self.run_cli('rule', 'add', '--action', 'allow', '--who', 'group:media', '--hosts', 'nas',
                                      '--paths', '/srv/media', '--ops', 'read')[0], 0)
        rc, out, _ = self.run_cli('rule', 'add', '--action', 'deny', '--who', 'user:bob', '--hosts', '*', '--paths', '/', '--ops', 'read', '--at', '0')
        self.assertEqual(rc, 0)
        self.assertTrue(out.splitlines()[0].strip().startswith('0  deny read for user:bob'))
        self.assertEqual(self.run_cli('rule', 'add', '--action', 'allow', '--who', 'alice', '--hosts', '*', '--paths', '/', '--ops', 'read')[0], 2)
        rc, out, _ = self.run_cli('audit', 'verify')
        self.assertEqual(rc, 0)
        self.assertIn('intact', out)
        rc, out, _ = self.run_cli('audit', 'tail')
        self.assertIn('rule.add', out)
        self.assertIn('host.put', out)

    def test_ca_show_gives_the_line_for_one_account(self):
        self.run_cli('init')
        rc, out, _ = self.run_cli('ca', 'show')
        self.assertEqual(rc, 0)
        self.assertIn(f'cert-authority,principals="sf-files",restrict,command="{sshcert.FORCE_COMMAND}"', out)

    def test_a_certificate_names_the_person_and_lasts_minutes(self):
        ca = sshcert.CA.generate(self.tmp / 'ca')
        private, cert, serial = ca.issue('alice@example', now=1_700_000_000)
        self.assertTrue(private.startswith(b'-----BEGIN OPENSSH PRIVATE KEY-----'))
        fields = sshcert.cert_fields(cert)
        self.assertEqual(fields['key_id'], f'sf-files:alice@example:{serial}')
        self.assertTrue(fields['type'].startswith('ssh-ed25519-cert'))
        if shutil.which('ssh-keygen'):
            import subprocess
            (self.tmp / 'c-cert.pub').write_text(cert + '\n')
            shown = subprocess.run(['ssh-keygen', '-L', '-f', str(self.tmp / 'c-cert.pub')], capture_output=True, text=True).stdout
            self.assertIn('force-command sudo -n /usr/local/libexec/storageforge-files-helper', shown)
            self.assertIn('sf-files', shown)
            self.assertIn('Extensions: (none)', shown.replace('\n                ', ' '))


if __name__ == '__main__':
    unittest.main()
