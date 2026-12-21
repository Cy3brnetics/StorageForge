"""install.sh --edge: its options checked before anything is cloned, and install_edge run against a stand-in for Docker: the
settings it writes, the URL, the certificate's fingerprint and the first-admin steps it prints."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import atexit
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / 'install.sh'

FAKE_DOCKER = r'''#!/bin/sh
# a stand-in for docker: records what it was asked, answers what install_edge reads
echo "$*" >> "$LOG"
case "$*" in
  *"exec -T edge storageforge-edge tls show"*) echo 'SHA-256  AB:CD:EF'; echo 'key      ECDSA secp256r1' ;;
  *"authelia user list --json"*) [ -n "$USERS" ] && echo "$USERS" || echo '[]' ;;
  *"authelia user add"*) cat > "$LOG.stdin"; env > "$LOG.env"; [ -z "$ADD_FAILS" ] || exit 1 ;;
esac
exit 0
'''


def functions() -> str:
    """install.sh's helpers and install_edge, without its last line (main "$@"). Given as a line that reads them from a file, as the
    script is longer than one argument of sh -c may be (128 KiB)."""
    text = SCRIPT.read_text()
    fd, path = tempfile.mkstemp(prefix='install-functions-', suffix='.sh')
    with os.fdopen(fd, 'w') as f:
        f.write(text[:text.rindex('main "$@"')])
    atexit.register(os.unlink, path)
    return f'. {shlex.quote(path)}\n'


class Options(unittest.TestCase):
    def setUp(self):
        # a HOME of its own and a PATH with no git or docker: an option that slipped through could clone or build nothing
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bin = Path(self._tmp.name) / 'bin'
        self.bin.mkdir()
        for tool in ('uname', 'id', 'cat', 'tr', 'sed', 'grep'):         # domain_check's text tools
            (self.bin / tool).symlink_to(shutil.which(tool))

    def run_install(self, *args):
        env = {'PATH': str(self.bin), 'HOME': self._tmp.name}
        return subprocess.run([shutil.which('sh'), str(SCRIPT), *args], capture_output=True, text=True, timeout=30, env=env)

    def test_wrong_combinations_stop_before_anything_happens(self):
        for args, why in ((('--edge', '--postgres'), 'SQLite'), (('--bind', '0.0.0.0'), '--bind is for --edge'),
                          (('--edge', '--bind', 'lan'), 'IP address'), (('--edge', '--domain', '192.0.2.1'), 'an address will not do'),
                          (('--edge', '--domain', 'edge'), 'dot'), (('--domain', 'edge.example.net'), '--domain is for --edge'),
                          (('--edge', '--domain', 'a b'), None)):
            out = self.run_install(*args)
            self.assertNotEqual(out.returncode, 0, args)
            if why:
                self.assertIn(why, out.stderr, args)
        self.assertIn('--domain NAME', self.run_install('--help').stdout)
        self.assertIn('git is missing', self.run_install('--edge', '--domain', 'edge.example.net').stderr, 'the options pass')

    def test_a_public_bind_address_needs_edge_public_which_warns(self):
        for bind in ('203.0.113.5', '0.0.0.0', '::', '2001:db8::5'):
            out = self.run_install('--edge', '--domain', 'edge.example.net', '--bind', bind)
            self.assertNotEqual(out.returncode, 0, bind)
            self.assertIn('never on the internet by default', out.stderr, bind)
            self.assertIn('--edge-public', out.stderr, bind)
            self.assertNotIn('git is missing', out.stderr, bind)
            out = self.run_install('--edge', '--domain', 'edge.example.net', '--bind', bind, '--edge-public')
            self.assertIn('warning:', out.stderr, bind)
            self.assertIn(f'published on {bind}', out.stderr, bind)
            self.assertIn('git is missing', out.stderr, f'{bind}: the options pass')
        for bind in ('192.168.1.10', '10.0.0.2', '172.20.1.1', '100.100.1.1', '169.254.3.4', '127.0.0.1', 'fd00::10', 'fe80::1', '::1'):
            out = self.run_install('--edge', '--domain', 'edge.example.net', '--bind', bind)
            self.assertIn('git is missing', out.stderr, f'{bind}: a private address passes')
            self.assertNotIn('warning:', out.stderr, bind)
        self.assertIn('--edge-public is for --edge', self.run_install('--edge-public').stderr)
        self.assertIn('--edge-public', self.run_install('--help').stdout)

    @unittest.skipUnless(shutil.which('shellcheck'), 'shellcheck is not installed')
    def test_shellcheck_has_nothing_to_say(self):
        out = subprocess.run(['shellcheck', str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout)


class InstallEdge(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.app = self.root / 'repo' / 'storageforge-indexer'
        self.app.mkdir(parents=True)
        (self.app / 'docker-compose.edge.yml').write_text('services: {}\n')
        docker = self.root / 'docker'
        docker.write_text(FAKE_DOCKER)
        docker.chmod(docker.stat().st_mode | stat.S_IXUSR)
        self.docker, self.log = docker, self.root / 'docker.log'
        self.add_fails = ''

    def install(self, users='', **settings):
        script = functions() + '\n'.join(f'{k}={v!r}'.replace("'", "'") for k, v in {
            'dir': str(self.root / 'repo'), 'target': 'proxy', 'start': '1', 'localhost': '0', 'bind': '', 'port': '', 'domain': '',
            'DOCKER': str(self.docker), 'prune_cache': '1', **settings}.items()) + '\ninstall_edge\n'
        env = {**os.environ, 'LOG': str(self.log), 'USERS': users, 'ADD_FAILS': self.add_fails}
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True, env=env, timeout=60)

    def env(self) -> dict:
        return dict(line.split('=', 1) for line in (self.app / '.env').read_text().splitlines())

    def test_site_build_prunes_only_after_status_and_honours_opt_out(self):
        script = REPO / 'storageforge-indexer/docker/edge-site/install.sh'
        self.docker.write_text(FAKE_DOCKER.replace('case "$*" in', 'case "$*" in\n  *"site status") exit "$STATUS" ;;'))
        sleep = self.root / 'sleep'
        sleep.write_text('#!/bin/sh\nexit 0\n')
        sleep.chmod(0o755)
        for status, prune in [('0', '1'), ('0', '0'), ('1', '1')]:
            with self.subTest(status=status, prune=prune):
                self.log.write_text('')
                env = {'PATH': f'{self.root}:/usr/bin:/bin', 'LOG': str(self.log), 'STATUS': status,
                       'STORAGEFORGE_PRUNE_BUILD_CACHE': prune}
                got = subprocess.run(['sh', str(script), '-f', 'compose.dns.yml'], env=env, capture_output=True, timeout=10)
                self.assertEqual(got.returncode, int(status), got.stderr)
                calls = self.log.read_text().splitlines()
                prefix = 'compose -f compose.yml -f compose.dns.yml '
                self.assertEqual(calls[0], prefix + 'up -d --build --wait')
                self.assertEqual(calls[1], prefix + 'exec -T site storageforge-edge-site status')
                self.assertEqual('builder prune -f' in calls, status == '0' and prune == '1')

    def test_site_auto_update_installs_its_own_timer_for_the_compose_files_it_was_given(self):
        """issue #20: the site connector updates itself with the stack's signed-release updater, as the role site. It runs from a
        copy of the files it uses in a git clone of its own, so it does not depend on the checkout the tests run in being one."""
        app = self.root / 'clone' / 'storageforge-indexer'
        for name in ('docker/edge-site/install.sh', 'docker/update/storageforge-update', 'docker/update/storageforge-update.timer',
                     'docker/update/storageforge-edge-update.timer'):
            (app / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / 'storageforge-indexer' / name, app / name)
        script = app / 'docker/edge-site/install.sh'
        self.docker.write_text(FAKE_DOCKER.replace('case "$*" in', 'case "$*" in\n  *"site status") exit 0 ;;'))
        units = self.root / 'units'
        units.mkdir()
        for name, body in (('systemctl', f'#!/bin/sh\necho "systemctl $*" >> {self.log}\n'), ('sleep', '#!/bin/sh\nexit 0\n')):
            (self.root / name).write_text(body)
            (self.root / name).chmod(0o755)
        env = {'PATH': f'{self.root}:/usr/bin:/bin', 'LOG': str(self.log), 'STORAGEFORGE_UNIT_DIR': str(units)}
        args = ['sh', str(script), '--auto-update', '--update-window', '02:00-04:00', '-f', 'compose.dns.yml']
        got = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(got.returncode, 1, 'not a git clone')
        self.assertIn('--auto-update needs the git clone this was started from', got.stderr)
        self.assertEqual(list(units.iterdir()), [], 'no timer for a folder there is nothing to update from')
        subprocess.run(['git', 'init', '-q', str(self.root / 'clone')], check=True, capture_output=True, env={**env, 'HOME': str(self.root)})
        self.log.write_text('')
        got = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(got.returncode, 0, got.stderr)
        calls = self.log.read_text().splitlines()
        self.assertEqual(calls[0], 'compose -f compose.yml -f compose.dns.yml up -d --build --wait', 'its own options are not Compose\'s')
        self.assertEqual(calls[-2:], ['systemctl daemon-reload', 'systemctl enable --now storageforge-site-update.timer'])
        service = (units / 'storageforge-site-update.service').read_text().splitlines()
        for line in (f'Environment=STORAGEFORGE_DIR={app}', 'Environment=STORAGEFORGE_UPDATE_ROLE=site',
                     'Environment=STORAGEFORGE_UPDATE_COMPOSE_FILES=docker/edge-site/compose.yml:docker/edge-site/compose.dns.yml',
                     f'Environment=STORAGEFORGE_UPDATE_SIGNERS={app}/docker/update/release_signers', 'Environment=STORAGEFORGE_UPDATE_WINDOW=02:00-04:00',
                     f'ExecStart={app}/docker/update/storageforge-update apply'):
            self.assertIn(line, service)
        self.assertFalse([line for line in service if 'CHANNEL' in line], 'it follows the branch or release tag the clone has')
        timer = (units / 'storageforge-site-update.timer').read_text()
        self.assertEqual(timer, (app / 'docker/update/storageforge-edge-update.timer').read_text())
        self.assertIn('RandomizedDelaySec=20min', timer, 'issue #35: SF Edge\'s nodes wait longer at random than the stack')
        self.assertIn('Automatic updates are on', got.stdout)
        for args, why in ((['--update-window', '02:00-04:00'], 'is for --auto-update'), (['--auto-update', '--update-window', '2-4'], 'HH:MM-HH:MM'),
                          (['--auto-update', '-f', '../../docker-compose.yml'], 'beside this one')):
            self.log.write_text('')
            got = subprocess.run(['sh', str(script), *args], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(got.returncode, 1, args)
            self.assertIn(why, got.stderr, args)
            self.assertEqual(self.log.read_text(), '', 'nothing started')

    def test_it_writes_the_settings_starts_the_stack_and_says_how_to_make_the_first_admin(self):
        out = self.install(domain='edge.example.net', bind='192.0.2.10', port='9443')
        self.assertEqual(out.returncode, 0, out.stderr)
        env = self.env()
        self.assertEqual((env['STORAGEFORGE_EDGE_DOMAIN'], env['STORAGEFORGE_EDGE_BIND'], env['STORAGEFORGE_EDGE_PORT']),
                         ('edge.example.net', '192.0.2.10', '9443'))
        self.assertIn('192.0.2.10', env['STORAGEFORGE_EDGE_TLS_NAMES'])
        self.assertEqual(stat.S_IMODE((self.app / '.env').stat().st_mode), 0o600)
        self.assertIn('https://edge.example.net:9443/', out.stdout)
        self.assertIn('AB:CD:EF', out.stdout)
        self.assertIn('authelia user add NAME --role admin', out.stdout)
        self.assertIn('authelia codes', out.stdout)
        self.assertIn('built, not lab-tested', out.stdout)
        calls = self.log.read_text()
        self.assertIn('compose -f docker-compose.edge.yml up -d --build', calls)
        self.assertLess(calls.index('exec -T edge storageforge-edge healthcheck'), calls.index('builder prune -f'))

    def test_a_rerun_keeps_the_settings_and_knows_there_is_a_user(self):
        self.assertEqual(self.install(domain='edge.example.net').returncode, 0)
        out = self.install(users='[{"username": "alice"}]')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.env()['STORAGEFORGE_EDGE_DOMAIN'], 'edge.example.net')
        self.assertEqual(len(re.findall('^STORAGEFORGE_EDGE_DOMAIN=', (self.app / '.env').read_text(), re.M)), 1)
        self.assertIn('There is a user already', out.stdout)
        self.assertIn('this machine only', out.stdout, 'loopback by default')

    def test_the_first_admin_is_made_with_the_password_on_stdin(self):
        out = self.install(domain='edge.example.net', admin_user='alice', admin_email='alice@example.org', admin_pw='correct horse battery')
        self.assertEqual(out.returncode, 0, out.stderr)
        calls = self.log.read_text()
        self.assertIn('compose -f docker-compose.edge.yml exec -T edge storageforge-edge authelia user add alice --role admin '
                      '--email alice@example.org --password-stdin', calls)
        self.assertEqual(Path(f'{self.log}.stdin').read_text(), 'correct horse battery\n')
        self.assertNotIn('correct horse', calls + out.stdout + out.stderr + Path(f'{self.log}.env').read_text(),
                         'on no command line, in no environment and never printed')
        self.assertLess(calls.index('healthcheck'), calls.index('authelia user add'), 'once it is healthy')
        self.assertIn('2. Sign in as alice', out.stdout)
        self.assertNotIn('user add NAME', out.stdout)
        self.assertIn('authelia codes', out.stdout, 'the second factor is still said')

    def test_an_admin_that_cannot_be_made_or_is_not_needed_is_said(self):
        self.add_fails = '1'
        out = self.install(domain='edge.example.net', admin_user='alice', admin_pw='correct horse battery')
        self.assertIn('could not be made', out.stderr)
        self.assertIn('authelia user add alice --role admin', out.stdout, 'the command to make it by hand')
        self.add_fails = ''
        out = self.install(users='[{"username": "bob"}]', admin_user='alice', admin_pw='correct horse battery')
        self.assertIn('There is a user already', out.stdout)
        self.assertIn('alice was not made', out.stderr)
        self.assertNotIn('user add alice', self.log.read_text().split('healthcheck')[-1])

    def test_the_last_steps_lead_to_the_first_exit_and_never_open_22(self):
        out = self.install(domain='edge.example.net')
        text = out.stdout
        self.assertIn('4. Enrol an exit', text)
        self.assertIn('80/tcp, 443/tcp', text)
        self.assertIn("WireGuard\n   port (UDP", text)
        self.assertIn('Never 22', text)
        script = functions() + 'next_steps'
        got = subprocess.run(['sh', '-c', script], capture_output=True, text=True)
        self.assertIn('5. SF Edge: add the exit host', got.stdout)
        self.assertIn('Tailscale (100.x) address', got.stdout)
        self.assertIn('Infrastructure, Edge, Set up (docs/edge.md)', got.stdout)
        self.assertIn('Never 22', got.stdout)

    def test_no_start_starts_nothing(self):
        out = self.install(domain='edge.example.net', start='0')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('up -d --build', out.stdout)
        self.assertFalse(self.log.exists())


if __name__ == '__main__':
    unittest.main()
