"""install.sh's questions and the options they stand for: the options checked before anything happens; a whole install with the new
options against a local repository and a stand-in docker (the features, the name and logo, the first admin and its password on stdin,
the Authelia hook: the sign-in name, the admin made in the sign-in service, the accounts moved on an upgrade); the plain numbered questions and whiptail and dialog (stand-ins that answer from a list), each driven through a
pseudo-terminal as a person would; the install location checks; and the command that installs the same way without questions.

Nothing here reaches the real home, Docker or systemd: every run has a temporary HOME, a stand-in docker, df, hostname and systemctl
on its PATH, and clones a repository made in a temporary folder."""
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
REPO = HERE.parent
INSTALL = REPO / 'install.sh'
GIT_ENV = {'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid', 'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.invalid',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_SYSTEM': '/dev/null', 'GIT_TERMINAL_PROMPT': '0'}
ALL = 'backups moves schedule planner workloads toolbox network sfnet hostlogs agent'.split()

# a stand-in for docker: records each call (and what came on stdin for the calls that take it), answers what install.sh reads
FAKE_DOCKER = r'''#!/bin/sh
echo "$*" >> "$T/calls"
case "$*" in
  "compose exec -T storageforge storageforge-index authelia --help") [ -e "$T/authelia" ] ;;
  "compose exec -T storageforge storageforge-index authelia user add --help") echo "usage: authelia user add NAME [--role ROLE] [--email EMAIL]" ;;
  "compose exec -T storageforge storageforge-index site show") echo "(no name)  0123abcd" ;;
  *"storageforge-index user add"*|*"authelia user add"*) cat > "$T/password" ;;
  "compose exec -T storageforge storageforge-index authelia migrate --json") cat "$T/migrate.json" ;;
  "compose exec -T storageforge storageforge-index authelia user list --json") if [ -e "$T/authelia-users" ]; then cat "$T/authelia-users"; else echo '[]'; fi ;;
  "compose exec -T storageforge sh -c"*) cat > "$T/logo" ;;
  "info --format"*) [ -z "$DOCKER_ROOT" ] || echo "$DOCKER_ROOT" ;;
esac
'''
# a stand-in for hostname: this machine's full name is $FQDN (sf.home.lan unless the test says), its address 192.0.2.10
FAKE_HOSTNAME = '#!/bin/sh\ncase "$1" in -f) echo "${FQDN-sf.home.lan}" ;; -I) echo "192.0.2.10 " ;; *) echo sf ;; esac\n'
# a sign-in service release's compose file: what install.sh looks for to know the version signs in there
AUTH_COMPOSE = 'services:\n  storageforge:\n    environment:\n      STORAGEFORGE_AUTH_DOMAIN: ${STORAGEFORGE_AUTH_DOMAIN:?set it}\n'
MIGRATED = {'moved': ['alice', 'bob', 'carol'], 'kept_hash': ['alice'], 'needs_password': ['bob', 'carol'], 'skipped': [],
            'no_group': [{'username': 'dave', 'role': 'auditor'}], 'security_keys': {'bob': 1}}
# a stand-in for df: as much free space as $FREE_KB says, or plenty
FAKE_DF = '#!/bin/sh\necho "Filesystem 1024-blocks Used Available Capacity Mounted on"\necho "/dev/x 999999999 1 ${FREE_KB:-99999999} 1% /"\n'
# a stand-in for whiptail and dialog: logs its arguments, answers the next line of $T/answers whose title matches (TITLE|ANSWER),
# on stderr as they do; "<no>" is the No button, "<esc>" Escape
FAKE_TUI = r'''#!PYTHON
import json, os, sys
args = sys.argv[1:]
T = os.environ['T']
with open(f'{T}/tui-calls', 'a') as f:
    f.write(json.dumps([os.path.basename(sys.argv[0]), *args]) + '\n')
title = args[args.index('--title') + 1]
lines = open(f'{T}/answers').read().split('\n')
for i, line in enumerate(lines):
    if line.split('|', 1)[0] == title:
        answer = line.split('|', 1)[1]
        del lines[i]
        break
else:
    sys.exit(f'no answer for {title}')
open(f'{T}/answers', 'w').write('\n'.join(lines))
if answer == '<no>':
    sys.exit(1)
if answer == '<esc>':
    sys.exit(255)
sys.stderr.write(answer.replace(' ', '\n') if '--checklist' in args else answer)
'''


def by_title(calls, title):
    return next(c for c in calls if c[c.index('--title') + 1] == title)


def git(cwd, *args):
    return subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={'PATH': os.environ['PATH'], 'HOME': str(cwd), **GIT_ENV}).stdout


def functions() -> str:
    """install.sh without its last line (main "$@"): its functions, to call one at a time."""
    text = INSTALL.read_text()
    return text[:text.rindex('main "$@"')]


def drive(argv, env, steps, timeout=60):
    """Runs argv on a pseudo-terminal, as a person at a terminal would: for each (pattern, reply), waits until the pattern shows,
    then types the reply and Enter. Returns (exit code, everything shown)."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)
    seen, at, end = '', 0, time.time() + timeout
    steps = list(steps)

    def read(wait):
        nonlocal seen
        r, _, _ = select.select([fd], [], [], wait)
        if not r:
            return True
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            return False
        if not chunk:
            return False
        seen += chunk.decode('utf-8', 'replace')
        return True

    try:
        while steps and time.time() < end:
            pattern, reply = steps[0]
            m = re.compile(pattern).search(seen, at)
            if m:
                at = m.end()
                os.write(fd, reply.encode() + b'\r')
                steps.pop(0)
                continue
            if not read(0.2):
                break
        status = None
        while time.time() < end and read(0.5):
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:                    # reaped here: a second waitpid would find no child
                status = st
                while read(0.1):
                    pass
                break
        else:
            os.kill(pid, signal.SIGKILL)
        if status is None:
            _, status = os.waitpid(pid, 0)
    finally:
        os.close(fd)
    if steps:
        raise AssertionError(f'never asked {steps[0][0]!r}; shown:\n{seen[-3000:]}')
    return os.waitstatus_to_exitcode(status), seen.replace('\r\n', '\n')


class Base(unittest.TestCase):
    """A local repository with a release, and stand-ins for docker, df and systemctl on PATH."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.upstream, self.bin, self.units = self.tmp / 'upstream', self.tmp / 'bin', self.tmp / 'units'
        self.home = self.tmp / 'home'
        for d in (self.upstream, self.bin, self.units, self.home):
            d.mkdir()
        update = self.upstream / 'storageforge-indexer' / 'docker' / 'update'
        update.mkdir(parents=True)
        for name in ('storageforge-update', 'storageforge-update.timer', 'storageforge-update.service', 'release_signers'):
            shutil.copy2(HERE / 'docker' / 'update' / name, update)
        init = self.upstream / 'storageforge-indexer' / 'storageforge_index' / '__init__.py'
        init.parent.mkdir(parents=True)
        init.write_text("__version__ = '0.7.0'\n")
        git(self.upstream, 'init', '-q', '-b', 'main')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', '0.7.0')
        git(self.upstream, 'tag', '-a', '-m', '0.7.0', 'v0.7.0')
        for name, body in (('docker', FAKE_DOCKER), ('df', FAKE_DF), ('hostname', FAKE_HOSTNAME), ('systemctl', f'#!/bin/sh\necho "systemctl $*" >> {self.tmp}/calls\n'),
                           ('sudo', '#!/bin/sh\nexit 1\n'), ('sleep', '#!/bin/sh\n')):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.logo = self.tmp / 'logo.svg'
        self.logo.write_text('<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>')
        self.dir = self.home / 'storageforge'

    def authelia_release(self, version):
        """A release of the upstream repository that signs in at the sign-in service (its compose file needs STORAGEFORGE_AUTH_DOMAIN)."""
        compose = self.upstream / 'storageforge-indexer' / 'docker-compose.yml'
        compose.write_text(AUTH_COMPOSE)
        (self.upstream / 'storageforge-indexer' / 'storageforge_index' / '__init__.py').write_text(f"__version__ = '{version}'\n")
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', version)
        git(self.upstream, 'tag', '-a', '-m', version, f'v{version}')

    def env(self, **more):
        return {'PATH': f'{self.bin}:{os.environ["PATH"]}', 'HOME': str(self.home), 'T': str(self.tmp), 'TERM': 'dumb',
                'STORAGEFORGE_REPO': str(self.upstream), 'STORAGEFORGE_UNIT_DIR': str(self.units), 'DOCKER_ROOT': '', **GIT_ENV, **more}

    def install(self, *args, **env):
        return subprocess.run([shutil.which('sh'), str(INSTALL), *args], capture_output=True, text=True, timeout=60, env=self.env(**env))

    def calls(self):
        f = self.tmp / 'calls'
        return f.read_text().splitlines() if f.exists() else []

    def sf_calls(self):
        """the storageforge-index commands run in the container, after the healthcheck"""
        p = 'compose exec -T storageforge storageforge-index '
        return [c[len(p):] for c in self.calls() if c.startswith(p) and c != p + 'healthcheck']

    def dotenv(self, where=None):
        return ((where or self.dir) / 'storageforge-indexer' / '.env').read_text().splitlines()


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux', 'needs git, sh and Linux')
class Options(Base):
    def test_wrong_options_stop_before_anything_happens(self):
        for args, why in ((('--features', 'backups,nope'), 'unknown feature nope'),
                          (('--features', 'toolbox'), 'toolbox needs workloads'),
                          (('--features', 'backups,workloads'), 'backups needs moves'),
                          (('--logo', str(self.tmp / 'logo.gif')), '.svg or .png'),
                          (('--logo', str(self.tmp / 'missing.svg')), 'cannot read'),
                          (('--admin-user', 'bad name'), 'account name'),
                          (('--admin-email', 'nobody'), 'not an email'),
                          (('--display-name', 'x' * 65), 'at most 64'),
                          (('--port', '70000'), '1 to 65535'),
                          (('--port', 'web'), 'takes a number'),
                          (('--branch', 'edge'), 'unknown branch'),
                          (('--auth-domain', '10.0.0.1'), 'not a name with a dot'),
                          (('--auth-domain', 'forge'), 'not a name with a dot')):
            got = self.install('--dir', str(self.dir), *args)
            self.assertEqual(got.returncode, 1, args)
            self.assertIn(why, got.stderr, args)
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.calls(), [], 'not even docker was asked')
        big = self.tmp / 'big.png'
        big.write_bytes(b'\0' * 300000)
        self.assertIn('larger than 256 KiB', self.install('--logo', str(big)).stderr)

    def test_the_edge_controller_takes_none_of_the_stacks_options_and_no_public_address(self):
        for args, why in ((('--edge', '--admin-user', 'alice'), 'for the StorageForge stack'),
                          (('--edge', '--features', 'moves'), 'for the StorageForge stack'),
                          (('--edge', '--auto-update'), '--auto-update is for the StorageForge stack'),
                          (('--edge', '--bind', '8.8.8.8'), 'never on the internet by default'),
                          (('--edge', '--bind', '0.0.0.0'), 'every address of this machine'),
                          (('--edge', '--bind', '2001:db8::1'), '--edge-public'),
                          (('--edge-public',), '--edge-public is for --edge')):
            got = self.install('--dir', str(self.dir), *args)
            self.assertEqual(got.returncode, 1, args)
            self.assertIn(why, got.stderr, args)
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.calls(), [], 'not even docker was asked')

    def test_which_addresses_are_public(self):
        private = ('10.1.2.3', '127.0.0.1', '172.16.0.1', '172.31.255.1', '192.168.1.10', '100.64.0.1', '100.127.255.1', '169.254.1.1',
                   '::1', 'fd12:3456::1', 'FC00::1', 'fe80::1', 'febf::1', '::ffff:192.168.1.2')
        public = ('8.8.8.8', '172.15.0.1', '172.32.0.1', '100.63.0.1', '100.128.0.1', '192.0.2.10', '0.0.0.0', '::', '2001:db8::1', 'fc::1',
                  'fec0::1', '::ffff:8.8.8.8')
        script = functions() + 'for a in "$@"; do if bind_public "$a" >/dev/null; then echo public; else echo private; fi; done'
        got = subprocess.run(['sh', '-c', script, 'sh', *private, *public], capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(dict(zip(private + public, got.stdout.split())), {**{a: 'private' for a in private}, **{a: 'public' for a in public}})
        script = functions() + 'for a in "$@"; do if bind_check "$a" 2>/dev/null; then echo ok; else echo bad; fi; done'
        got = subprocess.run(['sh', '-c', script, 'sh', '192.168.1.1', 'fe80::1', '1.2.3', '256.1.1.1', '01.2.3.4', 'lan', '1.2.3.4.'],
                             capture_output=True, text=True)
        self.assertEqual(got.stdout.split(), ['ok', 'ok', 'bad', 'bad', 'bad', 'bad', 'bad'])

    def test_help_names_every_option(self):
        text = self.install('--help').stdout
        for opt in ('--dir', '--branch', '--ref', '--postgres', '--localhost', '--port', '--auth-domain', '--no-start', '--auto-update', '--features',
                    '--display-name', '--logo', '--site-name', '--admin-user', '--admin-email', '--interactive', '--non-interactive', '--plain',
                    '--edge', '--domain', '--bind', '--edge-public'):
            self.assertIn(opt, text)
        self.assertIn('STORAGEFORGE_ADMIN_PASSWORD', text)

    def test_interactive_without_a_terminal_says_so(self):
        got = self.install('--interactive', STORAGEFORGE_TTY=str(self.tmp / 'no-such-tty'))
        self.assertEqual(got.returncode, 1)
        self.assertIn('needs a terminal', got.stderr)

    def test_the_installer_and_the_server_name_the_same_features(self):
        from storageforge_index import features
        text = INSTALL.read_text()
        listed = re.search(r"^FEATURES='([^']*)'", text, re.M).group(1).split()
        self.assertEqual(listed, list(features.SWITCHABLE), 'the same names, in the same order')
        for name in listed:
            self.assertEqual(set(features.SWITCHABLE[name]['needs']), set(subprocess.run(
                ['sh', '-c', functions() + f'\nfeature_needs {name}'], capture_output=True, text=True).stdout.split()), name)
        defaults = re.search(r"^FEATURES_DEFAULT='([^']*)'", text, re.M).group(1).split()
        self.assertLessEqual(set(defaults), set(listed))


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux', 'needs git, sh and Linux')
class NonInteractive(Base):
    def test_without_the_new_options_nothing_new_is_done(self):
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), [], 'no features, site or user commands')
        self.assertNotIn('STORAGEFORGE_FEATURES', '\n'.join(self.dotenv()))
        self.assertIn('2. Make the first admin:', got.stdout)
        self.assertIn('user add admin', got.stdout)

    def test_every_new_option_reaches_the_running_app(self):
        got = self.install('--dir', str(self.dir), '--features', 'moves,backups,workloads,toolbox,hostlogs', '--display-name', "Bob's Lab",
                           '--logo', str(self.logo), '--admin-user', 'alice', '--admin-email', 'alice@example.org', '--port', '9443',
                           STORAGEFORGE_ADMIN_PASSWORD='correct horse battery')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('STORAGEFORGE_FEATURES=backups,moves,workloads,toolbox,hostlogs', self.dotenv())
        self.assertIn('STORAGEFORGE_HTTPS_PORT=9443', self.dotenv())
        self.assertEqual(self.sf_calls(), [
            'features --help', 'features set backups,moves,workloads,toolbox,hostlogs', 'site show',
            "site init --name Bob's Lab --display-name Bob's Lab --logo /tmp/sf-logo.svg",
            'user add alice --role admin'])
        self.assertIn('compose exec -T storageforge sh -c cat > "$1" sh /tmp/sf-logo.svg', self.calls())
        self.assertEqual((self.tmp / 'logo').read_text(), self.logo.read_text(), 'the logo went in on stdin')
        self.assertEqual((self.tmp / 'password').read_text(), 'correct horse battery\n', 'the password on stdin')
        self.assertNotIn('correct horse', '\n'.join(self.calls()), 'never on a command line')
        self.assertNotIn('correct horse', got.stdout + got.stderr)
        self.assertIn('2. Sign in as alice', got.stdout)
        self.assertNotIn('user add admin', got.stdout)

    def test_none_turns_every_feature_off_and_all_turns_them_on(self):
        self.assertEqual(self.install('--dir', str(self.dir), '--features', 'none').returncode, 0)
        self.assertIn('STORAGEFORGE_FEATURES=none', self.dotenv())
        self.assertIn('features set none', self.sf_calls())
        self.assertEqual(self.install('--dir', str(self.dir), '--features', 'all').returncode, 0)
        self.assertIn('STORAGEFORGE_FEATURES=' + ','.join(ALL), self.dotenv())

    def test_the_authelia_hook_makes_the_admin_there_when_the_version_has_it(self):
        self.authelia_release('0.8.0')
        got = self.install('--dir', str(self.dir), '--admin-user', 'alice', '--admin-email', 'alice@example.org',
                           STORAGEFORGE_ADMIN_PASSWORD='correct horse battery')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['authelia user add alice --role admin --email alice@example.org --password-stdin'],
                         'exactly that: no init (the entrypoint runs it) and no local user add')
        self.assertEqual((self.tmp / 'password').read_text(), 'correct horse battery\n', 'the password on stdin')
        self.assertNotIn('correct horse', '\n'.join(self.calls()) + got.stdout + got.stderr)
        env = self.dotenv()
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=sf.home.lan', env, "the machine's full name, as it has a dot")
        self.assertIn('STORAGEFORGE_TLS_NAMES=sf.home.lan', env, 'and in the certificate')
        self.assertIn('compose up -d --build', self.calls())
        self.assertIn('2. Sign in as alice', got.stdout)
        self.assertIn('3. Open https://sf.home.lan:8443', got.stdout)
        self.assertIn('register a second factor', got.stdout)
        self.assertIn('storageforge-index authelia codes', got.stdout)
        self.assertNotIn('authelia migrate', '\n'.join(self.calls()), 'a new installation has no accounts to move')

    def test_with_the_sign_in_service_and_no_password_the_admin_is_left_to_make_there(self):
        self.authelia_release('0.8.0')
        got = self.install('--dir', str(self.dir), '--port', '9443')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), [])
        self.assertIn('storageforge-index authelia user add admin --role admin --email you@example.org', got.stdout)
        self.assertNotIn('storageforge-index user add', got.stdout, 'the old sign-in is gone in this version')
        self.assertIn('3. Open https://sf.home.lan:9443', got.stdout)

    def test_the_auth_domain_option_is_written_and_added_to_the_certificate_s_names(self):
        self.authelia_release('0.8.0')
        got = self.install('--dir', str(self.dir), '--auth-domain', 'Forge.Home.Arpa.', '--no-start')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        env = self.dotenv()
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=forge.home.arpa', env, 'in lower case, without the last dot')
        self.assertIn('STORAGEFORGE_TLS_NAMES=forge.home.arpa', env)
        env_file = self.dir / 'storageforge-indexer' / '.env'
        env_file.write_text(env_file.read_text().replace('STORAGEFORGE_TLS_NAMES=forge.home.arpa', 'STORAGEFORGE_TLS_NAMES=nas.lan,10.0.0.9'))
        got = self.install('--dir', str(self.dir), '--no-start', FQDN='other.example.org')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        env = self.dotenv()
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=forge.home.arpa', env, 'the name .env has is kept over the machine\'s')
        self.assertIn('STORAGEFORGE_TLS_NAMES=nas.lan,10.0.0.9,forge.home.arpa', env, 'added to the names there')
        self.install('--dir', str(self.dir), '--no-start')
        self.assertEqual([line for line in self.dotenv() if line.startswith('STORAGEFORGE_TLS_NAMES=')], ['STORAGEFORGE_TLS_NAMES=nas.lan,10.0.0.9,forge.home.arpa'],
                         'once, however often it runs')

    def test_without_a_name_with_a_dot_it_stops_before_starting(self):
        self.authelia_release('0.8.0')
        got = self.install('--dir', str(self.dir), FQDN='sf')
        self.assertEqual(got.returncode, 1, got.stdout)
        self.assertIn('--auth-domain NAME', got.stderr)
        self.assertNotIn('compose up -d --build', self.calls())
        self.assertNotIn('STORAGEFORGE_AUTH_DOMAIN', '\n'.join(self.dotenv()))
        got = self.install('--dir', str(self.dir), '--auth-domain', 'sf.home.arpa', FQDN='sf')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=sf.home.arpa', self.dotenv())

    def test_a_version_before_the_sign_in_service_is_installed_as_before(self):
        got = self.install('--dir', str(self.dir), '--admin-user', 'alice', STORAGEFORGE_ADMIN_PASSWORD='correct horse battery')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['user add alice --role admin'])
        self.assertNotIn('STORAGEFORGE_AUTH_DOMAIN', '\n'.join(self.dotenv()), 'nothing it would not read, unless given')
        self.assertIn('3. Open https://192.0.2.10:8443', got.stdout)

    def test_an_upgrade_into_the_sign_in_service_moves_the_accounts(self):
        self.assertEqual(self.install('--dir', str(self.dir)).returncode, 0)
        (self.tmp / 'calls').unlink()
        self.authelia_release('0.8.0')
        (self.tmp / 'migrate.json').write_text(json.dumps(MIGRATED, indent=2) + '\n')
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['authelia user list --json', 'authelia migrate --json'], 'the sign-in service has no accounts: moved')
        calls = self.calls()
        self.assertLess(calls.index('compose up -d --build'), calls.index('compose exec -T storageforge storageforge-index authelia migrate --json'))
        self.assertLess(calls.index('compose exec -T storageforge storageforge-index authelia migrate --json'), calls.index('compose restart authelia'),
                        'migrate, then the sign-in service restarted')
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=sf.home.lan', self.dotenv())
        out = got.stdout
        self.assertIn('The accounts moved into the sign-in service: alice, bob, carol.', out)
        self.assertRegex(out, r'could not carry over[^\n]*\n\s+bob, carol\n')
        self.assertIn('storageforge-index authelia user passwd NAME', out)
        self.assertIn('Not moved, as no group gives their role: dave.', out)
        self.assertIn('Security keys registered with the old sign-in cannot move', out)
        self.assertIn('does not name sf.home.lan', out, 'the certificate from before')
        self.assertIn('3. Open https://sf.home.lan:8443', out)
        # an upgrade from a version that already signs in there, with its accounts, moves nothing
        (self.tmp / 'calls').unlink()
        (self.tmp / 'authelia-users').write_text('[\n  {\n    "username": "alice"\n  }\n]\n')
        self.authelia_release('0.8.1')
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['authelia user list --json'])
        self.assertNotIn('compose restart authelia', self.calls())
        self.assertIn('2. The accounts in the sign-in service are kept.', got.stdout)
        self.assertNotIn('does not name', got.stdout)

    def test_an_upgrade_that_stopped_half_way_still_moves_the_accounts(self):
        """The first run stopped after the new release was checked out (here: no sign-in name), so the next one starts from a
        checkout that already signs in at the sign-in service: the accounts are moved all the same, as it has none."""
        self.assertEqual(self.install('--dir', str(self.dir)).returncode, 0)
        self.authelia_release('0.8.0')
        stopped = self.install('--dir', str(self.dir), FQDN='sf')
        self.assertEqual(stopped.returncode, 1)
        self.assertIn('--auth-domain NAME', stopped.stderr)
        (self.tmp / 'calls').unlink()
        (self.tmp / 'migrate.json').write_text(json.dumps(MIGRATED, indent=2) + '\n')
        got = self.install('--dir', str(self.dir), '--auth-domain', 'sf.home.arpa', FQDN='sf')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('authelia migrate --json', self.sf_calls())
        self.assertIn('compose restart authelia', self.calls())

    def test_a_move_that_fails_says_how_to_do_it_by_hand(self):
        self.assertEqual(self.install('--dir', str(self.dir)).returncode, 0)
        self.authelia_release('0.8.0')
        got = self.install('--dir', str(self.dir))           # no migrate.json: the stand-in's cat fails
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('the accounts could not be moved', got.stderr)
        self.assertIn('authelia migrate', got.stderr)

    def test_an_admin_without_a_password_is_left_to_do_by_hand(self):
        got = self.install('--dir', str(self.dir), '--admin-user', 'alice')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('without STORAGEFORGE_ADMIN_PASSWORD', got.stderr)
        self.assertIn('user add alice', got.stdout)
        self.assertNotIn('user add alice --role admin', self.sf_calls())
        self.assertIn('12 characters', self.install('--dir', str(self.dir), '--admin-user', 'alice', STORAGEFORGE_ADMIN_PASSWORD='short').stderr)

    def test_with_options_a_terminal_asks_nothing(self):
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--dir', str(self.dir), '--no-start'], self.env(TERM='xterm'), [])
        self.assertEqual(code, 0, shown)
        self.assertNotRegex(shown, r'(?m)^== ')
        self.assertNotIn('Answer', shown)
        self.assertEqual(self.sf_calls(), [])


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and shutil.which('stty') and os.uname().sysname == 'Linux', 'needs git, sh, stty and Linux')
class PlainQuestions(Base):
    def test_a_whole_install_answered_at_the_terminal(self):
        steps = [
            (r'== Install location ==[\s\S]*Answer \(Enter for ' + re.escape(str(self.dir)) + r'\): ', ''),
            (r'== Branch ==[\s\S]*Choose 1 to 6 \(Enter for 1\): ', ''),
            (r'== Database ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '3'),        # not a choice: asked again
            (r'Not one of the choices[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '2'),
            (r'== Port ==[\s\S]*Answer \(Enter for 8443\): ', '9443'),
            (r'== Network ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '2'),
            (r'== Display name ==[\s\S]*Answer \(Enter for none\): ', 'Acme Lab'),
            (r'== Logo ==[\s\S]*Answer \(Enter for none\): ', str(self.logo)),
            (r'== Sign-in name ==[\s\S]*https://NAME:9443[\s\S]*Answer \(Enter for sf\.home\.lan\): ', 'Lab.Example.ORG'),
            (r'== First admin ==[\s\S]*Answer \(Enter for none\): ', 'alice'),
            (r'== Email ==[\s\S]*Answer \(Enter for none\): ', 'alice@example.org'),
            (r'== Password ==[\s\S]*not shown as you type\): ', 'short'),
            (r'12 characters or more[\s\S]*not shown as you type\): ', 'correct horse battery'),
            (r'same password again[\s\S]*not shown as you type\): ', 'correct horse battery'),
            (r'== Automatic updates ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
            (r'== Features ==[\s\S]*10\) \[off\] Agent[\s\S]*press Enter to keep these: ', '5 10'),
            (r'5\) \[off\] Workloads[\s\S]*10\) \[on \] Agent[\s\S]*press Enter to keep these: ', ''),
            (r'toolbox needs workloads[\s\S]*press Enter to keep these: ', '6'),
            (r'6\) \[off\] Toolbox[\s\S]*press Enter to keep these: ', ''),
            (r'== Summary ==[\s\S]*Choose 1 to 3 \(Enter for 1\): ', ''),
        ]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        self.assertNotIn('correct horse', shown, 'the password is never shown, not even as it is typed')
        env = self.dotenv()
        for line in ('STORAGEFORGE_HTTPS_PORT=9443', 'STORAGEFORGE_HTTPS_BIND=127.0.0.1', 'STORAGEFORGE_UPDATE_CHANNEL=main',
                     'COMPOSE_FILE=docker-compose.yml:docker-compose.postgres.yml',
                     'STORAGEFORGE_FEATURES=backups,moves,schedule,planner,network,hostlogs,agent'):
            self.assertIn(line, env)
        self.assertEqual(git(self.dir, 'describe', '--tags', '--exact-match', 'HEAD').strip(), 'v0.7.0', 'the latest release')
        self.assertEqual(self.sf_calls(), [
            'features --help', 'features set backups,moves,schedule,planner,network,hostlogs,agent', 'site show',
            'site init --name Acme Lab --display-name Acme Lab --logo /tmp/sf-logo.svg', 'user add alice --role admin'])
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=lab.example.org', env, 'given, so written for the next version')
        self.assertEqual((self.tmp / 'password').read_text(), 'correct horse battery\n')
        self.assertEqual([c for c in self.calls() if c.startswith('systemctl')], [], 'automatic updates were left off')
        summary = shown[shown.index('== Summary =='):]
        for text in (f'Install into:     {self.dir}', 'Edition:        the latest release of main', 'Database:       PostgreSQL',
                     'Web UI:         port 9443, this machine only (127.0.0.1)', 'Sign-in name:   lab.example.org',
                     f'Display name:   Acme Lab, logo {self.logo}',
                     'First admin:    alice (alice@example.org)', 'Auto updates:   off',
                     'Features on:    Backup jobs, Moves, Schedule, Planner, Network devices, Host logs, Agent'):
            self.assertIn(text, summary)
        again = (f"curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --non-interactive --dir {self.dir} "
                 f"--postgres --localhost --port 9443 --auth-domain lab.example.org --display-name 'Acme Lab' --logo {self.logo} --admin-user alice --admin-email alice@example.org "
                 "--features backups,moves,schedule,planner,network,hostlogs,agent")
        self.assertIn(again, summary)
        self.assertIn('STORAGEFORGE_ADMIN_PASSWORD', summary)
        self.assertIn('2. Sign in as alice', shown)

    def test_stopping_at_the_summary_changes_nothing(self):
        steps = [(r'Answer \(Enter for ' + re.escape(str(self.dir)) + r'\): ', ''), (r'Choose 1 to 6', ''), (r'Choose 1 to 2', ''),
                 (r'Answer \(Enter for 8443\)', ''), (r'Choose 1 to 2', ''), (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== First admin ==[\s\S]*Answer', ''), (r'== Automatic updates ==[\s\S]*Choose 1 to 2', '2'),
                 (r'press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain'], self.env(TERM='xterm'), steps)
        self.assertEqual(code, 1, shown)
        self.assertIn('nothing was installed or changed', shown)
        self.assertIn('First admin:    none now', shown)
        self.assertIn('Auto updates:   on, each hour', shown)
        self.assertIn('--auto-update --features backups,moves,schedule,planner,workloads,toolbox,network,hostlogs', shown)
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.calls(), ['info', 'compose version', 'info --format {{.DockerRootDir}}'], 'only the checks of what it needs')

    def test_the_edge_controller_alone_asks_its_domain_and_address_and_refuses_a_public_one(self):
        # the proxy branch, with SF Edge's compose file
        git(self.upstream, 'checkout', '-q', '-b', 'proxy')
        (self.upstream / 'storageforge-indexer' / 'docker-compose.edge.yml').write_text('services: {}\n')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', 'edge')
        git(self.upstream, 'checkout', '-q', 'main')
        steps = [
            (r'== Install location ==[\s\S]*Answer \(Enter for ' + re.escape(str(self.dir)) + r'\): ', ''),
            (r'== Branch ==[\s\S]*6\) Edge controller only \(standalone\)[\s\S]*Choose 1 to 6 \(Enter for 1\): ', '6'),
            (r'== Edge domain ==[\s\S]*Answer \(Enter for [^)]*\): ', 'edge'),
            (r'with a dot in it[\s\S]*== Edge domain ==[\s\S]*Answer \(Enter for [^)]*\): ', 'edge.example.net'),
            (r'== Edge address ==[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', '8.8.8.8'),
            (r'8\.8\.8\.8 is a public address[\s\S]*never on the internet[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', '0.0.0.0'),
            (r'every address of this machine[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', '192.168.1.10'),
            (r'== Port ==[\s\S]*Answer \(Enter for 8470\): ', ''),
            (r'== Summary ==[\s\S]*Choose 1 to 3 \(Enter for 1\): ', ''),
        ]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        for asked in ('== Database ==', '== Network ==', '== Display name ==', '== First admin ==', '== Automatic updates ==', '== Features =='):
            self.assertNotIn(asked, shown, 'the StorageForge stack\'s questions')
        summary = shown[shown.index('== Summary =='):]
        for text in ("Edition:        SF Edge's controller alone, the newest commit of proxy", 'Edge domain:    edge.example.net',
                     'Edge page:      192.168.1.10, port 8470'):
            self.assertIn(text, summary)
        again = (f"curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --non-interactive --dir {self.dir} "
                 "--edge --branch proxy --domain edge.example.net --bind 192.168.1.10\n")
        self.assertIn(again, summary)
        env = self.dotenv()
        for line in ('STORAGEFORGE_EDGE_DOMAIN=edge.example.net', 'STORAGEFORGE_EDGE_BIND=192.168.1.10'):
            self.assertIn(line, env)
        self.assertFalse([line for line in env if line.startswith(('STORAGEFORGE_HTTPS_', 'STORAGEFORGE_FEATURES'))], env)
        self.assertEqual(git(self.dir, 'rev-parse', '--abbrev-ref', 'HEAD').strip(), 'proxy')
        self.assertIn('compose -f docker-compose.edge.yml up -d --build', self.calls())
        self.assertEqual(self.sf_calls(), [], 'nothing of the StorageForge stack')
        self.assertIn("SF Edge's controller (proxy) is running", shown)

        # run again: the installation is an edge controller, and its answers are the defaults
        (self.tmp / 'calls').unlink()
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'already holds an installation[\s\S]*Choose 1 to 2', ''),
                 (r'== Branch ==[\s\S]*Choose 1 to 6 \(Enter for 6\): ', ''),
                 (r'== Edge domain ==[\s\S]*Answer \(Enter for edge\.example\.net\): ', ''),
                 (r'== Edge address ==[\s\S]*Answer \(Enter for 192\.168\.1\.10\): ', '127.0.0.1'),
                 (r'== Port ==[\s\S]*Answer \(Enter for 8470\): ', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', '')]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        self.assertIn('Edge page:      127.0.0.1, port 8470, this machine only', shown)
        self.assertIn('STORAGEFORGE_EDGE_BIND=127.0.0.1', self.dotenv())

    def test_an_installation_already_there_is_offered_as_an_upgrade_with_its_settings(self):
        self.assertEqual(self.install('--dir', str(self.dir), '--postgres', '--port', '9000', '--branch', 'main', '--no-start').returncode, 0)
        (self.tmp / 'calls').unlink()
        steps = [(r'== Install location ==[\s\S]*Answer \(Enter for ' + re.escape(str(self.dir)) + r'\): ', ''),
                 (r'already holds an installation[\s\S]*1\) Upgrade it[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
                 (r'== Branch ==[\s\S]*Choose 1 to 6 \(Enter for 2\): ', ''),          # it follows main's head: that is the default
                 (r'== Port ==[\s\S]*Answer \(Enter for 9000\): ', ''),
                 (r'== Network ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
                 (r'== Sign-in name ==[\s\S]*Answer \(Enter for sf\.home\.lan\): ', ''),
                 (r'== Automatic updates ==[\s\S]*Choose', ''),
                 (r'== Features ==[\s\S]*press Enter to keep these: ', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', '')]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        for asked in ('== Database ==', '== Display name ==', '== First admin =='):
            self.assertNotIn(asked, shown, 'an installation keeps these')
        self.assertIn(f'Upgrade into:     {self.dir}', shown)
        self.assertIn('Database:       PostgreSQL (kept)', shown)
        self.assertIn('Updating', shown)
        self.assertIn('STORAGEFORGE_HTTPS_PORT=9000', self.dotenv())
        self.assertIn('Sign-in name:   sf.home.lan', shown, 'asked of an upgrade too')

    def test_without_a_name_with_a_dot_the_sign_in_name_must_be_typed(self):
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'Choose 1 to 6', ''), (r'Choose 1 to 2', ''),
                 (r'Answer \(Enter for 8443\)', ''), (r'Choose 1 to 2', ''), (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer: ', ''),
                 (r'A name is needed[\s\S]*== Sign-in name ==[\s\S]*Answer: ', '192.168.1.5'),
                 (r'not a name with a dot[\s\S]*== Sign-in name ==[\s\S]*Answer: ', 'nas.home.arpa'),
                 (r'== First admin ==[\s\S]*Answer', ''), (r'== Automatic updates ==[\s\S]*Choose 1 to 2', ''),
                 (r'press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain'], self.env(TERM='xterm', FQDN='nas'), steps)
        self.assertEqual(code, 1, shown)
        self.assertIn('Sign-in name:   nas.home.arpa', shown)
        self.assertIn('--auth-domain nas.home.arpa', shown)


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux', 'needs git, sh and Linux')
class Dialogs(Base):
    """whiptail, and dialog when there is no whiptail: stand-ins that answer by title, so the arguments they were given can be read."""

    def fake(self, name, where):
        (where / name).write_text(FAKE_TUI.replace('PYTHON', sys.executable))
        (where / name).chmod(0o755)

    def answers(self, *lines):
        (self.tmp / 'answers').write_text('\n'.join(lines))

    def tui_calls(self):
        return [json.loads(line) for line in (self.tmp / 'tui-calls').read_text().splitlines()]

    def test_whiptail_asks_each_question_and_installs_what_it_was_told(self):
        self.fake('whiptail', self.bin)
        self.answers('Install location|' + str(self.dir), 'Branch|main', 'Database|sqlite', 'Port|8443', 'Network|all', 'Display name|',
                     'Logo|', 'Sign-in name|sf.home.lan', 'First admin|', 'Automatic updates|off', 'Features|backups moves workloads toolbox', 'Summary|')
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TERM='xterm'), [])
        self.assertEqual(code, 0, shown)
        calls = self.tui_calls()
        self.assertEqual([c[0] for c in calls], ['whiptail'] * 12)
        self.assertEqual(by_title(calls, 'Sign-in name')[-1], 'sf.home.lan', "the machine's name is the default")
        by = {c[c.index('--title') + 1]: c for c in calls}
        menu = by['Branch']
        self.assertEqual(menu[menu.index('--default-item') + 1], 'release')
        self.assertIn('--menu', menu)
        check = by['Features']
        self.assertIn('--separate-output', check)
        i = check.index('agent')
        self.assertEqual((check[i + 2], check[check.index('backups') + 2]), ('OFF', 'ON'), 'pre-ticked: all but the agent and sfnet')
        self.assertEqual(check[check.index('sfnet') + 2], 'OFF')
        self.assertIn('--yes-button', by['Summary'])
        self.assertIn('STORAGEFORGE_FEATURES=backups,moves,workloads,toolbox', self.dotenv())
        self.assertIn('STORAGEFORGE_UPDATE_CHANNEL=main', self.dotenv())
        self.assertEqual(git(self.dir, 'rev-parse', '--abbrev-ref', 'HEAD').strip(), 'main', 'the newest commit of main')
        self.assertIn('--branch main --auth-domain sf.home.lan --features backups,moves,workloads,toolbox', shown, 'the command to do it again')

    def test_a_feature_without_what_it_needs_is_asked_again(self):
        self.fake('whiptail', self.bin)
        self.answers('Install location|' + str(self.dir), 'Branch|release', 'Database|sqlite', 'Port|8443', 'Network|all', 'Display name|',
                     'Logo|', 'Sign-in name|sf.home.lan', 'First admin|', 'Automatic updates|off', 'Features|toolbox', 'Features|',   # the message, then the list again
                     'Features|', 'Summary|')
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--no-start'], self.env(TERM='xterm'), [])
        self.assertEqual(code, 0, shown)
        boxes = [c for c in self.tui_calls() if '--msgbox' in c]
        self.assertEqual(len(boxes), 1)
        self.assertIn('toolbox needs workloads', boxes[0][boxes[0].index('--msgbox') + 1])
        self.assertIn('STORAGEFORGE_FEATURES=none', self.dotenv())

    def test_escape_stops_without_a_change(self):
        self.fake('whiptail', self.bin)
        self.answers('Install location|' + str(self.dir), 'Branch|<esc>')
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TERM='xterm'), [])
        self.assertEqual(code, 1, shown)
        self.assertIn('nothing was installed or changed', shown)
        self.assertFalse(self.dir.exists())

    def test_dialog_when_there_is_no_whiptail(self):
        tools = self.tmp / 'tools'                     # what install.sh runs, and no whiptail
        tools.mkdir()
        for name in ('sh', 'git', 'id', 'uname', 'grep', 'mktemp', 'cat', 'chmod', 'dirname', 'mkdir', 'ls', 'od', 'tr', 'head', 'rm',
                     'install', 'sed', 'awk', 'cut', 'wc', 'tail', 'hostname', 'stty', 'clear', 'echo', 'printf', 'env', 'basename'):
            if shutil.which(name):
                (tools / name).symlink_to(shutil.which(name))
        self.fake('dialog', self.bin)
        self.answers('Install location|' + str(self.dir), 'Branch|release', 'Database|sqlite', 'Port|8443', 'Network|localhost',
                     'Display name|', 'Logo|', 'Sign-in name|sf.home.lan', 'First admin|', 'Automatic updates|off', 'Features|planner', 'Summary|')
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TERM='xterm', PATH=f'{self.bin}:{tools}'), [])
        self.assertEqual(code, 0, shown)
        calls = self.tui_calls()
        self.assertEqual({c[0] for c in calls}, {'dialog'})
        check = next(c for c in calls if '--checklist' in c)
        self.assertEqual(check[check.index('planner') + 2], 'on', 'dialog takes on and off')
        self.assertIn('--yes-label', next(c for c in calls if '--yesno' in c))
        self.assertIn('STORAGEFORGE_HTTPS_BIND=127.0.0.1', self.dotenv())
        self.assertIn('STORAGEFORGE_FEATURES=planner', self.dotenv())


@unittest.skipUnless(shutil.which('sh') and shutil.which('git'), 'needs sh')
class Location(Base):
    def check(self, where, **env):
        script = functions() + f'\nDOCKER={self.bin}/docker\nlocation_check {shlex.quote(str(where))}\nprintf "%s|%s|%s" "$loc_state" "$loc_why" "$loc_low"\n'
        got = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env=self.env(**env))
        self.assertEqual(got.returncode, 0, got.stderr)
        return got.stdout.split('|')

    def test_a_new_folder_an_installation_and_a_folder_of_something_else(self):
        self.assertEqual(self.check(self.tmp / 'a' / 'b' / 'new'), ['new', '', ''])
        (self.tmp / 'old' / '.git').mkdir(parents=True)
        self.assertEqual(self.check(self.tmp / 'old')[0], 'upgrade')
        (self.tmp / 'other').mkdir()
        (self.tmp / 'other' / 'photo.jpg').write_text('x')
        self.assertEqual(self.check(self.tmp / 'other')[0], 'foreign')
        self.assertEqual(self.check(self.logo)[0], 'foreign', 'a file')
        (self.tmp / 'empty').mkdir()
        self.assertEqual(self.check(self.tmp / 'empty')[0], 'new')

    @unittest.skipIf(os.geteuid() == 0, 'root may write anywhere')
    def test_a_folder_it_cannot_write_to(self):
        locked = self.tmp / 'locked'
        locked.mkdir()
        locked.chmod(0o555)
        self.addCleanup(locked.chmod, 0o755)
        state, why, _ = self.check(locked / 'storageforge')
        self.assertEqual(state, 'unwritable')
        self.assertIn(f'cannot write to {locked}', why)
        self.assertIn('run this as root', why)

    def test_little_space_is_said_for_the_folder_and_for_docker(self):
        self.assertIn('only 500 MiB free at', self.check(self.tmp / 'new', FREE_KB='512000')[2])
        _, _, low = self.check(self.tmp / 'new', FREE_KB='2097152', DOCKER_ROOT=str(self.tmp))
        self.assertNotIn('free at', low)
        self.assertIn(f'only 2048 MiB free for Docker at {self.tmp}', low)

    def test_without_questions_a_folder_of_something_else_stops_it_and_little_space_warns(self):
        (self.dir / 'x').mkdir(parents=True)
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 1)
        self.assertIn('is not a StorageForge checkout', got.stderr)
        other = self.home / 'sf2'
        got = self.install('--dir', str(other), '--no-start', FREE_KB='1000')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn('only 0 MiB free', got.stderr)

    def test_the_wizard_refuses_a_folder_it_cannot_use_and_asks_again(self):
        (self.tmp / 'other').mkdir()
        (self.tmp / 'other' / 'photo.jpg').write_text('x')
        steps = [(r'== Install location ==[\s\S]*Answer', str(self.tmp / 'other')),
                 (r'is not empty and holds no installation[\s\S]*Answer', '~/sf-here'),
                 (r'only 0 MiB free at[\s\S]*Yes or no \(Enter for yes\): ', 'n'),
                 (r'== Install location ==[\s\S]*Answer', '\x03')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain'], self.env(FREE_KB='100'), steps)
        self.assertNotEqual(code, 0)
        self.assertIn(f'only 0 MiB free at {self.home}', shown, 'the ~ is the home folder')
        self.assertFalse((self.home / 'sf-here').exists())


@unittest.skipUnless(shutil.which('sh'), 'needs sh')
class Reproduce(unittest.TestCase):
    def reproduce(self, **values):
        base = {'dir': '/opt/storageforge', 'branch': '', 'ref': '', 'postgres': '0', 'localhost': '0', 'port': '', 'auth_domain': '', 'display_name': '',
                'logo': '', 'site_name': '', 'admin_user': '', 'admin_email': '', 'auto': '0', 'features': '', 'start': '1',
                'edge': '0', 'domain': '', 'bind': '', 'edge_public': '0', **values}
        script = functions() + '\n'.join(f'{k}={shlex.quote(v)}' for k, v in base.items()) + '\nreproduce\n'
        got = subprocess.run(['sh', '-c', script], capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)
        return got.stdout.strip()

    def test_the_command_says_every_choice_and_reads_back_as_them(self):
        line = self.reproduce(dir='/srv/my lab', branch='proxy', postgres='1', localhost='1', port='9443', auth_domain='forge.home.arpa', display_name="Bob's Lab",
                              logo='/home/b/logo.svg', admin_user='bob', admin_email='bob@example.org', auto='1', features='backups moves workloads toolbox')
        head = 'curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- '
        self.assertTrue(line.startswith(head), line)
        self.assertEqual(shlex.split(line[len(head):]), [
            '--non-interactive', '--dir', '/srv/my lab', '--branch', 'proxy', '--postgres', '--localhost', '--port', '9443',
            '--auth-domain', 'forge.home.arpa', '--display-name', "Bob's Lab", '--logo', '/home/b/logo.svg', '--admin-user', 'bob', '--admin-email', 'bob@example.org',
            '--auto-update', '--features', 'backups,moves,workloads,toolbox'])

    def test_the_edge_controller_alone(self):
        line = self.reproduce(edge='1', branch='proxy', domain='edge.example.net', bind='fd00::10', port='9470', start='0')
        self.assertEqual(shlex.split(line.split(' | sh -s -- ', 1)[1]), [
            '--non-interactive', '--dir', '/opt/storageforge', '--edge', '--branch', 'proxy', '--port', '9470', '--domain', 'edge.example.net',
            '--bind', 'fd00::10', '--no-start'])
        self.assertTrue(self.reproduce(edge='1', domain='edge.example.net', bind='203.0.113.5', edge_public='1').endswith(
            '--edge --domain edge.example.net --bind 203.0.113.5 --edge-public'))

    def test_the_defaults_are_left_out(self):
        self.assertEqual(self.reproduce(), 'curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- '
                                           '--non-interactive --dir /opt/storageforge')
        self.assertTrue(self.reproduce(features='none', ref='v0.7.0-mcp', start='0').endswith('--ref v0.7.0-mcp --features none --no-start'))

    def test_the_features_are_in_one_order_whatever_order_they_were_given(self):
        script = functions() + 'features_check "toolbox, workloads,moves,backups,toolbox"; features_check all; features_check none'
        got = subprocess.run(['sh', '-c', script + '; features_csv "toolbox workloads backups"'], capture_output=True, text=True)
        self.assertEqual(got.stdout.splitlines(), ['toolbox workloads moves backups', ' '.join(ALL), 'none', 'backups,workloads,toolbox'])


@unittest.skipUnless(shutil.which('shellcheck'), 'shellcheck is not installed (or set it up: docker run koalaman/shellcheck)')
class Shellcheck(unittest.TestCase):
    def test_shellcheck_has_nothing_to_say(self):
        got = subprocess.run(['shellcheck', str(INSTALL)], capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stdout)


if __name__ == '__main__':
    unittest.main()
