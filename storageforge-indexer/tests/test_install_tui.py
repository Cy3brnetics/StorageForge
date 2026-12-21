"""install.sh's questions and the options they stand for: the options checked before anything happens; a whole install with the new
options against a local repository and a stand-in docker (the features, the name and logo, the first admin and its password on stdin,
the Authelia hook: the sign-in name, the admin made in the sign-in service, the accounts moved on an upgrade); the plain numbered questions and whiptail and dialog (stand-ins that answer from a list), each driven through a
pseudo-terminal as a person would; the install location checks; and the command that installs the same way without questions.

Nothing here reaches the real home, Docker or systemd: every run has a temporary HOME, a stand-in docker, df, hostname and systemctl
on its PATH, and clones a repository made in a temporary folder."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import atexit
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import stat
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
env >> "$T/docker-env"
case "$*" in
  "compose exec -T tailscale tailscale --socket=/tmp/tailscaled.sock status --json --peers=false") cat "$T/ts-status" ;;
  "compose exec -T tailscale tailscale --socket=/tmp/tailscaled.sock serve status --json") cat "$T/ts-serve" ;;
  "compose exec -T storageforge storageforge-index authelia --help") [ -e "$T/authelia" ] ;;
  "compose exec -T storageforge storageforge-index authelia user add --help") echo "usage: authelia user add NAME [--role ROLE] [--email EMAIL]" ;;
  "compose exec -T storageforge storageforge-index site show") echo "(no name)  0123abcd" ;;
  *"storageforge-index user add"*|*"authelia user add"*) cat > "$T/password" ;;
  "compose exec -T storageforge storageforge-index authelia migrate --json") cat "$T/migrate.json" ;;
  "compose exec -T storageforge storageforge-index tls state") [ -e "$T/tls-state" ] && cat "$T/tls-state" ;;
  "compose exec -T storageforge storageforge-index setup invite "*) cat "$T/invite-out" ;;
  "compose exec -T storageforge storageforge-index authelia user list --json") if [ -e "$T/authelia-users" ]; then cat "$T/authelia-users"; else echo '[]'; fi ;;
  "compose exec -T storageforge sh -c"*) cat > "$T/logo" ;;
  "info --format"*) [ -z "$DOCKER_ROOT" ] || echo "$DOCKER_ROOT" ;;
esac
'''
# what `tls state` prints on a version with the setup wizard, once init-secrets made the web authority
CA_FP = ':'.join(['4F', '9A'] * 16)
TLS_STATE = json.dumps({'mode': 'authority', 'ca_fingerprint': CA_FP, 'leaf_fingerprint': ':'.join(['11'] * 32), 'names': ['sf.home.lan'],
                        'addresses': ['192.0.2.10'], 'uncovered': [], 'error': None}, indent=2) + '\n'
# and what `setup invite NAME --role admin --qr` prints: the path, the full link, and the link's QR code in half blocks
TOKEN = 'Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eHF1dXg'
INVITE_OUT = (f'invited alice (admin); the link works once, for 7 day(s), and is shown only now\n/invite/{TOKEN}\n'
              f'https://sf.home.lan:9443/invite/{TOKEN}\n█▀▀▀█ ▄\n█▄▄▄█ ▀\n')
# a stand-in for hostname: this machine's full name is $FQDN (sf.home.lan unless the test says), its address 192.0.2.10
FAKE_HOSTNAME = '#!/bin/sh\ncase "$1" in -f) echo "${FQDN-sf.home.lan}" ;; -I) echo "192.0.2.10 " ;; *) echo sf ;; esac\n'
# a sign-in service release's compose file: what install.sh looks for to know the version signs in there
AUTH_COMPOSE = 'services:\n  storageforge:\n    environment:\n      STORAGEFORGE_AUTH_DOMAIN: ${STORAGEFORGE_AUTH_DOMAIN:?set it}\n'
MIGRATED = {'moved': ['alice', 'bob', 'carol'], 'kept_hash': ['alice'], 'needs_password': ['bob', 'carol'], 'skipped': [],
            'no_group': [{'username': 'dave', 'role': 'auditor'}], 'security_keys': {'bob': 1}}
# one that signs people in at more names than one, the tailnet's among them, and has the tailscale container
MANY_COMPOSE = (AUTH_COMPOSE + '      STORAGEFORGE_AUTH_DOMAINS: ${STORAGEFORGE_AUTH_DOMAINS:-}\n      STORAGEFORGE_TS_DOMAIN: ${STORAGEFORGE_TS_DOMAIN:-}\n'
                '  tailscale: {}\n')
# a release's compose file with the tailscale container (docker-compose.yml, service tailscale)
TS_COMPOSE = 'services:\n  storageforge: {}\n  tailscale: {}\n'
TS_KEY = 'tskey-auth-kAbCdEf1CNTRL-0123456789abcdefXYZ'
# what `tailscale status --json --peers=false` and `serve status --json` say once the node has joined and serves the web UI
TS_STATUS = '{\n  "BackendState": "Running",\n  "Self": {\n    "HostName": "lab",\n    "DNSName": "lab.tail1234.ts.net.",\n    "TailscaleIPs": ["100.101.102.103"]\n  }\n}\n'
TS_SERVE = '{"TCP": {"443": {"HTTPS": true}}, "Web": {"lab.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "https+insecure://proxy:8444"}}}}}\n'
# a stand-in for ip: this machine is on a tailnet at $TS_ADDR when the test says so
FAKE_IP = ('#!/bin/sh\ncase "$*" in *tailscale0*) [ -n "$TS_ADDR" ] || exit 1; '
           'echo "5: tailscale0    inet $TS_ADDR/32 scope global tailscale0\\       valid_lft forever preferred_lft forever" ;; esac\n')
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
    """install.sh without its last line (main "$@"): its functions, to call one at a time. Given as a line that reads them from a file,
    as the script is longer than one argument of sh -c may be (128 KiB)."""
    text = INSTALL.read_text()
    fd, path = tempfile.mkstemp(prefix='install-functions-', suffix='.sh')
    with os.fdopen(fd, 'w') as f:
        f.write(text[:text.rindex('main "$@"')])
    atexit.register(os.unlink, path)
    return f'. {shlex.quote(path)}\n'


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
        for name in ('storageforge-update', 'storageforge-update.timer', 'storageforge-edge-update.timer', 'storageforge-update.service',
                     'release_signers'):
            shutil.copy2(HERE / 'docker' / 'update' / name, update)
        init = self.upstream / 'storageforge-indexer' / 'storageforge_index' / '__init__.py'
        init.parent.mkdir(parents=True)
        init.write_text("__version__ = '0.7.0'\n")
        git(self.upstream, 'init', '-q', '-b', 'main')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', '0.7.0')
        git(self.upstream, 'tag', '-a', '-m', '0.7.0', 'v0.7.0')
        for name, body in (('docker', FAKE_DOCKER), ('df', FAKE_DF), ('hostname', FAKE_HOSTNAME), ('systemctl', f'#!/bin/sh\necho "systemctl $*" >> {self.tmp}/calls\n'),
                           ('sudo', '#!/bin/sh\nexit 1\n'), ('sleep', '#!/bin/sh\n'), ('ip', FAKE_IP)):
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

    def tailscale_release(self, version):
        """A release whose compose file has the tailscale container."""
        (self.upstream / 'storageforge-indexer' / 'docker-compose.yml').write_text(TS_COMPOSE)
        (self.upstream / 'storageforge-indexer' / 'storageforge_index' / '__init__.py').write_text(f"__version__ = '{version}'\n")
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', version)
        git(self.upstream, 'tag', '-a', '-m', version, f'v{version}')

    def secret_file(self, name, text, mode=0o600):
        f = self.tmp / name
        f.write_text(text + '\n')
        f.chmod(mode)
        return f

    def sudo_logs(self):
        """sudo as a stand-in that only says what it was asked (the key file stays the test's own)"""
        (self.bin / 'sudo').write_text(f'#!/bin/sh\necho "sudo $*" >> {self.tmp}/calls\n')

    def everything_said(self, got=None):
        """every command line docker was given, the environment it ran in, and what the installer printed"""
        parts = [str(got.stdout) + str(got.stderr)] if got else []
        for name in ('calls', 'docker-env'):
            if (self.tmp / name).exists():
                parts.append((self.tmp / name).read_text())
        return '\n'.join(parts)

    def env(self, **more):
        return {'PATH': f'{self.bin}:{os.environ["PATH"]}', 'HOME': str(self.home), 'T': str(self.tmp), 'TERM': 'dumb',
                'STORAGEFORGE_REPO': str(self.upstream), 'STORAGEFORGE_UNIT_DIR': str(self.units), 'DOCKER_ROOT': '', 'TS_ADDR': '',
                **GIT_ENV, **more}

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
                          (('--auth-domain', 'forge'), 'not a name with a dot'),
                          (('--auth-domains', 'nas.example.org,10.0.0.1'), 'not a name with a dot'),
                          (('--auth-domains', '*.example.org'), 'not a name with a dot'),
                          (('--auth-domains', 'nas.example.org,forge'), 'not a name with a dot'),
                          (('--auth-domains', 'tail1234.ts.net'), 'a whole tailnet'),
                          (('--auth-domains', ','), 'no name was given')):
            got = self.install('--dir', str(self.dir), *args)
            self.assertEqual(got.returncode, 1, args)
            self.assertIn(why, got.stderr, args)
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.calls(), [], 'not even docker was asked')
        big = self.tmp / 'big.png'
        big.write_bytes(b'\0' * 300000)
        self.assertIn('larger than 256 KiB', self.install('--logo', str(big)).stderr)

    def test_the_edge_controller_takes_none_of_the_stacks_options_and_no_public_address(self):
        for args, why in ((('--edge', '--display-name', 'Lab'), 'for the StorageForge stack'),
                          (('--edge', '--tailscale-hostname', 'lab'), 'no Tailscale container'),
                          (('--edge', '--admin-user', 'bad name'), 'account name'),
                          (('--edge', '--features', 'moves'), 'for the StorageForge stack'),
                          (('--edge', '--update-window', '03:00-05:00'), '--update-window is for --auto-update'),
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
        for opt in ('--dir', '--branch', '--ref', '--postgres', '--localhost', '--port', '--auth-domain', '--auth-domains', '--no-start', '--auto-update', '--features',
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
    def test_the_edge_controller_alone_updates_itself_with_its_own_timer(self):
        """issue #20: --edge --auto-update, the same signed-release updater as the stack's, as SF Edge's controller"""
        (self.upstream / 'storageforge-indexer' / 'docker-compose.edge.yml').write_text('services: {}\n')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', 'edge')
        got = self.install('--dir', str(self.dir), '--edge', '--branch', 'main', '--domain', 'edge.example.net', '--auto-update', '--no-start')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        app = self.dir / 'storageforge-indexer'
        service = (self.units / 'storageforge-edge-update.service').read_text().splitlines()
        for line in (f'Environment=STORAGEFORGE_DIR={app}', 'Environment=STORAGEFORGE_UPDATE_CHANNEL=main', 'Environment=STORAGEFORGE_UPDATE_ROLE=edge',
                     f'ExecStart={app}/docker/update/storageforge-update apply'):
            self.assertIn(line, service)
        self.assertFalse([line for line in service if 'WINDOW' in line], 'the controller has no quiet window unless one is given')
        self.assertEqual((self.units / 'storageforge-edge-update.timer').read_text(), (HERE / 'docker/update/storageforge-edge-update.timer').read_text(),
                         'issue #35: SF Edge\'s parts wait longer at random than the stack')
        self.assertEqual([c for c in self.calls() if c.startswith('systemctl')], ['systemctl daemon-reload'])
        self.assertIn('systemctl enable --now storageforge-edge-update.timer', got.stdout)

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
        self.assertEqual(self.sf_calls(), ['tls state', 'authelia user add alice --role admin --email alice@example.org --password-stdin'],
                         'exactly that: no init (the entrypoint runs it) and no local user add, and the web authority\'s state read')
        self.assertEqual((self.tmp / 'password').read_text(), 'correct horse battery\n', 'the password on stdin')
        self.assertNotIn('correct horse', '\n'.join(self.calls()) + got.stdout + got.stderr)
        env = self.dotenv()
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=sf.home.lan', env, "the machine's full name, as it has a dot")
        self.assertIn('STORAGEFORGE_TLS_NAMES=sf.home.lan', env, 'and in the certificate')
        self.assertIn('compose up -d --build', self.calls())
        self.assertLess(self.calls().index('compose exec -T storageforge storageforge-index healthcheck'),
                        self.calls().index('builder prune -f'))
        self.assertIn('2. Sign in as alice', got.stdout)
        self.assertIn('3. Open https://sf.home.lan:8443', got.stdout)
        self.assertIn('register a second factor', got.stdout)
        self.assertIn('storageforge-index authelia codes', got.stdout)
        self.assertNotIn('authelia migrate', '\n'.join(self.calls()), 'a new installation has no accounts to move')

    def test_cache_opt_out_reaches_the_update_service(self):
        answers = self.secret_file('answers', 'prune_build_cache=no')
        got = self.install('--dir', str(self.dir), '--answers', str(answers), '--auto-update')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertNotIn('builder prune -f', self.calls())
        self.assertIn('Environment=STORAGEFORGE_PRUNE_BUILD_CACHE=0', (self.units / 'storageforge-update.service').read_text())

    def test_with_the_sign_in_service_and_no_password_the_admin_is_left_to_make_there(self):
        self.authelia_release('0.8.0')
        got = self.install('--dir', str(self.dir), '--port', '9443')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['tls state'], 'no admin named: no invite')
        self.assertIn('storageforge-index authelia user add admin --role admin --email you@example.org', got.stdout)
        self.assertNotIn('storageforge-index user add', got.stdout, 'the old sign-in is gone in this version')
        self.assertIn('3. Open https://sf.home.lan:9443', got.stdout)

    def test_the_first_admin_without_a_password_starts_from_an_invite_link(self):
        self.authelia_release('0.9.0')
        (self.tmp / 'tls-state').write_text(TLS_STATE)
        (self.tmp / 'invite-out').write_text(INVITE_OUT)
        got = self.install('--dir', str(self.dir), '--admin-user', 'alice', '--admin-email', 'alice@example.org', '--port', '9443')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['tls state', 'setup invite alice --role admin --days 7 --email alice@example.org --qr'],
                         'the locked account and its link, made where `authelia user add` would make the admin: before the sign-in '
                         'service has its first account')
        calls = self.calls()
        self.assertLess(calls.index('compose up -d --build'), calls.index(
            'compose exec -T storageforge storageforge-index setup invite alice --role admin --days 7 --email alice@example.org --qr'))
        out = got.stdout
        self.assertIn(f'2. Make yourself the first admin, alice, with this invite link.', out)
        self.assertIn(f'\n     https://sf.home.lan:9443/invite/{TOKEN}\n', out)
        self.assertIn('\n     █▀▀▀█ ▄\n     █▄▄▄█ ▀\n', out, 'its QR code, as the app drew it')
        self.assertIn('shown on the invite page', out)
        self.assertIn('\n     https://sf.home.lan:9443/ca\n', out, 'where each device gets the authority')
        self.assertIn(f'SHA-256 {CA_FP}', out, "the authority's fingerprint, to compare before trusting it")
        self.assertNotIn('authelia codes', out, 'no code to read from a file on the way in')
        self.assertNotIn('authelia user add', out)
        self.assertNotIn('logs init-secrets', out)
        self.assertNotIn('make the admin yourself', got.stderr)
        self.assertIn('storageforge-index setup invite alice --renew --qr', out, 'a lost or run-out link has a way back')
        # the app named no address: the path it gave, on the sign-in name, and still the way back
        (self.tmp / 'invite-out').write_text(INVITE_OUT.replace(f'https://sf.home.lan:9443/invite/{TOKEN}\n', ''))
        got = self.install('--dir', str(self.home / 'other'), '--admin-user', 'alice', '--port', '9443')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn(f'\n     https://sf.home.lan:9443/invite/{TOKEN}\n', got.stdout)
        self.assertIn('no QR code', got.stdout)
        self.assertIn('setup invite alice --renew --qr', got.stdout)
        self.assertIn('named no address', got.stderr)

    def test_without_an_admin_named_the_steps_make_one_from_an_invite_link(self):
        self.authelia_release('0.9.0')
        (self.tmp / 'tls-state').write_text(TLS_STATE)
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['tls state'], 'nothing made without a name: the steps say how')
        out = got.stdout
        self.assertIn('2. Make the first admin from an invite link', out)
        self.assertIn('docker compose exec storageforge storageforge-index setup invite admin --role admin --qr\n', out)
        self.assertIn('setup invite admin --renew --qr', out)
        self.assertNotIn('authelia user add', out)
        self.assertNotIn('authelia codes', out)
        self.assertIn('Once the invite is done, sign in there as admin.', out)

    def test_with_a_password_the_last_steps_say_where_the_authority_and_the_code_are(self):
        self.authelia_release('0.9.0')
        (self.tmp / 'tls-state').write_text(TLS_STATE)
        got = self.install('--dir', str(self.dir), '--admin-user', 'alice', STORAGEFORGE_ADMIN_PASSWORD='correct horse battery')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.sf_calls(), ['tls state', 'authelia user add alice --role admin --password-stdin'])
        out = got.stdout
        self.assertIn('2. Sign in as alice', out)
        self.assertIn('register a second factor', out)
        self.assertIn('https://sf.home.lan:8443/account/code', out)
        self.assertIn('storageforge-index authelia codes', out, 'the shell, as a fallback')
        self.assertIn('\n     https://sf.home.lan:8443/ca\n', out)
        self.assertIn(f'SHA-256 {CA_FP}', out)
        self.assertNotIn('/invite/', out)

    def test_an_invite_that_cannot_be_made_leaves_the_admin_to_make_by_hand(self):
        self.authelia_release('0.9.0')
        (self.tmp / 'tls-state').write_text(TLS_STATE)                 # no invite-out: the stand-in's cat fails
        got = self.install('--dir', str(self.dir), '--admin-user', 'alice')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('no invite link could be made for alice', got.stderr)
        self.assertIn('storageforge-index setup invite alice --role admin --qr', got.stdout, 'an invite made by hand instead')
        self.assertIn('storageforge-index setup invite alice --renew --qr', got.stdout, 'or a new link, when the account is an invite already')
        self.assertNotIn('authelia user add', got.stdout, 'it would fail for an account an invite made')
        # a version before the setup wizard (no `tls state`): no invite asked for, and the steps as they were
        (self.tmp / 'tls-state').unlink()
        (self.tmp / 'calls').unlink()
        got = self.install('--dir', str(self.home / 'other'), '--admin-user', 'bob')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertNotIn('setup invite bob --role admin --qr', self.sf_calls())
        self.assertIn('storageforge-index authelia user add bob --role admin', got.stdout)
        self.assertIn('logs init-secrets | grep -i fingerprint', got.stdout)
        # an upgrade keeps its accounts: no invite is made on it, whatever --admin-user says
        (self.tmp / 'tls-state').write_text(TLS_STATE)
        (self.tmp / 'invite-out').write_text(INVITE_OUT)
        (self.tmp / 'authelia-users').write_text('[{"username": "admin"}]\n')
        (self.tmp / 'calls').unlink()
        got = self.install('--dir', str(self.dir), '--admin-user', 'carol')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual([c for c in self.sf_calls() if c.startswith('setup ')], [])
        self.assertNotIn('/invite/', got.stdout)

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
        self.assertEqual(self.sf_calls(), ['authelia user list --json', 'tls state', 'authelia migrate --json'], 'the sign-in service has no accounts: moved')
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
        self.assertEqual(self.sf_calls(), ['authelia user list --json', 'tls state'])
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
            (r'== Branch ==[\s\S]*Choose 1 to 7 \(Enter for 1\): ', ''),
            (r'== Database ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '3'),        # not a choice: asked again
            (r'Not one of the choices[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '2'),
            (r'== Port ==[\s\S]*Answer \(Enter for 8443\): ', '9443'),
            (r'== Network ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '2'),
            (r'== Tailscale ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
            (r'== Display name ==[\s\S]*Answer \(Enter for none\): ', 'Acme Lab'),
            (r'== Logo ==[\s\S]*Answer \(Enter for none\): ', str(self.logo)),
            (r'== Sign-in name ==[\s\S]*https://NAME:9443[\s\S]*Answer \(Enter for sf\.home\.lan\): ', 'Lab.Example.ORG'), (r'== More sign-in names ==[\s\S]*Answer', ''),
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
            (r'== Answers file ==[\s\S]*Answer \(Enter for none\): ', str(self.tmp / 'answers.txt')),
        ]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        self.assertNotIn('correct horse', shown, 'the password is never shown, not even as it is typed')
        written = (self.tmp / 'answers.txt').read_text()
        self.assertNotIn('correct horse', written, 'nor written to the answers file')
        self.assertEqual(stat.S_IMODE((self.tmp / 'answers.txt').stat().st_mode), 0o600)
        for line in (f'dir={self.dir}', 'branch=release', 'postgres=yes', 'localhost=yes', 'port=9443', 'auth_domain=lab.example.org',
                     'display_name=Acme Lab', f'logo={self.logo}', 'admin_user=alice', 'admin_email=alice@example.org', '#admin_password_file=/root/storageforge-admin-password',
                     'features=backups,moves,schedule,planner,network,hostlogs,agent', 'auto_update=no', 'tailscale=no'):
            self.assertIn(line, written.splitlines())
        self.assertIn(f'--answers {self.tmp}/answers.txt --non-interactive', shown)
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
                     'Web UI:         port 9443, this machine only (127.0.0.1)', 'Tailscale:      no', 'Sign-in name:   lab.example.org',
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
        steps = [(r'Answer \(Enter for ' + re.escape(str(self.dir)) + r'\): ', ''), (r'Choose 1 to 7', ''), (r'Choose 1 to 2', ''),
                 (r'Answer \(Enter for 8443\)', ''), (r'Choose 1 to 2', ''), (r'== Tailscale ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== More sign-in names ==[\s\S]*Answer', ''), (r'== First admin ==[\s\S]*Answer', ''), (r'== Automatic updates ==[\s\S]*Choose 1 to 2', '2'),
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
            (r'== Branch ==[\s\S]*7\) Edge controller only \(standalone\)[\s\S]*Choose 1 to 7 \(Enter for 1\): ', '7'),
            (r'== Edge domain ==[\s\S]*Answer \(Enter for [^)]*\): ', 'edge'),
            (r'with a dot in it[\s\S]*== Edge domain ==[\s\S]*Answer \(Enter for [^)]*\): ', 'edge.example.net'),
            (r'== Edge address ==[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', '8.8.8.8'),
            (r'8\.8\.8\.8 is a public address[\s\S]*never on the internet[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', '0.0.0.0'),
            (r'every address of this machine[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', '192.168.1.10'),
            (r'== Port ==[\s\S]*Answer \(Enter for 8470\): ', ''),
            (r'== First admin ==[\s\S]*Answer \(Enter for none\): ', 'alice'),
            (r"== Email ==[\s\S]*the sign-in service of SF Edge[\s\S]*Answer \(Enter for none\): ", ''),
            (r'== Password ==[\s\S]*not shown as you type\): ', 'correct horse battery'),
            (r'same password again[\s\S]*not shown as you type\): ', 'correct horse battery'),
            (r'== Summary ==[\s\S]*Choose 1 to 3 \(Enter for 1\): ', ''),
            (r'== Answers file ==[\s\S]*Answer', str(self.tmp / 'edge.answers')),
        ]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        for asked in ('== Database ==', '== Network ==', '== Tailscale ==', '== Display name ==', '== Automatic updates ==', '== Features =='):
            self.assertNotIn(asked, shown, 'the StorageForge stack\'s questions')
        self.assertNotIn('correct horse', shown + self.everything_said())
        self.assertEqual((self.tmp / 'password').read_text(), 'correct horse battery\n', 'the password on stdin')
        self.assertIn('compose -f docker-compose.edge.yml exec -T edge storageforge-edge authelia user add alice --role admin --password-stdin', self.calls())
        self.assertIn('2. Sign in as alice', shown)
        self.assertIn('authelia codes', shown, 'the second factor is still said')
        self.assertIn('First admin:    alice', shown)
        written = (self.tmp / 'edge.answers').read_text().splitlines()
        for line in ('edge=yes', 'branch=proxy', 'domain=edge.example.net', 'bind=192.168.1.10', 'admin_user=alice'):
            self.assertIn(line, written)
        self.assertFalse([line for line in written if line.startswith(('postgres', 'features', 'tailscale', 'auto_update'))], written)
        summary = shown[shown.index('== Summary =='):]
        for text in ("Edition:        SF Edge's controller alone, the newest commit of proxy", 'Edge domain:    edge.example.net',
                     'Edge page:      192.168.1.10, port 8470'):
            self.assertIn(text, summary)
        again = (f"curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --non-interactive --dir {self.dir} "
                 "--edge --branch proxy --domain edge.example.net --bind 192.168.1.10 --admin-user alice\n")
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
                 (r'== Branch ==[\s\S]*Choose 1 to 7 \(Enter for 7\): ', ''),
                 (r'== Edge domain ==[\s\S]*Answer \(Enter for edge\.example\.net\): ', ''),
                 (r'== Edge address ==[\s\S]*Answer \(Enter for 192\.168\.1\.10\): ', '127.0.0.1'),
                 (r'== Port ==[\s\S]*Answer \(Enter for 8470\): ', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', ''),
                 (r'== Answers file ==[\s\S]*Answer', '')]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        self.assertNotIn('== First admin ==', shown, 'an installation has its accounts')
        self.assertIn('Edge page:      127.0.0.1, port 8470, this machine only', shown)
        self.assertIn('STORAGEFORGE_EDGE_BIND=127.0.0.1', self.dotenv())

    def test_the_edge_page_is_offered_on_this_machine_s_tailnet_address(self):
        git(self.upstream, 'checkout', '-q', '-b', 'proxy')
        (self.upstream / 'storageforge-indexer' / 'docker-compose.edge.yml').write_text('services: {}\n')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', 'edge')
        git(self.upstream, 'checkout', '-q', 'main')
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'== Branch ==[\s\S]*Choose 1 to 7', '7'),
                 (r'== Edge domain ==[\s\S]*Answer', 'edge.example.net'),
                 (r"== Edge address ==[\s\S]*2\) 100\.101\.102\.103: this machine's Tailscale address[\s\S]*Choose 1 to 3 \(Enter for 1\): ", '2'),
                 (r'== Port ==[\s\S]*Answer', ''), (r'== First admin ==[\s\S]*Answer', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TS_ADDR='100.101.102.103'), steps)
        self.assertEqual(code, 1, shown)
        self.assertIn('Edge page:      100.101.102.103, port 8470', shown)
        self.assertIn('--bind 100.101.102.103', shown)

    def test_a_public_tailnet_address_is_not_offered_for_the_edge_page(self):
        # Headscale and other coordination servers may hand out any range: a public one goes through the public-address check
        git(self.upstream, 'checkout', '-q', '-b', 'proxy')
        (self.upstream / 'storageforge-indexer' / 'docker-compose.edge.yml').write_text('services: {}\n')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', 'edge')
        git(self.upstream, 'checkout', '-q', 'main')
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'== Branch ==[\s\S]*Choose 1 to 7', '7'),
                 (r'== Edge domain ==[\s\S]*Answer', 'edge.example.net'),
                 (r'== Edge address ==[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', '203.0.113.5'),
                 (r'203\.0\.113\.5 is a public address[\s\S]*== Edge address ==[\s\S]*Answer \(Enter for 127\.0\.0\.1\): ', ''),
                 (r'== Port ==[\s\S]*Answer', ''), (r'== First admin ==[\s\S]*Answer', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TS_ADDR='203.0.113.5'), steps)
        self.assertEqual(code, 1, shown)
        self.assertNotIn("this machine's Tailscale address", shown)
        self.assertNotIn('--bind 203.0.113.5', shown)

    def test_an_installation_already_there_is_offered_as_an_upgrade_with_its_settings(self):
        self.assertEqual(self.install('--dir', str(self.dir), '--postgres', '--port', '9000', '--branch', 'main', '--no-start').returncode, 0)
        (self.tmp / 'calls').unlink()
        steps = [(r'== Install location ==[\s\S]*Answer \(Enter for ' + re.escape(str(self.dir)) + r'\): ', ''),
                 (r'already holds an installation[\s\S]*1\) Upgrade it[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
                 (r'== Branch ==[\s\S]*Choose 1 to 7 \(Enter for 2\): ', ''),          # it follows main's head: that is the default
                 (r'== Port ==[\s\S]*Answer \(Enter for 9000\): ', ''),
                 (r'== Network ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
                 (r'== Tailscale ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
                 (r'== Sign-in name ==[\s\S]*Answer \(Enter for sf\.home\.lan\): ', ''), (r'== More sign-in names ==[\s\S]*Answer', ''),
                 (r'== Automatic updates ==[\s\S]*Choose', ''),
                 (r'== Features ==[\s\S]*press Enter to keep these: ', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', ''),
                 (r'== Answers file ==[\s\S]*Answer', '')]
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
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'Choose 1 to 7', ''), (r'Choose 1 to 2', ''),
                 (r'Answer \(Enter for 8443\)', ''), (r'Choose 1 to 2', ''), (r'== Tailscale ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer: ', ''),
                 (r'A name is needed[\s\S]*== Sign-in name ==[\s\S]*Answer: ', '192.168.1.5'),
                 (r'not a name with a dot[\s\S]*== Sign-in name ==[\s\S]*Answer: ', 'nas.home.arpa'), (r'== More sign-in names ==[\s\S]*Answer', ''),
                 (r'== First admin ==[\s\S]*Answer', ''), (r'== Automatic updates ==[\s\S]*Choose 1 to 2', ''),
                 (r'press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain'], self.env(TERM='xterm', FQDN='nas'), steps)
        self.assertEqual(code, 1, shown)
        self.assertIn('Sign-in name:   nas.home.arpa', shown)
        self.assertIn('--auth-domain nas.home.arpa', shown)

    def test_an_empty_password_gives_the_admin_an_invite_link(self):
        self.authelia_release('0.9.0')
        (self.tmp / 'tls-state').write_text(TLS_STATE)
        (self.tmp / 'invite-out').write_text(INVITE_OUT.replace(':9443', ':8443'))
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'Choose 1 to 7', ''), (r'Choose 1 to 2', ''),
                 (r'Answer \(Enter for 8443\)', ''), (r'Choose 1 to 2', ''), (r'== Tailscale ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== More sign-in names ==[\s\S]*Answer', ''),
                 (r'== First admin ==[\s\S]*Answer', 'alice'), (r'== Email ==[\s\S]*Answer', ''),
                 (r'== Password ==[\s\S]*leave it empty[\s\S]*not shown as you type\): ', ''),
                 (r'== Automatic updates ==[\s\S]*Choose 1 to 2', ''),
                 (r'press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', ''), (r'== Answers file ==[\s\S]*Answer', '')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain'], self.env(TERM='xterm'), steps)
        self.assertEqual(code, 0, shown)
        self.assertIn('First admin:    alice, who chooses a password through an invite link (on a version with invites', shown)
        self.assertNotIn("with the admin's password in STORAGEFORGE_ADMIN_PASSWORD", shown)
        self.assertEqual(self.sf_calls()[-1], 'setup invite alice --role admin --days 7 --qr')
        self.assertIn(f'https://sf.home.lan:8443/invite/{TOKEN}', shown)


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
        self.answers('Install location|' + str(self.dir), 'Branch|main', 'Database|sqlite', 'Port|8443', 'Network|all', 'Tailscale|no', 'Display name|',
                     'Logo|', 'Sign-in name|sf.home.lan', 'More sign-in names|', 'First admin|', 'Automatic updates|off', 'Features|backups moves workloads toolbox', 'Summary|',
                     'Answers file|')
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TERM='xterm'), [])
        self.assertEqual(code, 0, shown)
        calls = self.tui_calls()
        self.assertEqual([c[0] for c in calls], ['whiptail'] * 15)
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
        self.answers('Install location|' + str(self.dir), 'Branch|release', 'Database|sqlite', 'Port|8443', 'Network|all', 'Tailscale|no', 'Display name|',
                     'Logo|', 'Sign-in name|sf.home.lan', 'More sign-in names|', 'First admin|', 'Automatic updates|off', 'Features|toolbox', 'Features|',   # the message, then the list again
                     'Features|', 'Summary|', 'Answers file|')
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

    def test_cancel_at_the_answers_file_question_still_installs(self):
        # asked after Install was chosen: Cancel or Escape there means no file
        for key in ('<no>', '<esc>'):
            shutil.rmtree(self.dir, True)
            self.fake('whiptail', self.bin)
            self.answers('Install location|' + str(self.dir), 'Branch|release', 'Database|sqlite', 'Port|8443', 'Network|all', 'Tailscale|no',
                         'Display name|', 'Logo|', 'Sign-in name|sf.home.lan', 'More sign-in names|', 'First admin|', 'Automatic updates|off', 'Features|planner', 'Summary|',
                         'Answers file|' + key)
            code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TERM='xterm'), [])
            self.assertEqual(code, 0, shown)
            self.assertNotIn('nothing was installed or changed', shown, key)
            self.assertIn('STORAGEFORGE_FEATURES=planner', self.dotenv())
            self.assertIn('is running in', shown)

    def test_dialog_when_there_is_no_whiptail(self):
        tools = self.tmp / 'tools'                     # what install.sh runs, and no whiptail
        tools.mkdir()
        for name in ('sh', 'git', 'id', 'uname', 'grep', 'mktemp', 'cat', 'chmod', 'dirname', 'mkdir', 'ls', 'od', 'tr', 'head', 'rm',
                     'install', 'sed', 'awk', 'cut', 'wc', 'tail', 'hostname', 'stty', 'clear', 'echo', 'printf', 'env', 'basename'):
            if shutil.which(name):
                (tools / name).symlink_to(shutil.which(name))
        self.fake('dialog', self.bin)
        self.answers('Install location|' + str(self.dir), 'Branch|release', 'Database|sqlite', 'Port|8443', 'Network|localhost', 'Tailscale|no',
                     'Display name|', 'Logo|', 'Sign-in name|sf.home.lan', 'More sign-in names|', 'First admin|', 'Automatic updates|off', 'Features|planner', 'Summary|',
                     'Answers file|')
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(TERM='xterm', PATH=f'{self.bin}:{tools}'), [])
        self.assertEqual(code, 0, shown)
        calls = self.tui_calls()
        self.assertEqual({c[0] for c in calls}, {'dialog'})
        check = next(c for c in calls if '--checklist' in c)
        self.assertEqual(check[check.index('planner') + 2], 'on', 'dialog takes on and off')
        self.assertIn('--yes-label', next(c for c in calls if '--yesno' in c))
        self.assertIn('STORAGEFORGE_HTTPS_BIND=127.0.0.1', self.dotenv())
        self.assertIn('STORAGEFORGE_FEATURES=planner', self.dotenv())


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and shutil.which('stty') and os.uname().sysname == 'Linux', 'needs git, sh, stty and Linux')
class Tailscale(Base):
    """The tailnet: the key into a 0600 file that .env names (never the key itself), the stack's tailscale container waited for, and
    its address there in the last steps; an upgrade keeps the join."""

    def setUp(self):
        super().setUp()
        self.tailscale_release('0.7.1')
        self.sudo_logs()
        self.keyfile = self.dir / 'secrets' / 'ts-authkey'

    def joined(self):
        (self.tmp / 'ts-status').write_text(TS_STATUS)
        (self.tmp / 'ts-serve').write_text(TS_SERVE)

    def check_the_key_went_only_into_its_file(self, got):
        self.assertEqual(self.keyfile.read_text(), TS_KEY + '\n')
        self.assertEqual(stat.S_IMODE(self.keyfile.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.keyfile.parent.stat().st_mode), 0o700)
        env = self.dotenv()
        self.assertIn(f'STORAGEFORGE_TS_AUTHKEY_FILE={self.keyfile}', env)
        self.assertNotIn(TS_KEY, '\n'.join(env), 'never the key in .env')
        self.assertNotIn(TS_KEY, self.everything_said(got), 'nor on a command line, in what docker ran with or in what was printed')
        self.assertFalse([line for line in env if line.startswith('STORAGEFORGE_TS_AUTHKEY=')])
        if os.geteuid() != 0:
            self.assertIn(f'sudo chown 0:0 {self.keyfile}', self.calls(), "made root's: the container reads it as root with no capabilities")

    def test_a_key_file_joins_and_the_last_steps_give_the_tailnet_address(self):
        given = self.secret_file('my-key', TS_KEY)
        self.joined()
        got = self.install('--dir', str(self.dir), '--tailscale-authkey-file', str(given), '--tailscale-hostname', 'lab')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.check_the_key_went_only_into_its_file(got)
        self.assertIn('STORAGEFORGE_TS_HOSTNAME=lab', self.dotenv())
        calls = self.calls()
        self.assertLess(calls.index('compose up -d --build'), calls.index('compose exec -T tailscale tailscale --socket=/tmp/tailscaled.sock status --json --peers=false'))
        self.assertIn('On your tailnet it is also at https://lab.tail1234.ts.net', got.stdout)
        self.assertIn('4. Add your first host', got.stdout)
        self.assertIn('Tailscale (100.x) address', got.stdout)

    def test_the_key_from_the_environment_does_not_reach_docker_s(self):
        got = self.install('--dir', str(self.dir), '--admin-user', 'alice', STORAGEFORGE_TS_AUTHKEY=TS_KEY, STORAGEFORGE_ADMIN_PASSWORD='correct horse battery')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.check_the_key_went_only_into_its_file(got)
        self.assertIn('STORAGEFORGE_TS_HOSTNAME=storageforge', self.dotenv())
        said = self.everything_said(got)
        self.assertNotIn('STORAGEFORGE_TS_AUTHKEY=', (self.tmp / 'docker-env').read_text(), 'compose would hand it to the container')
        self.assertNotIn('correct horse', said, 'nor the admin password, which goes in on stdin')
        self.assertEqual((self.tmp / 'password').read_text(), 'correct horse battery\n')
        self.assertIn('did not join your tailnet within 2 minutes', got.stderr, 'the stand-in never joins')
        self.assertIn('It is not on your tailnet yet', got.stdout)

    def test_a_key_root_cannot_be_given_says_how_to_finish(self):
        if os.geteuid() == 0:
            self.skipTest('root needs no sudo')
        (self.bin / 'sudo').write_text('#!/bin/sh\nexit 1\n')
        got = self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn(f'sudo chown root:root {self.keyfile}', got.stderr)
        self.assertNotIn('status --json', '\n'.join(self.calls()), 'not waited for: it cannot read the key')
        self.assertNotIn(TS_KEY, self.everything_said(got))

    def test_the_last_step_says_how_to_finish_when_root_cannot_be_given_the_key(self):
        if os.geteuid() == 0:
            self.skipTest('root needs no sudo')
        (self.bin / 'sudo').write_text('#!/bin/sh\nexit 1\n')
        got = self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        steps = got.stdout[got.stdout.index('From here to the first working connection'):]
        self.assertIn(f'sudo chown root:root {self.keyfile}', steps)
        self.assertIn('docker compose up -d', steps)
        self.assertNotIn('The reason is in', steps, 'the logs only say there is no key')

    def sudo_docker(self, chown_works):
        """an account that reaches Docker only through sudo"""
        real = self.bin / 'docker-real'
        (self.bin / 'docker').rename(real)
        (self.bin / 'docker').write_text(f'#!/bin/sh\n[ "$1" != info ] || [ -n "${{VIA_SUDO:-}}" ] || [ "$2" = --format ] || exit 1\nexec {real} "$@"\n')
        (self.bin / 'docker').chmod(0o755)
        (self.bin / 'sudo').write_text(f'#!/bin/sh\necho "sudo $*" >> {self.tmp}/calls\n'
                                       f'case $1 in docker) shift; VIA_SUDO=1 exec docker "$@" ;; chown) exit {0 if chown_works else 1} ;; esac\nexit 1\n')

    def test_with_docker_through_sudo_the_tailscale_hints_say_sudo(self):
        if os.geteuid() == 0:
            self.skipTest('root needs no sudo')
        self.sudo_docker(chown_works=True)
        got = self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn("can't reach Docker", got.stderr)
        self.assertIn('did not join your tailnet within 2 minutes', got.stderr)
        self.assertIn('&& sudo docker compose logs tailscale', got.stderr)
        self.assertNotIn('&& docker compose', got.stdout + got.stderr)
        shutil.rmtree(self.dir)
        (self.bin / 'docker-real').rename(self.bin / 'docker')
        self.sudo_docker(chown_works=False)
        got = self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('then cd ' + str(self.dir / 'storageforge-indexer') + ' && sudo docker compose up -d', got.stderr)
        self.assertNotIn('&& docker compose', got.stdout + got.stderr)

    def test_a_name_without_a_key_joins_nothing_and_is_not_taken_as_joined(self):
        f = self.tmp / 'answers.txt'
        f.write_text(f'dir={self.dir}\ntailscale_hostname=lab\n')
        for args in (('--non-interactive', '--dir', str(self.dir), '--tailscale-hostname', 'lab'), ('--answers', str(f), '--non-interactive')):
            got = self.install(*args)
            self.assertEqual(got.returncode, 1, args)
            self.assertIn('a tailnet name needs the key', got.stderr, args)
        self.assertFalse(self.dir.exists())
        # an installation whose .env holds a name alone (as this installer wrote one before) is not on a tailnet
        self.assertEqual(self.install('--dir', str(self.dir)).returncode, 0)
        with open(self.dir / 'storageforge-indexer' / '.env', 'a') as e:
            e.write('STORAGEFORGE_TS_HOSTNAME=lab\n')
        (self.tmp / 'calls').unlink()
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertNotIn('status --json', '\n'.join(self.calls()), 'no two-minute wait for a node that was never told to join')
        self.assertNotIn('tailnet', got.stdout.split('From here')[1].split('4. Add')[0])
        # the name of an installation that joined may be changed alone
        shutil.rmtree(self.dir)
        self.joined()
        self.assertEqual(self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY).returncode, 0)
        got = self.install('--dir', str(self.dir), '--tailscale-hostname', 'lab2')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('STORAGEFORGE_TS_HOSTNAME=lab2', self.dotenv())

    def test_the_environment_key_wins_over_the_answers_file_and_an_option_over_both(self):
        old = 'tskey-auth-kOLDOLD1CNTRL-0123456789abcdefOLD'
        oldfile = self.secret_file('old-key', old)
        f = self.tmp / 'answers.txt'
        f.write_text(f'dir={self.dir}\ntailscale=yes\ntailscale_authkey_file={oldfile}\n')
        got = self.install('--answers', str(f), '--non-interactive', STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.keyfile.read_text(), TS_KEY + '\n', 'the environment key, as docs/install.md says')
        newer = 'tskey-auth-kNEWNEW1CNTRL-0123456789abcdefNEW'
        got = self.install('--answers', str(f), '--non-interactive', '--tailscale-authkey-file', str(self.secret_file('new', newer)),
                           STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.keyfile.read_text(), newer + '\n', 'the option wins over both')

    def test_an_option_wins_over_tailscale_no_in_the_answers_file(self):
        f = self.tmp / 'answers.txt'
        f.write_text(f'dir={self.dir}\ntailscale=no\n')
        got = self.install('--answers', str(f), '--non-interactive', '--tailscale-authkey-file', str(self.secret_file('k', TS_KEY)))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.check_the_key_went_only_into_its_file(got)

    def test_no_tailscale_on_an_installation_that_joined_keeps_it_and_says_so(self):
        self.joined()
        self.assertEqual(self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY).returncode, 0)
        got = self.install('--dir', str(self.dir), '--no-tailscale')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('stays on it', got.stdout)
        self.assertIn('https://lab.tail1234.ts.net', got.stdout, 'the last steps still give the address')
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'already holds an installation[\s\S]*Choose 1 to 2', ''),
                 (r'== Branch ==[\s\S]*Choose 1 to 7', ''), (r'== Port ==[\s\S]*Answer', ''), (r'== Network ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== More sign-in names ==[\s\S]*Answer', ''), (r'== Automatic updates ==[\s\S]*Choose', ''),
                 (r'== Features ==[\s\S]*press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--no-tailscale', '--dir', str(self.dir)], self.env(), steps)
        self.assertEqual(code, 1, shown)
        self.assertNotIn('== Tailscale ==', shown)
        self.assertIn('Tailscale:      kept: it joined before', shown)

    def test_with_the_sign_in_service_the_tailnet_address_is_not_offered_as_a_way_in(self):
        compose = self.upstream / 'storageforge-indexer' / 'docker-compose.yml'
        compose.write_text(AUTH_COMPOSE + '  tailscale: {}\n')
        git(self.upstream, 'commit', '-q', '-am', 'both')
        git(self.upstream, 'tag', '-a', '-m', '0.7.3', 'v0.7.3')
        self.joined()
        got = self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('nobody can sign in at that address yet', got.stdout)
        self.assertIn('Sign in from your LAN\n   at https://sf.home.lan:8443', got.stdout)
        self.assertNotIn('a certificate browsers trust', got.stdout)

    def test_wrong_keys_names_and_files_stop_before_anything_happens(self):
        loose = self.secret_file('loose-key', TS_KEY, 0o644)
        bad = self.secret_file('bad-key', 'hunter2-is-not-a-key')
        for args, env, why in ((('--tailscale-authkey-file', str(loose)), {}, 'may be read or written by others'),
                               (('--tailscale-authkey-file', str(bad)), {}, 'not a Tailscale auth key'),
                               (('--tailscale-authkey-file', str(self.tmp / 'none')), {}, 'cannot read'),
                               ((), {'STORAGEFORGE_TS_AUTHKEY': 'tskey-auth-has space'}, 'not a Tailscale auth key'),
                               (('--tailscale-hostname', 'my_lab'), {}, 'letters, digits and hyphens'),
                               (('--tailscale-hostname', '-lab'), {}, 'letters, digits and hyphens'),
                               (('--no-tailscale', '--tailscale-authkey-file', str(self.secret_file('k', TS_KEY))), {}, 'not both')):
            got = self.install('--dir', str(self.dir), *args, **env)
            self.assertEqual(got.returncode, 1, args)
            self.assertIn(why, got.stderr, args)
            self.assertNotIn('hunter2', got.stderr, 'what the file holds is never repeated')
            self.assertNotIn('has space', got.stderr)
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.calls(), [])

    def test_a_release_without_the_tailscale_container_stops_before_starting(self):
        (self.upstream / 'storageforge-indexer' / 'docker-compose.yml').unlink()
        git(self.upstream, 'commit', '-q', '-am', 'no tailscale')
        git(self.upstream, 'tag', '-a', '-m', '0.7.2', 'v0.7.2')
        got = self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 1)
        self.assertIn('has no Tailscale container', got.stderr)
        self.assertNotIn('compose up -d --build', self.calls())
        self.assertFalse(self.keyfile.exists())

    def test_an_upgrade_keeps_the_join_and_does_not_ask_again(self):
        self.joined()
        self.assertEqual(self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY).returncode, 0)
        before = self.dotenv()
        (self.tmp / 'calls').unlink()
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual([line for line in self.dotenv() if line.startswith('STORAGEFORGE_TS_')], [line for line in before if line.startswith('STORAGEFORGE_TS_')])
        self.assertNotIn('chown', '\n'.join(self.calls()), 'the key file is left as it is')
        self.assertIn('https://lab.tail1234.ts.net', got.stdout, 'the address there is still said')
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'already holds an installation[\s\S]*Choose 1 to 2', ''),
                 (r'== Branch ==[\s\S]*Choose 1 to 7', ''), (r'== Port ==[\s\S]*Answer', ''), (r'== Network ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== More sign-in names ==[\s\S]*Answer', ''), (r'== Automatic updates ==[\s\S]*Choose', ''),
                 (r'== Features ==[\s\S]*press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 1, shown)
        self.assertNotIn('== Tailscale ==', shown)
        self.assertIn('Tailscale:      kept: it joined before', shown)

    def test_the_questions_take_the_key_without_showing_it(self):
        self.joined()
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'Choose 1 to 7', ''), (r'Choose 1 to 2', ''),
                 (r'Answer \(Enter for 8443\)', ''), (r'== Network ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Tailscale ==[\s\S]*2\) Join my tailnet[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '2'),
                 (r'== Tailscale key ==[\s\S]*Key \(not shown as you type\): ', 'tskey-oauth-nope'),
                 (r'not a Tailscale auth key[\s\S]*Key \(not shown as you type\): ', TS_KEY),
                 (r'== Tailnet name ==[\s\S]*Answer \(Enter for storageforge\): ', 'my lab'),
                 (r'letters, digits and hyphens[\s\S]*Answer \(Enter for storageforge\): ', 'lab'),
                 (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''), (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== More sign-in names ==[\s\S]*Answer', ''),
                 (r'== First admin ==[\s\S]*Answer', ''), (r'== Automatic updates ==[\s\S]*Choose 1 to 2', ''),
                 (r'press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', ''),
                 (r'== Answers file ==[\s\S]*Answer', str(self.tmp / 'answers.txt'))]
        code, shown = drive([shutil.which('sh'), str(INSTALL)], self.env(), steps)
        self.assertEqual(code, 0, shown)
        self.assertNotIn(TS_KEY, shown, 'not as it is typed, not in the summary or the command')
        self.assertNotIn('tskey-oauth-nope', shown)
        self.assertIn('Tailscale:      joins your tailnet as lab', shown)
        self.assertIn('--tailscale-hostname lab', shown)
        self.assertIn('STORAGEFORGE_TS_AUTHKEY or --tailscale-authkey-file FILE', shown)
        self.check_the_key_went_only_into_its_file(None)
        self.assertNotIn(TS_KEY, shown + self.everything_said())
        written = (self.tmp / 'answers.txt').read_text()
        self.assertNotIn('tskey', written.replace('#tailscale_authkey_file', ''))
        self.assertIn('tailscale=yes\ntailscale_hostname=lab\n#tailscale_authkey_file=', written)
        self.assertIn('https://lab.tail1234.ts.net', shown)


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and shutil.which('stty') and os.uname().sysname == 'Linux', 'needs git, sh, stty and Linux')
class Answers(Base):
    """--answers FILE: KEY=VALUE lines, read as text and checked as the options are, with the line of anything wrong."""

    def write(self, text, name='answers.txt'):
        f = self.tmp / name
        f.write_text(text)
        return f

    def test_a_good_file_installs_straight_through(self):
        pw = self.secret_file('pw', 'correct horse battery')
        f = self.write(f"""# my lab
dir={self.dir}
branch=release
postgres=yes
  localhost=no
port=9443
auth_domain=Lab.Example.ORG
display_name="Bob's Lab"
logo={self.logo}
admin_user=alice
admin_email=alice@example.org
admin_password_file={pw}
features=moves,backups,hostlogs
auto_update=no
tailscale=no
""")
        got = self.install('--answers', str(f), '--non-interactive')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        env = self.dotenv()
        for line in ('STORAGEFORGE_HTTPS_PORT=9443', 'COMPOSE_FILE=docker-compose.yml:docker-compose.postgres.yml',
                     'STORAGEFORGE_FEATURES=backups,moves,hostlogs', 'STORAGEFORGE_AUTH_DOMAIN=lab.example.org'):
            self.assertIn(line, env)
        self.assertEqual(self.sf_calls(), ['features --help', 'features set backups,moves,hostlogs', 'site show',
                                           "site init --name Bob's Lab --display-name Bob's Lab --logo /tmp/sf-logo.svg", 'user add alice --role admin'])
        self.assertEqual((self.tmp / 'password').read_text(), 'correct horse battery\n', 'from its file, on stdin')
        self.assertNotIn('correct horse', self.everything_said(got))

    def test_options_win_over_the_file_and_the_environment_names_it_too(self):
        f = self.write(f'dir={self.dir}\nport=9443\n')
        got = self.install('--port', '9000', '--no-start', STORAGEFORGE_INSTALL_ANSWERS=str(f))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('STORAGEFORGE_HTTPS_PORT=9000', self.dotenv())

    def test_wrong_lines_are_refused_with_their_number(self):
        loose = self.secret_file('loose', 'correct horse battery', 0o644)
        key = self.secret_file('key', TS_KEY)
        for text, why in (('port=9443\ncolour=blue\n', 'line 2: unknown key colour'),
                          ('# x\n\nport=99999\n', 'line 3: port is a number from 1 to 65535'),
                          ('postgres=maybe\n', 'line 1: postgres is yes or no'),
                          ('branch=edge\n', 'line 1: branch is release'),
                          ('features=toolbox\n', 'line 1: toolbox needs workloads'),
                          ('auth_domain=10.0.0.1\n', 'line 1: 10.0.0.1 is not a name with a dot'),
                          ('auth_domains=nas.example.org, 10.0.0.1\n', 'line 1: 10.0.0.1 is not a name with a dot'),
                          ('auth_domains=lab.ts.net\n', 'line 1: lab.ts.net is a whole tailnet'),
                          ('admin_user=bad name\n', 'line 1: an account name'),
                          ('dir=relative/path\n', 'line 1: dir is a full path'),
                          ('port=1\nport=2\n', 'line 2: port is given twice'),
                          ('just words\n', 'line 1: not KEY=VALUE'),
                          ('admin_password=correct horse battery\n', 'line 1: admin_password: a password or key is never put in the answers file'),
                          ('tailscale_authkey=' + TS_KEY + '\n', 'line 1: tailscale_authkey looks like a Tailscale key'),
                          ('ts_authkey=x\n', 'line 1: ts_authkey: a password or key is never put'),
                          ('display_name=' + TS_KEY + '\n', 'line 1: display_name looks like a Tailscale key'),
                          (f'admin_password_file={loose}\n', 'line 1: the admin\'s password file'),
                          (f'tailscale_hostname=my_lab\n', 'line 1: a tailnet name is letters'),
                          (f'tailscale_authkey_file={loose}\n', 'may be read or written by others'),
                          (f'tailscale_authkey_file={self.secret_file("pwk", "correct horse battery")}\n', 'not a Tailscale auth key'),
                          ('tailscale=yes\n', 'tailscale=yes needs the key'),
                          ('edge=yes\nbind=203.0.113.5\n', 'never on the internet by default'),
                          ('edge=yes\ntailscale_hostname=lab\n', 'no Tailscale container'),
                          ('edge=yes\nbind=lan\n', 'line 2: --bind takes an IP address'),
                          ('edge=yes\ndomain=edge\n', 'line 2: edge is not a name with a dot'),
                          ('edge=maybe\n', 'line 1: edge is yes or no')):
            f = self.write(text)
            got = self.install('--answers', str(f), '--non-interactive', '--dir', str(self.dir))
            self.assertEqual(got.returncode, 1, text)
            self.assertIn(why, got.stderr, text)
            self.assertNotIn('correct horse', got.stderr, 'what a secret file holds is never repeated')
            self.assertNotIn(TS_KEY, got.stderr)
        self.assertIn(f'{self.tmp}/answers.txt, line', got.stderr, 'the file is named')
        self.assertFalse(self.dir.exists())
        self.assertNotIn('compose up -d --build', self.calls(), 'only the checks of what it needs')
        self.assertTrue(key.exists())

    def test_with_a_terminal_it_asks_with_the_file_as_the_answers_already_chosen(self):
        f = self.write(f'dir={self.dir}\nport=9443\nlocalhost=yes\nauth_domain=lab.example.org\nfeatures=planner\n')
        steps = [(r'== Install location ==[\s\S]*Answer \(Enter for ' + re.escape(str(self.dir)) + r'\): ', ''),
                 (r'Choose 1 to 7', ''), (r'Choose 1 to 2', ''), (r'== Port ==[\s\S]*Answer \(Enter for 9443\): ', ''),
                 (r'== Network ==[\s\S]*Choose 1 to 2 \(Enter for 2\): ', ''), (r'== Tailscale ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer \(Enter for lab\.example\.org\): ', ''), (r'== More sign-in names ==[\s\S]*Answer', ''), (r'== First admin ==[\s\S]*Answer', ''),
                 (r'== Automatic updates ==[\s\S]*Choose 1 to 2', ''), (r'4\) \[on \] Planner[\s\S]*press Enter to keep these: ', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--answers', str(f)], self.env(), steps)
        self.assertEqual(code, 1, shown)
        self.assertIn('--localhost --port 9443 --auth-domain lab.example.org --features planner', shown)

    def test_the_file_it_writes_reads_back_as_the_same_answers(self):
        values = {'prune_cache': '0', 'dir': '/srv/my lab', 'branch': 'proxy', 'ref': '', 'postgres': '1', 'localhost': '1', 'port': '9443', 'auth_domain': 'forge.home.arpa',
                  'display_name': "Bob's Lab", 'logo': str(self.logo), 'site_name': 'Home', 'admin_user': 'bob', 'admin_email': 'bob@example.org',
                  'auto': '1', 'features': 'backups moves workloads toolbox', 'start': '1', 'ts': 'join', 'ts_host': 'lab',
                  'ts_keyfile': str(self.secret_file('key', TS_KEY)), 'ts_yes': '0', 'admin_pw': 'correct horse battery', 'ts_key': TS_KEY,
                  'edge': '0', 'domain': '', 'bind': '', 'edge_public': '0'}
        out = self.tmp / 'written.txt'
        script = functions() + '\n'.join(f'{k}={shlex.quote(v)}' for k, v in values.items()) + f'\nwrite_answers {shlex.quote(str(out))}\nreproduce\n'
        first = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env=self.env())
        self.assertEqual(first.returncode, 0, first.stderr)
        text = out.read_text()
        self.assertIn('prune_build_cache=no', text)
        self.assertIn('STORAGEFORGE_PRUNE_BUILD_CACHE=0 sh', first.stdout)
        self.assertNotIn('correct horse', text)
        self.assertNotIn(TS_KEY, text)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        blank = {k: '' for k in values} | {'postgres': '0', 'localhost': '0', 'auto': '0', 'start': '1', 'ts_yes': '0', 'edge': '0', 'edge_public': '0'}
        script = functions() + '\n'.join(f'{k}={shlex.quote(v)}' for k, v in blank.items()) + \
            f'\nread_answers {shlex.quote(str(out))}\n[ "$ts_yes" -eq 0 ] || ts=join\nreproduce\n'
        again = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env=self.env())
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(again.stdout, first.stdout)
        self.assertIn('--tailscale-authkey-file', first.stdout)


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux', 'needs git, sh and Linux')
class SignInNames(Base):
    """More names than one to sign in by: --auth-domains and the answers key auth_domains into STORAGEFORGE_AUTH_DOMAINS, checked as
    the sign-in name is; the tailnet's name read from the stack's own tailscale container once it has joined, kept in
    STORAGEFORGE_TS_DOMAIN and taken with one more start; and last steps that give every address, with no "LAN only" left."""

    def many_release(self, version='0.9.0'):
        (self.upstream / 'storageforge-indexer' / 'docker-compose.yml').write_text(MANY_COMPOSE)
        (self.upstream / 'storageforge-indexer' / 'storageforge_index' / '__init__.py').write_text(f"__version__ = '{version}'\n")
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', version)
        git(self.upstream, 'tag', '-a', '-m', version, f'v{version}')

    def joined(self, name='lab.tail1234.ts.net'):
        (self.tmp / 'ts-status').write_text(TS_STATUS.replace('lab.tail1234.ts.net', name))
        (self.tmp / 'ts-serve').write_text(TS_SERVE)

    def test_the_option_is_written_checked_and_printed_in_the_last_steps(self):
        self.many_release()
        got = self.install('--dir', str(self.dir), '--port', '9443', '--auth-domains', 'NAS.Example.org., forge.office.example,nas.example.org')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        env = self.dotenv()
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN=sf.home.lan', env)
        self.assertIn('STORAGEFORGE_AUTH_DOMAINS=nas.example.org,forge.office.example', env, 'lower case, no last dot, each once')
        self.assertFalse([line for line in env if line.startswith('STORAGEFORGE_TS_DOMAIN=')], 'no tailnet: no name is made up for one')
        self.assertIn('3. Open https://sf.home.lan:9443\n           or https://nas.example.org:9443\n           or https://forge.office.example:9443\n',
                      got.stdout)
        self.assertIn('Each address has its own sign-in session, with the same accounts', got.stdout)
        self.assertIn('must point sf.home.lan, nas.example.org, forge.office.example at this machine', got.stdout)
        self.assertNotIn('ts.net', got.stdout)
        # again, with nothing said: the names stay; "none" takes them away
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('STORAGEFORGE_AUTH_DOMAINS=nas.example.org,forge.office.example', self.dotenv())
        self.assertIn('or https://nas.example.org:9443', got.stdout)
        got = self.install('--dir', str(self.dir), '--auth-domains', 'none')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual([line for line in self.dotenv() if line.startswith('STORAGEFORGE_AUTH_DOMAINS=')], ['STORAGEFORGE_AUTH_DOMAINS='])
        self.assertNotIn('nas.example.org', got.stdout)

    def test_names_that_would_share_a_cookie_stop_before_anything_starts(self):
        self.many_release()
        for names, why in (('a.sf.home.lan', 'a.sf.home.lan is inside sf.home.lan'), ('home.lan', 'sf.home.lan is inside home.lan'),
                           ('nas.example.org,x.nas.example.org', 'x.nas.example.org is inside nas.example.org'),
                           ('sf.home.lan', 'sf.home.lan is the sign-in name already')):
            got = self.install('--dir', str(self.dir), '--auth-domains', names)
            self.assertEqual(got.returncode, 1, names)
            self.assertIn(why, got.stderr, names)
            self.assertIn('Nothing was started', got.stderr)
        self.assertNotIn('compose up -d --build', self.calls())
        self.assertFalse([line for line in self.dotenv() if line.startswith('STORAGEFORGE_AUTH_DOMAINS=')])

    def test_a_version_that_signs_in_at_one_name_refuses_the_option(self):
        self.authelia_release('0.8.0')
        got = self.install('--dir', str(self.dir), '--auth-domains', 'nas.example.org')
        self.assertEqual(got.returncode, 1)
        self.assertIn('signs people in at one name only', got.stderr)
        self.assertNotIn('compose up -d --build', self.calls())

    def test_once_joined_the_tailnet_name_is_kept_and_people_sign_in_there_too(self):
        self.many_release()
        self.sudo_logs()
        self.joined('lab-1.tail1234.ts.net')           # the tailnet gave another name than the one asked for
        got = self.install('--dir', str(self.dir), '--tailscale-hostname', 'lab', '--auth-domains', 'nas.example.org', STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        env = self.dotenv()
        self.assertIn('STORAGEFORGE_TS_DOMAIN=lab-1.tail1234.ts.net', env, 'the name the node reports, not one worked out from the name asked for')
        self.assertIn('STORAGEFORGE_AUTH_DOMAINS=nas.example.org', env)
        self.assertNotIn('ts.net', next(line for line in env if line.startswith('STORAGEFORGE_TLS_NAMES=')), "tailscale's certificate, not the stack's")
        calls = self.calls()
        status = calls.index('compose exec -T tailscale tailscale --socket=/tmp/tailscaled.sock status --json --peers=false')
        self.assertLess(calls.index('compose up -d --build'), status)
        self.assertIn('compose up -d', calls[status:], 'started again once, to take the name')
        self.assertIn('compose exec -T storageforge storageforge-index healthcheck', calls[status + calls[status:].index('compose up -d'):], 'and waited for')
        self.assertIn('3. Open https://sf.home.lan:8443\n           or https://nas.example.org:8443\n'
                      '           or https://lab-1.tail1234.ts.net   (on your tailnet, with a certificate browsers trust)\n', got.stdout)
        self.assertIn('On your tailnet people sign in at https://lab-1.tail1234.ts.net', got.stdout)
        for gone in ('nobody can sign in', 'Sign in from your LAN', 'LAN only'):
            self.assertNotIn(gone, got.stdout)
        # an upgrade: the name is there already, so nothing is started a second time
        (self.tmp / 'calls').write_text('')
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual([c for c in self.calls() if c.startswith('compose up')], ['compose up -d --build'])
        self.assertIn('or https://lab-1.tail1234.ts.net', got.stdout)
        # the node was given another name since: .env follows what it reports
        self.joined('lab.tail1234.ts.net')
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual([line for line in self.dotenv() if line.startswith('STORAGEFORGE_TS_DOMAIN=')], ['STORAGEFORGE_TS_DOMAIN=lab.tail1234.ts.net'])

    def test_a_tailnet_not_joined_in_time_gets_no_name(self):
        self.many_release()
        self.sudo_logs()
        (self.tmp / 'ts-status').write_text('{"BackendState": "NeedsLogin"}\n')
        (self.tmp / 'ts-serve').write_text('{}\n')
        got = self.install('--dir', str(self.dir), STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertFalse([line for line in self.dotenv() if line.startswith('STORAGEFORGE_TS_DOMAIN=')], 'never a guess')
        self.assertIn('It is not on your tailnet yet', got.stdout)
        self.assertIn('3. Open https://sf.home.lan:8443\n   Your DNS', got.stdout)

    def test_the_answers_key_and_the_questions(self):
        self.many_release()
        f = self.tmp / 'answers.txt'
        f.write_text(f'dir={self.dir}\nauth_domain=lab.example.org\nauth_domains="Nas.Example.org, forge.office.example"\ntailscale=no\n')
        got = self.install('--answers', str(f), '--non-interactive', '--no-start')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('STORAGEFORGE_AUTH_DOMAINS=nas.example.org,forge.office.example', self.dotenv())
        # at a terminal: the names an installation has are the answer already chosen; typed ones are checked, and shown in the summary
        steps = [(r'== Install location ==[\s\S]*Answer', ''), (r'Choose 1 to 2', ''), (r'Choose 1 to 7', ''),
                 (r'== Port ==[\s\S]*Answer', ''), (r'== Network ==[\s\S]*Choose 1 to 2', ''), (r'== Tailscale ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Sign-in name ==[\s\S]*Answer \(Enter for lab\.example\.org\): ', ''),
                 (r'== More sign-in names ==[\s\S]*Answer \(Enter for nas\.example\.org,forge\.office\.example, a dash for none\): ', 'x.lab.example.org'),
                 (r'x\.lab\.example\.org is inside lab\.example\.org[\s\S]*== More sign-in names ==[\s\S]*Answer', '10.0.0.1'),
                 (r'not a name with a dot[\s\S]*== More sign-in names ==[\s\S]*Answer', 'other.example.org'),
                 (r'== Automatic updates ==[\s\S]*Choose', ''), (r'press Enter to keep these: ', ''), (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain', '--no-tailscale', '--dir', str(self.dir)], self.env(), steps)
        self.assertEqual(code, 1, shown)
        self.assertIn('Sign-in name:   lab.example.org, and other.example.org', shown)
        self.assertIn('--auth-domain lab.example.org --auth-domains other.example.org', shown, 'the command to do it again')

    def env_names(self) -> dict:
        """The sign-in names .env holds, as init-secrets reads them (authelia.sites_from_env raises where the deploy would stop)."""
        keys = ('STORAGEFORGE_AUTH_DOMAIN', 'STORAGEFORGE_AUTH_DOMAINS', 'STORAGEFORGE_TS_DOMAIN', 'STORAGEFORGE_HTTPS_PORT')
        return {k: v for k, _, v in (line.partition('=') for line in self.dotenv()) if k in keys}

    def test_the_stack_s_tailnet_name_given_among_the_extra_ones_becomes_the_tailnet_s(self):
        from storageforge_index import authelia
        self.many_release()
        self.sudo_logs()
        self.joined('lab.tail1234.ts.net')
        got = self.install('--dir', str(self.dir), '--tailscale-hostname', 'lab', '--auth-domains', 'nas.example.org,Lab.tail1234.ts.net',
                           STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        env = self.env_names()
        self.assertEqual((env['STORAGEFORGE_AUTH_DOMAINS'], env['STORAGEFORGE_TS_DOMAIN']), ('nas.example.org', 'lab.tail1234.ts.net'))
        self.assertEqual(authelia.sites_from_env(env), [('sf.home.lan', 8443), ('nas.example.org', 8443), ('lab.tail1234.ts.net', 443)],
                         'the deploy after it starts')
        self.assertNotIn('or https://lab.tail1234.ts.net:8443', got.stdout)
        self.assertIn('or https://lab.tail1234.ts.net   (on your tailnet', got.stdout)
        # the same command again: the name stays the tailnet's alone
        got = self.install('--dir', str(self.dir), '--auth-domains', 'nas.example.org,lab.tail1234.ts.net')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.env_names()['STORAGEFORGE_AUTH_DOMAINS'], 'nas.example.org')
        # typed into .env by hand: taken out there as well
        envf = self.dir / 'storageforge-indexer' / '.env'
        envf.write_text(envf.read_text().replace('STORAGEFORGE_AUTH_DOMAINS=nas.example.org', 'STORAGEFORGE_AUTH_DOMAINS=nas.example.org,lab.tail1234.ts.net'))
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.env_names()['STORAGEFORGE_AUTH_DOMAINS'], 'nas.example.org')

    def test_a_tailnet_that_holds_back_a_name_it_no_longer_has_is_given_its_own(self):
        # the tailscale container serves nothing while .env names another node: the installer reads the name it has, and starts again
        self.many_release()
        self.sudo_logs()
        self.joined('lab.tail1234.ts.net')
        got = self.install('--dir', str(self.dir), '--tailscale-hostname', 'lab', STORAGEFORGE_TS_AUTHKEY=TS_KEY)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.env_names()['STORAGEFORGE_TS_DOMAIN'], 'lab.tail1234.ts.net')
        (self.tmp / 'ts-status').write_text(TS_STATUS.replace('lab.tail1234.ts.net', 'Lab-1.tail1234.ts.net'))
        (self.tmp / 'ts-serve').write_text('{}\n')
        (self.tmp / 'calls').write_text('')
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.env_names()['STORAGEFORGE_TS_DOMAIN'], 'lab-1.tail1234.ts.net')
        self.assertEqual([c for c in self.calls() if c.startswith('compose up')], ['compose up -d --build', 'compose up -d'])
        self.assertNotIn('did not join', got.stdout + got.stderr)

    def test_the_names_in_env_are_checked_with_a_new_main_name_before_anything_is_written(self):
        self.many_release()
        got = self.install('--dir', str(self.dir), '--auth-domains', 'nas.home.lan')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        (self.tmp / 'calls').write_text('')
        for main, why in (('home.lan', 'nas.home.lan is inside home.lan'), ('a.nas.home.lan', 'a.nas.home.lan is inside nas.home.lan')):
            got = self.install('--dir', str(self.dir), '--auth-domain', main)
            self.assertEqual(got.returncode, 1, got.stdout + got.stderr)
            self.assertIn(why, got.stderr)
            self.assertIn('STORAGEFORGE_AUTH_DOMAINS in', got.stderr)
            self.assertIn('Nothing was started', got.stderr)
            self.assertEqual(self.env_names()['STORAGEFORGE_AUTH_DOMAIN'], 'sf.home.lan', 'the main name is not written either')
        self.assertNotIn('compose up -d --build', self.calls())
        # a name typed into .env that is not one stops it the same way
        envf = self.dir / 'storageforge-indexer' / '.env'
        envf.write_text(envf.read_text().replace('STORAGEFORGE_AUTH_DOMAINS=nas.home.lan', 'STORAGEFORGE_AUTH_DOMAINS=10.0.0.1'))
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 1)
        self.assertIn('not a name with a dot', got.stderr)

    def test_a_release_that_signs_in_at_one_name_lists_no_extra_names(self):
        self.many_release('0.9.0')
        got = self.install('--dir', str(self.dir), '--auth-domains', 'nas.example.org')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.authelia_release('0.9.1')                   # the newest release, say, without them
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertNotIn('nas.example.org', got.stdout)
        self.assertNotIn('Each address has its own sign-in session', got.stdout)

    def test_the_certificate_note_names_only_what_it_was_not_made_for(self):
        self.many_release()
        got = self.install('--dir', str(self.dir), '--auth-domains', 'nas.example.org')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        (self.tmp / 'authelia-users').write_text('[{"username": "admin"}]\n')        # accounts there: not a move into the sign-in service
        got = self.install('--dir', str(self.dir), '--auth-domains', 'nas.example.org')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertNotIn('does not name', got.stdout, 'the same names again: the certificate has them')
        self.assertNotIn('rm -f /secrets/proxy/tls_cert', got.stdout)
        got = self.install('--dir', str(self.dir), '--auth-domains', 'NAS.example.org,new.example.org')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('does not name new.example.org, so browsers warn', got.stdout)
        self.assertNotIn('does not name nas.example.org', got.stdout)

    def test_a_pattern_is_refused_whatever_files_the_folder_holds(self):
        here = self.tmp / 'cwd'
        here.mkdir()
        (here / 'backup.example.org').write_text('')
        (here / 'notes.txt').write_text('')
        for names in ('*.example.org', '*.*', 'nas.example.org,*.txt'):
            got = subprocess.run([shutil.which('sh'), str(INSTALL), '--dir', str(self.dir), '--auth-domains', names], capture_output=True,
                                 text=True, timeout=60, env=self.env(), cwd=str(here))
            self.assertEqual(got.returncode, 1, names)
            self.assertIn('not a name with a dot', got.stderr, names)
        self.assertEqual(self.calls(), [])

    def test_the_answers_file_it_writes_and_the_command_carry_the_names(self):
        values = {'dir': '/srv/lab', 'branch': '', 'ref': '', 'postgres': '0', 'localhost': '0', 'port': '', 'auth_domain': 'forge.home.arpa',
                  'auth_domains': 'nas.example.org,forge.office.example', 'display_name': '', 'logo': '', 'site_name': '', 'admin_user': '',
                  'admin_email': '', 'auto': '0', 'features': '', 'start': '1', 'ts': '', 'ts_host': '', 'ts_keyfile': '', 'ts_yes': '0',
                  'edge': '0', 'domain': '', 'bind': '', 'edge_public': '0'}
        out = self.tmp / 'written.txt'
        script = functions() + '\n'.join(f'{k}={shlex.quote(v)}' for k, v in values.items()) + f'\nwrite_answers {shlex.quote(str(out))}\nreproduce\n'
        first = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env=self.env())
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn('auth_domains=nas.example.org,forge.office.example\n', out.read_text())
        self.assertIn('--auth-domain forge.home.arpa --auth-domains nas.example.org,forge.office.example', first.stdout)
        blank = {k: '' for k in values} | {'postgres': '0', 'localhost': '0', 'auto': '0', 'start': '1', 'ts_yes': '0', 'edge': '0', 'edge_public': '0'}
        script = functions() + '\n'.join(f'{k}={shlex.quote(v)}' for k, v in blank.items()) + f'\nread_answers {shlex.quote(str(out))}\nreproduce\n'
        again = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env=self.env())
        self.assertEqual(again.stdout, first.stdout, again.stderr)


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
                'edge': '0', 'domain': '', 'bind': '', 'edge_public': '0', 'ts': '', 'ts_host': '', 'ts_keyfile': '', **values}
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
