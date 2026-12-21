"""Releases: the check inside the application (selfupdate.py) and the script that installs one on the Docker host
(docker/update/storageforge-update). What must hold: only a release tag newer than this version is ever offered or installed; the
application's request leaves the way alerts do and says nothing about the installation; and the installer goes back when the new
release does not become healthy, and installs nothing it was told to verify and could not."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import __version__, alerts, selfupdate, server, users
from signin import sign_in

HERE = Path(__file__).resolve().parent.parent
SCRIPT = HERE / 'docker' / 'update' / 'storageforge-update'
PW = 'correct horse battery staple 9'
GIT_ENV = {'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid', 'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.invalid',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_SYSTEM': '/dev/null'}


def git(cwd, *args, env=None):
    return subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True, text=True, env={'PATH': os.environ['PATH'], 'HOME': str(cwd), **GIT_ENV, **(env or {})}).stdout


def release(work, version, tag=None, sign=None, compose='services: {}\n'):
    """Commit `version` as the tree's version and tag it."""
    (work / 'storageforge_index').mkdir(exist_ok=True)
    (work / 'storageforge_index' / '__init__.py').write_text(f"__version__ = '{version}'\n")
    (work / 'docker-compose.yml').write_text(compose)
    git(work, 'add', '-A')
    git(work, 'commit', '-q', '--allow-empty', '-m', f'release {version}')      # a branch's release of a version main has: the same tree here
    if sign:
        git(work, '-c', 'gpg.format=ssh', '-c', f'user.signingkey={sign}', 'tag', '-s', '-m', version, tag or f'v{version}')
    else:
        git(work, 'tag', '-a', '-m', version, tag or f'v{version}')


def reset():
    selfupdate._state.clear()
    selfupdate._state.update(latest=None, checked_at=None, error=None)


class Versions(unittest.TestCase):
    def test_versions_compare_as_numbers_and_three_parts_are_four(self):
        self.assertEqual(selfupdate.as_numbers('v0.5.4'), selfupdate.as_numbers('0.5.4.0'))
        self.assertLess(selfupdate.as_numbers('0.5.4.1'), selfupdate.as_numbers('0.5.10'))
        self.assertLess(selfupdate.as_numbers('0.5.4'), selfupdate.as_numbers('0.5.4.1'))
        for bad in ('', 'v1', '1.2', '0.5.5-rc1', '0.5.4.1.2', 'v0.5.x', '0.5.4\n', None, 5):
            with self.subTest(bad), self.assertRaises(ValueError):
                selfupdate.as_numbers(bad)

    def test_only_release_tags_are_read_from_what_a_repository_lists(self):
        sha = 'a' * 40
        lines = [f'{sha} HEAD\x00multi_ack side-band-64k', f'{sha} refs/heads/main', f'{sha} refs/heads/v9.9.9', f'{sha} refs/tags/v0.5.3', f'{sha} refs/tags/v0.5.3^{{}}',
                 f'{sha} refs/tags/v0.5.10', f'{sha} refs/tags/v0.5.4.1', f'{sha} refs/tags/v0.6.0-rc1', f'{sha} refs/tags/nightly', f'{sha} refs/tags/v1.2', f'{sha} refs/tags/xv7.0.0',
                 f'{sha} refs/tags/v8.0.0/extra']
        body = b'001e# service=git-upload-pack\n0000' + b''.join(f'{len(line) + 5:04x}{line}\n'.encode() for line in lines) + b'0000'
        self.assertEqual(selfupdate.releases(body), ['0.5.3', '0.5.4.1', '0.5.10'])
        self.assertEqual(selfupdate.releases(b'<html>refs/tags/v9.9.9</html>'), [])

    def test_each_channel_reads_its_own_release_tags_and_nothing_else(self):
        """One series of release tags per maintained branch: vX.Y.Z[.N] for main, and the same with -mcp, -proxy or -mcp-proxy."""
        sha = 'b' * 40
        names = ['v0.7.0', 'v0.7.0.1', 'v0.7.0-mcp', 'v0.7.1-mcp', 'v0.7.0.2-mcp', 'v0.7.0-proxy', 'v0.7.0-mcp-proxy', 'v0.8.0-mcp-proxy',
                 'v0.9.0-rc1', 'v0.9.0-mcp-rc1', 'v0.9.0-nightly', 'v0.9.0-MCP', 'v0.9.0-edge', 'v0.9.0-mcp-proxy-2', 'v0.9.0-proxy-mcp', 'v0.9-mcp',
                 'nightly', 'mcp', 'v0.9.0-']
        lines = [f'{sha} HEAD\x00multi_ack'] + [f'{sha} refs/tags/{n}' for n in names] + [f'{sha} refs/tags/v0.7.1-mcp^{{}}']
        body = b'001e# service=git-upload-pack\n0000' + b''.join(f'{len(line) + 5:04x}{line}\n'.encode() for line in lines) + b'0000'
        self.assertEqual(selfupdate.releases(body), ['0.7.0', '0.7.0.1'])
        self.assertEqual(selfupdate.releases(body, 'main'), ['0.7.0', '0.7.0.1'])
        self.assertEqual(selfupdate.releases(body, 'mcp'), ['0.7.0', '0.7.0.2', '0.7.1'])
        self.assertEqual(selfupdate.releases(body, 'proxy'), ['0.7.0'])
        self.assertEqual(selfupdate.releases(body, 'mcp-proxy'), ['0.7.0', '0.8.0'])
        self.assertEqual(selfupdate.releases(body, 'edge'), [])
        for tag, want in (('v0.7.0', ('0.7.0', 'main')), ('v0.7.0.3', ('0.7.0.3', 'main')), ('v0.7.0-mcp', ('0.7.0', 'mcp')),
                          ('v0.7.0.1-proxy', ('0.7.0.1', 'proxy')), ('v0.7.0-mcp-proxy', ('0.7.0', 'mcp-proxy')), ('v0.7.0-sf-files', ('0.7.0', 'sf-files'))):
            self.assertEqual(selfupdate.tag_channel(tag), want, tag)
        for bad in names[8:] + ['v0.7.0-mcp\n', ' v0.7.0', 'v٠.7.0', None]:
            self.assertIsNone(selfupdate.tag_channel(bad), bad)

    def test_the_channel_is_main_unless_set_and_another_name_is_refused(self):
        with mock.patch.dict(os.environ, {selfupdate.CHANNEL_ENV: ''}):
            self.assertEqual(selfupdate.channel(), 'main')
        for name in selfupdate.CHANNELS:
            with mock.patch.dict(os.environ, {selfupdate.CHANNEL_ENV: name}):
                self.assertEqual(selfupdate.channel(), name)
        for bad in ('edge', 'MCP', 'mcp proxy', 'rc1', 'v0.7.0-mcp'):
            with self.subTest(bad), mock.patch.dict(os.environ, {selfupdate.CHANNEL_ENV: bad}):
                self.assertRaises(selfupdate.UpdateCheckError, selfupdate.channel)
                got = selfupdate.status()
                self.assertIsNone(got['channel'])
                self.assertIn(selfupdate.CHANNEL_ENV, got['error'])

    def test_an_address_that_would_show_a_password_or_is_not_http_is_refused(self):
        for bad in ('ssh://git@host/x.git', 'https://user:secret@host/x.git', 'https://token@host/x.git', 'file:///srv/x.git', 'host/x.git', 'https://host/x.git?a=b'):
            with self.subTest(bad), mock.patch.dict(os.environ, {selfupdate.SOURCE_ENV: bad}), self.assertRaises(selfupdate.UpdateCheckError):
                selfupdate.source()
        with mock.patch.dict(os.environ, {selfupdate.SOURCE_ENV: ''}):
            self.assertIsNone(selfupdate.source())


class Repository(unittest.TestCase):
    """A real repository, and what git itself advertises for it, served the way a git host serves it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.work = self.tmp / 'work'
        self.work.mkdir()
        git(self.work, 'init', '-q', '-b', 'main')
        self.seen = seen = []
        case = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, dict(self.headers)))
                if not self.path.startswith('/Gabe/StorageForge.git/info/refs?service=git-upload-pack') or case.answer != 200:
                    self.send_response(case.answer if case.answer != 200 else 404)
                    self.end_headers()
                    return
                body = b'001e# service=git-upload-pack\n0000' + subprocess.run(['git', 'upload-pack', '--stateless-rpc', '--advertise-refs', str(case.work)], capture_output=True, check=True).stdout
                self.send_response(200)
                self.send_header('Content-Type', case.kind)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        self.answer, self.kind = 200, 'application/x-git-upload-pack-advertisement'
        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.httpd.shutdown(), self.httpd.server_close()))
        self.url = f'http://127.0.0.1:{self.httpd.server_address[1]}/Gabe/StorageForge.git'
        env = mock.patch.dict(os.environ, {selfupdate.SOURCE_ENV: self.url})
        env.start()
        self.addCleanup(env.stop)
        reset()
        self.addCleanup(reset)

    def lan(self):
        """The test's server is on loopback, which a request from here never goes to; this stands for a server on the LAN."""
        return mock.patch.object(alerts, '_refused', lambda addr: False)

    def ahead(self):
        major = selfupdate.as_numbers(__version__)[0]
        return f'{major + 1}.0.0'

    def test_a_newer_release_is_found_and_becomes_a_notification(self):
        release(self.work, '0.0.1')
        with self.lan():
            first = selfupdate.check()
        self.assertEqual((first['latest'], first['update_available'], first['error'], first['version']), ('0.0.1', False, None, __version__))
        self.assertEqual(selfupdate.problems(), {})
        release(self.work, self.ahead())
        release(self.work, '99.0.0', tag='v99.0.0-rc1')
        with self.lan():
            second = selfupdate.check()
        self.assertEqual((second['latest'], second['update_available'], second['source']), (self.ahead(), True, '127.0.0.1'))
        kind, about, title, text, level = selfupdate.problems()['update-available']
        self.assertEqual((kind, about, level), ('update-available', 'storageforge', 'warn'))
        self.assertIn(self.ahead(), title)
        self.assertIn(__version__, text)

    def test_an_installation_of_another_branch_is_told_only_of_its_own_releases(self):
        release(self.work, self.ahead())                                  # main's
        release(self.work, '0.0.2', tag='v0.0.2-mcp')
        release(self.work, '0.0.3', tag='v0.0.3-proxy')
        with self.lan(), mock.patch.dict(os.environ, {selfupdate.CHANNEL_ENV: 'mcp'}):
            got = selfupdate.check()
            self.assertEqual((got['channel'], got['latest'], got['update_available']), ('mcp', '0.0.2', False))
            release(self.work, self.ahead(), tag=f'v{self.ahead()}-mcp')
            got = selfupdate.check()
            self.assertEqual((got['latest'], got['update_available']), (self.ahead(), True))
            self.assertIn(f'{self.ahead()} (mcp)', selfupdate.problems()['update-available'][2])
        with self.lan(), mock.patch.dict(os.environ, {selfupdate.CHANNEL_ENV: 'mcp-proxy'}):
            got = selfupdate.check()
        self.assertEqual((got['latest'], got['update_available']), (None, False), 'mcp\'s releases are not mcp-proxy\'s')
        self.assertIn('no release tags for mcp-proxy', got['error'])

    def test_the_request_says_nothing_about_this_installation(self):
        release(self.work, '0.0.1')
        with self.lan():
            selfupdate.check()
        (path, headers), = self.seen
        self.assertEqual(path, '/Gabe/StorageForge.git/info/refs?service=git-upload-pack')
        sent = ' '.join(f'{k}: {v}' for k, v in headers.items())
        self.assertNotIn(__version__, sent)
        self.assertNotIn('Cookie', headers)
        self.assertNotIn('Authorization', headers)

    def test_a_loopback_address_is_never_asked(self):
        release(self.work, self.ahead())
        got = selfupdate.check()
        self.assertEqual((got['latest'], got['update_available'], self.seen), (None, False, []))
        self.assertTrue(got['error'])

    def test_a_failed_check_keeps_the_last_answer_and_says_why(self):
        release(self.work, self.ahead())
        with self.lan():
            selfupdate.check()
            for answer, kind, want in ((404, self.kind, 'HTTP 404'), (200, 'text/html', 'not a git repository'), (302, self.kind, 'HTTP 302')):
                self.answer, self.kind = answer, kind
                got = selfupdate.check()
                with self.subTest(answer=answer, kind=kind):
                    self.assertIn(want, got['error'])
                    self.assertEqual((got['latest'], got['update_available']), (self.ahead(), True), 'what was known is still known')

    def test_a_check_that_has_never_worked_is_a_notification_of_its_own(self):
        self.answer = 404
        with self.lan():
            selfupdate.check()
        self.assertEqual(list(selfupdate.problems()), ['update-check'])

    def test_with_no_address_nothing_is_asked_and_nothing_is_reported(self):
        release(self.work, self.ahead())
        with mock.patch.dict(os.environ, {selfupdate.SOURCE_ENV: ''}), self.lan():
            got = selfupdate.check()
        self.assertEqual((got['checking'], got['latest'], got['error'], self.seen, selfupdate.problems()), (False, None, None, [], {}))

    def test_the_route_answers_a_signed_in_user_and_nobody_else(self):
        release(self.work, self.ahead())
        with self.lan():
            selfupdate.check()
        db = dbfactory.make(self, f'{self.tmp}/t.db')
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        users.create(conn, 'viewer', PW, 'viewer')
        client = server.create_app(server.App(db), 's' * 48).test_client()
        self.assertIn(client.get('/api/version').status_code, (401, 302))
        self.assertEqual(sign_in(client, 'viewer').status_code, 200)
        answer = client.get('/api/version')
        got = answer.get_json()
        self.assertEqual(answer.status_code, 200, got)
        self.assertEqual((got['version'], got['latest'], got['update_available'], got['source']), (__version__, self.ahead(), True, '127.0.0.1'))
        self.assertIn('update-available', alerts.problems(conn))


@unittest.skipUnless(shutil.which('git') and shutil.which('flock'), 'needs git and flock')
class Installer(unittest.TestCase):
    """The script itself, in a clone of a real repository, with a stand-in `docker` that records what it was asked and is healthy
    or not as the test says."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.upstream, self.clone, self.bin = self.tmp / 'upstream', self.tmp / 'clone', self.tmp / 'bin'
        self.upstream.mkdir()
        self.bin.mkdir()
        git(self.upstream, 'init', '-q', '-b', 'main')
        release(self.upstream, '0.5.4')
        git(self.tmp, 'clone', '-q', str(self.upstream), str(self.clone))
        git(self.clone, 'checkout', '-q', '--detach', 'v0.5.4')
        (self.bin / 'docker').write_text(f'''#!/bin/sh
version=$(sed -n "s/^__version__ = '\\(.*\\)'$/\\1/p" storageforge_index/__init__.py 2>/dev/null)
echo "$version: $*" >> {self.tmp}/calls
case "$*" in
  "compose build"*) ! grep -qx "$version" {self.tmp}/unbuildable 2>/dev/null ;;
  "compose up"*) echo "$version" > {self.tmp}/running ;;
  "compose ps -q") echo c1; echo c2 ;;
  "builder prune -f") echo "Total reclaimed space: 123MB"; exit "${{PRUNE_RC:-0}}" ;;
  inspect*) if grep -qx "$(cat {self.tmp}/running)" {self.tmp}/unhealthy 2>/dev/null; then echo "running unhealthy"; else echo "running healthy"; fi ;;
esac
''')
        (self.bin / 'sleep').write_text('#!/bin/sh\nexec /usr/bin/sleep 0.2\n')
        (self.bin / 'logger').write_text(f'#!/bin/sh\necho "$*" >> {self.tmp}/syslog\n')      # never the real system log
        for f in self.bin.iterdir():
            f.chmod(0o755)

    def run_it(self, mode, **env):
        trust = {} if 'STORAGEFORGE_UPDATE_SIGNERS' in env or env.pop('trust', True) is False else {'STORAGEFORGE_UPDATE_TRUST_REMOTE': '1'}
        return subprocess.run([str(SCRIPT), mode], capture_output=True, text=True,
                              env={'PATH': f'{self.bin}:{os.environ["PATH"]}', 'HOME': str(self.tmp), 'TMPDIR': str(self.tmp), 'STORAGEFORGE_DIR': str(self.clone),
                                   'STORAGEFORGE_UPDATE_WAIT': '60',
                                   # never this machine's own sf-preupdate (through sudo): a test that wants one names its stand-in
                                   'STORAGEFORGE_PREUPDATE_TOOL': str(self.tmp / 'no-sf-preupdate'), **GIT_ENV, **trust, **env})

    def calls(self):
        f = self.tmp / 'calls'
        return [line for line in f.read_text().splitlines() if 'inspect' not in line and 'ps -q' not in line] if f.exists() else []

    def here(self):
        return (self.clone / 'storageforge_index' / '__init__.py').read_text().split("'")[1]

    def test_nothing_newer_and_nothing_is_done(self):
        release(self.upstream, '0.5.3', tag='v0.5.3')
        for mode in ('check', 'apply'):
            got = self.run_it(mode)
            self.assertEqual((got.returncode, self.calls(), self.here()), (0, [], '0.5.4'), got.stderr)
            self.assertIn('this is 0.5.4, the newest release', got.stdout)

    def test_check_says_there_is_one_and_changes_nothing(self):
        release(self.upstream, '0.5.4.1')
        got = self.run_it('check')
        self.assertEqual((got.returncode, self.calls(), self.here()), (10, [], '0.5.4'), got.stderr)
        self.assertIn('0.5.4.1 is released', got.stdout)

    def test_apply_installs_the_newest_release_and_only_a_release(self):
        release(self.upstream, '0.5.4.1')
        release(self.upstream, '0.5.10')
        release(self.upstream, '0.5.5')
        release(self.upstream, '9.0.0', tag='v9.0.0-rc1')
        release(self.upstream, '9.9.9', tag='latest')
        git(self.upstream, 'commit', '-q', '--allow-empty', '-m', 'work after the release, on the branch')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.10'), got.stderr + got.stdout)
        self.assertEqual(self.calls(), ['0.5.10: compose build --quiet', '0.5.10: compose up -d --remove-orphans --quiet-pull', '0.5.10: builder prune -f'])
        self.assertIn('Total reclaimed space: 123MB', got.stdout)
        self.assertIn("the tag's signature is not checked", got.stdout)
        again = self.run_it('apply')
        self.assertEqual((again.returncode, len(self.calls())), (0, 3), 'a second run has nothing to do')

    def test_cache_cleanup_is_optional_and_failure_does_not_roll_back(self):
        release(self.upstream, '0.5.5')
        got = self.run_it('apply', STORAGEFORGE_PRUNE_BUILD_CACHE='0')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertNotIn('0.5.5: builder prune -f', self.calls())
        release(self.upstream, '0.5.6')
        got = self.run_it('apply', PRUNE_RC='1')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), got.stderr)
        self.assertIn('could not prune', got.stdout + got.stderr)

    def test_a_release_that_is_not_healthy_is_taken_back(self):
        release(self.upstream, '0.5.5')
        (self.tmp / 'unhealthy').write_text('0.5.5\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here(), (self.tmp / 'running').read_text().strip()), (1, '0.5.4', '0.5.4'), got.stderr)
        self.assertEqual(self.calls(), ['0.5.5: compose build --quiet', '0.5.5: compose up -d --remove-orphans --quiet-pull',
                                        '0.5.4: compose up -d --remove-orphans --no-build'], 'going back is a restart of the images kept, not a build')
        self.assertIn('0.5.4 is running again', got.stderr)

    def test_apply_takes_a_pre_update_snapshot_first_when_the_host_has_them(self):
        tool = self.tmp / 'sf-preupdate'
        tool.write_text(f'#!/bin/sh\necho "$*" >> {self.tmp}/snapshots\n[ ! -e {self.tmp}/snap-fails ]\n')
        tool.chmod(0o755)
        (self.bin / 'sudo').write_text('#!/bin/sh\n[ "$1" = -n ] && shift\nexec "$@"\n')      # the account is not root: through sudo -n
        (self.bin / 'sudo').chmod(0o755)
        release(self.upstream, '0.5.5')
        got = self.run_it('apply', STORAGEFORGE_PREUPDATE_TOOL=str(tool))
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stderr)
        self.assertEqual((self.tmp / 'snapshots').read_text().splitlines(), ['pre storageforge --release v0.5.5'])
        self.assertIn('pre-update snapshot of this host taken', got.stdout)
        release(self.upstream, '0.5.6')
        (self.tmp / 'snap-fails').write_text('')
        got = self.run_it('apply', STORAGEFORGE_PREUPDATE_TOOL=str(tool), STORAGEFORGE_UPDATE_SNAPSHOT='required')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.5'), 'required: nothing installed without one')
        self.assertEqual((self.tmp / 'snapshots').read_text().splitlines()[-1], 'pre storageforge --release v0.5.6 --require')
        got = self.run_it('apply', STORAGEFORGE_PREUPDATE_TOOL=str(self.tmp / 'none'), STORAGEFORGE_UPDATE_SNAPSHOT='required')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.5'))
        self.assertIn('no pre-update snapshot tool', got.stderr)
        got = self.run_it('apply', STORAGEFORGE_PREUPDATE_TOOL=str(tool))
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), 'try: a failed snapshot does not hold the release back')
        self.assertIn('could not be taken', got.stdout)

    def test_a_release_that_does_not_build_is_never_started(self):
        release(self.upstream, '0.5.5')
        (self.tmp / 'unbuildable').write_text('0.5.5\n')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stderr)
        self.assertNotIn('0.5.5: compose up -d --remove-orphans --quiet-pull', self.calls())

    def test_a_release_that_needs_a_setting_this_installation_lacks_is_refused_not_rolled_back(self):
        """From the sign-in service on, compose needs STORAGEFORGE_AUTH_DOMAIN: an installation without it is not updated into a
        release that could not start, and so is not taken back each hour either. It says why, in the system log and to check."""
        needs = ('services:\n  storageforge:\n    environment:\n'
                 '      STORAGEFORGE_AUTH_DOMAIN: ${STORAGEFORGE_AUTH_DOMAIN:?set STORAGEFORGE_AUTH_DOMAIN}\n'
                 '      STORAGEFORGE_HTTPS_PORT: ${STORAGEFORGE_HTTPS_PORT:-8443}\n')
        release(self.upstream, '0.5.5', compose=needs)
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.calls(), self.here()), (3, [], '0.5.4'), got.stderr + got.stdout)
        self.assertIn('needs STORAGEFORGE_AUTH_DOMAIN set in', got.stderr)
        self.assertIn('0.5.4 keeps running', got.stderr)
        self.assertNotIn('going back', got.stderr + got.stdout, 'refused before anything was checked out: nothing to take back')
        self.assertNotIn('STORAGEFORGE_HTTPS_PORT', got.stderr, 'a setting with a default is not needed')
        refused = self.clone / '.git' / 'storageforge-update.refused'
        self.assertIn('STORAGEFORGE_AUTH_DOMAIN', refused.read_text())
        self.assertIn('-p user.err', (self.tmp / 'syslog').read_text(), 'an alert in the system log')
        check = self.run_it('check')
        self.assertEqual(check.returncode, 10)
        self.assertIn('the last apply refused it', check.stdout)
        (self.clone / '.env').write_text('STORAGEFORGE_AUTH_DOMAIN=""\n')
        self.assertEqual(self.run_it('apply').returncode, 3, 'an empty value is not a value')
        got = self.run_it('apply', STORAGEFORGE_AUTH_DOMAIN='sf.home.lan')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stderr)
        self.assertFalse(refused.exists(), 'installed: the refusal is gone')

    def test_the_setting_in_env_lets_it_through_and_every_compose_file_counts(self):
        release(self.upstream, '0.5.5', compose='services: {}\n')
        (self.upstream / 'docker-compose.postgres.yml').write_text('services:\n  db:\n    environment:\n      PW: ${POSTGRES_PASSWORD:?set it}\n')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', '0.5.6')
        (self.upstream / 'storageforge_index' / '__init__.py').write_text("__version__ = '0.5.6'\n")
        git(self.upstream, 'commit', '-qam', '0.5.6')
        git(self.upstream, 'tag', '-a', '-m', '0.5.6', 'v0.5.6')
        (self.clone / '.env').write_text('COMPOSE_FILE=docker-compose.yml:docker-compose.postgres.yml\n')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here()), (3, '0.5.4'), got.stderr)
        self.assertIn('needs POSTGRES_PASSWORD', got.stderr)
        (self.clone / '.env').write_text('COMPOSE_FILE=docker-compose.yml:docker-compose.postgres.yml\nPOSTGRES_PASSWORD=abc\n')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), got.stderr)

    def test_hand_edits_in_the_clone_stop_it(self):
        release(self.upstream, '0.5.5')
        (self.clone / 'docker-compose.yml').write_text('services: {mine: {}}\n')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'))
        self.assertIn('changed by hand', got.stderr)

    @unittest.skipUnless(shutil.which('ssh-keygen'), 'needs ssh-keygen')
    def test_with_signers_set_only_a_signed_release_is_installed(self):
        for name in ('ours', 'theirs'):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', str(self.tmp / name)], check=True)
        signers = self.tmp / 'signers'
        signers.write_text(f'release@storageforge namespaces="git" {(self.tmp / "ours.pub").read_text()}')
        release(self.upstream, '0.5.5')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_SIGNERS=str(signers))
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), 'an unsigned tag')
        self.assertIn('not signed by a key', got.stderr)
        release(self.upstream, '0.5.6', sign=str(self.tmp / 'theirs'))
        got = self.run_it('apply', STORAGEFORGE_UPDATE_SIGNERS=str(signers))
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), 'a tag signed by somebody else')
        release(self.upstream, '0.5.7', sign=str(self.tmp / 'ours'))
        got = self.run_it('apply', STORAGEFORGE_UPDATE_SIGNERS=str(signers))
        self.assertEqual((got.returncode, self.here()), (0, '0.5.7'), got.stderr + got.stdout)
        missing = self.run_it('apply', STORAGEFORGE_UPDATE_SIGNERS=str(self.tmp / 'nowhere'))
        self.assertEqual(missing.returncode, 0, 'nothing newer: nothing to verify')

    def test_without_a_signers_file_apply_installs_nothing_unless_told_to_trust_the_remote(self):
        release(self.upstream, '0.5.5')
        got = self.run_it('apply', trust=False)
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'))
        self.assertIn('STORAGEFORGE_UPDATE_SIGNERS is not set', got.stderr)
        self.assertEqual(self.run_it('check', trust=False).returncode, 10, 'check still says a newer one is there')

    def test_an_old_signed_release_under_a_newer_name_is_refused(self):
        """verify-tag checks the signature over the tag object, not the ref it is stored under (machine audit, 2026-11-20)."""
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'ours', '-f', str(self.tmp / 'ours')], check=True)
        signers = self.tmp / 'signers'
        signers.write_text(f'release@storageforge namespaces="git" {(self.tmp / "ours.pub").read_text()}')
        release(self.upstream, '0.5.5', sign=str(self.tmp / 'ours'))
        obj = git(self.upstream, 'rev-parse', 'refs/tags/v0.5.5').strip()
        git(self.upstream, 'update-ref', 'refs/tags/v0.9.0', obj)           # the same signed object, stored as a newer release
        got = self.run_it('apply', STORAGEFORGE_UPDATE_SIGNERS=str(signers))
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), got.stdout + got.stderr)
        self.assertIn('an older release under a newer name', got.stderr)

    def test_a_lightweight_tag_is_refused_when_signatures_are_checked(self):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'ours', '-f', str(self.tmp / 'ours')], check=True)
        signers = self.tmp / 'signers'
        signers.write_text(f'release@storageforge namespaces="git" {(self.tmp / "ours.pub").read_text()}')
        release(self.upstream, '0.5.5', sign=str(self.tmp / 'ours'))
        git(self.upstream, 'tag', 'v0.9.1', 'HEAD')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_SIGNERS=str(signers))
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('no signature', got.stderr)

    # ── channels: one series of release tags per maintained branch ──
    def on(self, tag):
        """The clone, moved to a release of another channel, as an installation of that branch would be."""
        version = tag[1:].split('-', 1)[0]
        release(self.upstream, version, tag=tag)
        git(self.clone, 'fetch', '-q', '--tags', 'origin')
        git(self.clone, 'checkout', '-q', '--detach', tag)

    def head_tags(self):
        return git(self.clone, 'tag', '--points-at', 'HEAD').split()

    def test_main_never_installs_another_channels_release(self):
        for tag in ('v0.5.5-mcp', 'v0.6.0-proxy', 'v0.7.0-mcp-proxy', 'v0.8.0-rc1', 'v0.8.0-edge'):
            release(self.upstream, tag[1:].split('-')[0], tag=tag)
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.calls(), self.here()), (0, [], '0.5.4'), got.stderr)
        self.assertIn('the newest release of main', got.stdout)
        release(self.upstream, '0.5.5')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here(), self.head_tags()), (0, '0.5.5', ['v0.5.5']), got.stderr + got.stdout)

    def test_an_installation_of_a_branch_release_follows_that_branch(self):
        self.on('v0.5.4-mcp')
        for tag in ('v0.5.9', 'v0.5.9-proxy', 'v0.5.9-mcp-proxy', 'v0.5.8-mcp-rc1', 'v0.5.6-mcp', 'v0.5.3-mcp'):
            release(self.upstream, tag[1:].split('-')[0], tag=tag)
        check = self.run_it('check')
        self.assertEqual(check.returncode, 10, check.stderr)
        self.assertIn('0.5.6-mcp is released', check.stdout)
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here(), self.head_tags()), (0, '0.5.6', ['v0.5.6-mcp']), got.stderr + got.stdout)
        again = self.run_it('apply')
        self.assertEqual((again.returncode, len(self.calls())), (0, 3), again.stderr)
        self.assertIn('this is 0.5.6-mcp, the newest release of mcp', again.stdout)

    def test_a_clone_on_a_branch_follows_that_branchs_releases(self):
        git(self.clone, 'checkout', '-q', '-b', 'proxy')                # install.sh --branch proxy: the branch, not a tag
        release(self.upstream, '0.5.5')
        release(self.upstream, '0.5.5', tag='v0.5.5-mcp')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stderr)
        release(self.upstream, '0.5.5', tag='v0.5.5-proxy')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.here(), self.head_tags()), (0, '0.5.5', ['v0.5.5-proxy']), got.stderr + got.stdout)

    def test_a_commit_released_on_two_channels_is_not_guessed(self):
        git(self.clone, 'tag', 'v0.5.4-mcp')
        release(self.upstream, '0.5.5')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'))
        self.assertIn('release tags of two channels', got.stderr)

    def test_a_clone_whose_channel_cannot_be_told_installs_nothing_until_it_is_set(self):
        git(self.clone, 'commit', '-q', '--allow-empty', '-m', 'a commit of its own')    # detached, no release tag, no branch
        release(self.upstream, '0.5.5')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'))
        self.assertIn('cannot tell which channel', got.stderr)
        got = self.run_it('apply', STORAGEFORGE_UPDATE_CHANNEL='main')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stderr + got.stdout)

    def test_another_channel_only_when_it_is_set_and_never_an_unknown_one(self):
        release(self.upstream, '0.5.3', tag='v0.5.3-mcp')
        release(self.upstream, '0.5.4', tag='v0.5.4-mcp')
        got = self.run_it('apply')
        self.assertEqual((got.returncode, self.calls(), self.here(), self.head_tags()), (0, [], '0.5.4', ['v0.5.4']), 'not without being told')
        for bad in ('edge', 'nightly', 'MCP'):
            got = self.run_it('apply', STORAGEFORGE_UPDATE_CHANNEL=bad)
            self.assertEqual((got.returncode, self.calls()), (1, []), bad)
            self.assertIn('must be one of main mcp proxy mcp-proxy', got.stderr)
        got = self.run_it('apply', STORAGEFORGE_UPDATE_CHANNEL='mcp')
        self.assertEqual((got.returncode, self.here(), self.head_tags()), (0, '0.5.4', ['v0.5.4-mcp']), got.stderr + got.stdout)
        self.assertIn('moves it to mcp', got.stdout)
        self.assertEqual(self.run_it('check').returncode, 0, 'from now on the clone is on mcp, and follows it')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_CHANNEL='proxy')
        self.assertEqual((got.returncode, self.here(), self.head_tags()), (0, '0.5.4', ['v0.5.4-mcp']), 'proxy has no release yet')
        self.assertIn('no release of proxy as new as 0.5.4', got.stdout)

    @unittest.skipUnless(shutil.which('ssh-keygen'), 'needs ssh-keygen')
    def test_signatures_are_checked_for_every_channel_and_a_release_cannot_change_channel(self):
        for name in ('ours', 'theirs'):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', str(self.tmp / name)], check=True)
        signers = self.tmp / 'signers'
        signers.write_text(f'release@storageforge namespaces="git" {(self.tmp / "ours.pub").read_text()}')
        self.on('v0.5.4-mcp-proxy')
        signed = {'STORAGEFORGE_UPDATE_SIGNERS': str(signers)}
        release(self.upstream, '0.5.5', tag='v0.5.5-mcp-proxy')
        got = self.run_it('apply', **signed)
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), 'unsigned')
        self.assertIn('not signed by a key', got.stderr)
        release(self.upstream, '0.5.6', tag='v0.5.6-mcp-proxy', sign=str(self.tmp / 'theirs'))
        got = self.run_it('apply', **signed)
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), 'signed by somebody else')
        release(self.upstream, '0.5.7', sign=str(self.tmp / 'ours'))                  # main's, signed
        obj = git(self.upstream, 'rev-parse', 'refs/tags/v0.5.7').strip()
        git(self.upstream, 'update-ref', 'refs/tags/v0.5.8-mcp-proxy', obj)         # main's signed release, stored as mcp-proxy's
        got = self.run_it('apply', **signed)
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), got.stdout + got.stderr)
        self.assertIn('the signed tag of v0.5.7', got.stderr)
        release(self.upstream, '0.5.9', tag='v0.5.9-mcp-proxy', sign=str(self.tmp / 'ours'))
        got = self.run_it('apply', **signed)
        self.assertEqual((got.returncode, self.here(), self.head_tags()), (0, '0.5.9', ['v0.5.9-mcp-proxy']), got.stderr + got.stdout)
        self.assertIn('v0.5.9-mcp-proxy is signed by a key', got.stdout)

    def test_two_at_once_and_a_folder_that_is_not_an_installation(self):
        self.assertEqual(self.run_it('apply', STORAGEFORGE_DIR=str(self.tmp)).returncode, 1)
        self.assertEqual(self.run_it('install').returncode, 1)
        import fcntl
        with open(self.clone / '.git' / 'storageforge-update.lock', 'w') as lock:       # in the clone, not a name in /tmp
            fcntl.flock(lock, fcntl.LOCK_EX)
            got = self.run_it('check')
        self.assertEqual(got.returncode, 1)
        self.assertIn('another update is running', got.stderr)


@unittest.skipUnless(shutil.which('git') and shutil.which('flock'), 'needs git and flock')
class EdgeRoles(unittest.TestCase):
    """SF Edge's parts (issue #20): the controller on its own (edge), an exit and a site connector, each from its own compose files,
    an exit or a site never ahead of its controller's release, and an exit only in its quiet window."""

    FILES = {'docker-compose.edge.yml': 'services: {edge: {environment: {D: "${STORAGEFORGE_EDGE_DOMAIN:?set it}"}}}\n',
             'docker/edge-exit/compose.yml': 'services: {exit: {ports: ["${STORAGEFORGE_EDGE_WG_PORT:?set it}:1/udp"]}}\n',
             'docker/edge-site/compose.yml': 'services: {site: {}}\n',
             'docker/edge-site/compose.dns.yml': 'services: {site: {}}\n'}

    here, on = Installer.here, Installer.on

    def setUp(self):
        Installer.setUp(self)
        for name, text in self.FILES.items():
            (self.upstream / name).parent.mkdir(parents=True, exist_ok=True)
            (self.upstream / name).write_text(text)
        self.on('v0.5.4-proxy')
        # The stand-in docker reads the compose files it was given (-f) aside, answers `release --controller` from ./controller (as
        # the node does: asked each time, nothing kept), and `ready` as ./notready says for the release running (ready_left: ready
        # that many more times, then not). A ready node ends with the round its loop is at, a new one each time it is asked unless
        # ./round_frozen holds one (fresh 0: as old as the stand-in's round may be). ./ready_cmd, when there, answers `ready`
        # instead (the real readiness). A build may change the controller's answer (./controller_after_build) or the clock
        # (./clock_after_build) while it runs, and each question to the controller may move the clock (./clock_on_ask: its
        # first line goes to ./clock).
        # An exit's question for its update turn (issue #44) is written to ./leased; it is granted unless ./lease_answers has
        # lines (one taken each question), and ./lease_rc makes the exit's command fail with that status (2: it knows no turns).
        (self.bin / 'docker').write_text(f'''#!/bin/sh
version=$(sed -n "s/^__version__ = '\\(.*\\)'$/\\1/p" storageforge_index/__init__.py 2>/dev/null)
echo "$version: $*" >> {self.tmp}/calls
args=$(echo "$*" | sed 's/ -f [^ ]*//g')
case "$args" in
  "compose exec -T "*" release --controller --lease "*)
    echo "$*" | sed 's/.* release --controller //' >> {self.tmp}/leased
    [ -s {self.tmp}/controller ] || exit 3
    [ ! -e {self.tmp}/lease_rc ] || exit "$(cat {self.tmp}/lease_rc)"
    cat {self.tmp}/controller
    case "$*" in
      *--healthy*) echo "lease done - healthy" ;;
      *--failed*) echo "lease halted - halted" ;;
      *--give-back*) echo "lease returned - given back" ;;
      *) if [ -s {self.tmp}/lease_answers ]; then head -n 1 {self.tmp}/lease_answers; sed -i 1d {self.tmp}/lease_answers
         else echo "lease granted 4102444800 exit1 holds the turn"; fi ;;
    esac ;;
  "compose exec -T "*" release --controller")
    echo "$*" >> {self.tmp}/asked
    if [ -s {self.tmp}/clock_on_ask ]; then head -n 1 {self.tmp}/clock_on_ask > {self.tmp}/clock; sed -i 1d {self.tmp}/clock_on_ask; fi
    [ -s {self.tmp}/controller ] || exit 3; cat {self.tmp}/controller ;;
  "compose exec -T "*" ready"*)
    echo "$*" >> {self.tmp}/ready_asked
    [ ! -x {self.tmp}/ready_cmd ] || exec {self.tmp}/ready_cmd
    if grep -qx "$(cat {self.tmp}/running)" {self.tmp}/notready 2>/dev/null; then echo "nginx: not ready: nothing answers on port 80"; exit 1; fi
    if [ -f {self.tmp}/ready_left ]; then
      left=$(cat {self.tmp}/ready_left)
      [ "$left" -gt 0 ] || {{ echo "bundle: not ready: its loop has not finished a round lately"; exit 1; }}
      echo $((left - 1)) > {self.tmp}/ready_left
    fi
    echo "bundle: ready"
    if [ -s {self.tmp}/round_frozen ]; then n=$(cat {self.tmp}/round_frozen); else n=$(cat {self.tmp}/round 2>/dev/null || echo 1000); echo $((n + 1)) > {self.tmp}/round; fi
    echo "round $n fresh 0" ;;
  "compose build"*)
    [ ! -e {self.tmp}/controller_after_build ] || mv {self.tmp}/controller_after_build {self.tmp}/controller
    [ ! -e {self.tmp}/clock_after_build ] || mv {self.tmp}/clock_after_build {self.tmp}/clock
    ! grep -qx "$version" {self.tmp}/unbuildable 2>/dev/null ;;
  "compose up"*) echo "$version" > {self.tmp}/running ;;
  "compose ps -q"|"compose ps -q edge") echo c1 ;;
  "builder prune -f") ;;
  inspect*"else}}}}none{{{{end}}}}"*) if [ -e {self.tmp}/nohealthcheck ]; then echo "running none"; else echo "running healthy"; fi ;;
  inspect*) if grep -qx "$(cat {self.tmp}/running)" {self.tmp}/unhealthy 2>/dev/null; then echo "running unhealthy"; else echo "running healthy"; fi ;;
esac
''')
        # The host's clock, as ./clock says it (HHMM) once a test sets one; ./epoch, once a test sets one, is `date +%s`, and
        # moves one second on with each read
        (self.bin / 'date').write_text(f'''#!/bin/sh
if [ "$1" = +%H%M ] && [ -s {self.tmp}/clock ]; then cat {self.tmp}/clock
elif [ "$1" = +%s ] && [ -s {self.tmp}/epoch ]; then n=$(cat {self.tmp}/epoch); echo $((n + 1)) > {self.tmp}/epoch; echo "$n"
else exec /usr/bin/date "$@"; fi
''')
        (self.bin / 'date').chmod(0o755)

    def run_it(self, mode, **env):
        # each node's place in its window is its own test (test_each_exit_waits_for_its_own_place_in_the_window): 0 here
        env = {'STORAGEFORGE_UPDATE_SETTLE': '0', 'STORAGEFORGE_UPDATE_OFFSET': '0', **env}
        return Installer.run_it(self, mode, **{k: v for k, v in env.items() if v is not None})      # None: not set at all

    def forget_failed(self):
        """What an operator does to have a release that was taken back tried again (issue #35, L1)"""
        failed = self.clone / '.git' / 'storageforge-update.failed'
        self.assertTrue(failed.is_file(), 'the release taken back is written down')
        failed.unlink()

    def calls(self):
        return [c for c in Installer.calls(self) if 'release --controller' not in c and ' ready' not in c]

    def proxy(self, version, **kw):
        release(self.upstream, version, tag=f'v{version}-proxy', **kw)

    def controller(self, version):
        (self.tmp / 'controller').write_text(f'{version}\n')

    def test_the_controller_on_its_own_updates_from_its_own_compose_file_and_settings(self):
        self.proxy('0.5.5')
        (self.clone / '.env').write_text('STORAGEFORGE_EDGE_DOMAIN=edge.example.net\n')
        (self.upstream / 'docker-compose.yml').write_text('services: {x: {environment: {A: "${STORAGEFORGE_AUTH_DOMAIN:?set it}"}}}\n')
        self.proxy('0.5.6')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='edge')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), got.stdout + got.stderr)
        self.assertEqual(self.calls()[:2], ['0.5.6: compose -f docker-compose.edge.yml build --quiet',
                                            '0.5.6: compose -f docker-compose.edge.yml up -d --remove-orphans --quiet-pull'],
                         'the stack\'s own compose file and its sign-in setting have nothing to do with it')
        self.assertFalse((self.tmp / 'asked').exists(), 'the controller asks nobody which release it may take')

    def test_the_controllers_settings_are_still_checked(self):
        self.proxy('0.5.5')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='edge')
        self.assertEqual((got.returncode, self.calls(), self.here()), (3, [], '0.5.4'), got.stdout + got.stderr)
        self.assertIn('STORAGEFORGE_EDGE_DOMAIN set in', got.stderr)

    def test_an_exit_takes_no_release_newer_than_its_controllers(self):
        (self.clone / 'docker/edge-exit/.env').write_text('STORAGEFORGE_EDGE_WG_PORT=53311\n')
        (self.clone / 'docker/edge-exit/compose.secrets.yml').write_text('secrets: {}\n')      # written by install.sh, not in git
        for v in ('0.5.5', '0.5.6', '0.5.7'):
            self.proxy(v)
        self.controller('0.5.6')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), got.stdout + got.stderr)
        self.assertIn('0.5.7-proxy is released, newer than 0.5.6, which the controller runs: it waits', got.stdout)
        files = '-f docker/edge-exit/compose.yml -f docker/edge-exit/compose.secrets.yml'
        self.assertEqual(self.calls()[:2], [f'0.5.6: compose {files} build --quiet', f'0.5.6: compose {files} up -d --remove-orphans --quiet-pull'])
        self.assertIn(f'compose {files} exec -T exit storageforge-edge-exit release --controller', (self.tmp / 'asked').read_text())
        again = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((again.returncode, self.here()), (0, '0.5.6'))
        self.assertIn('this is 0.5.6-proxy, the newest release of proxy', again.stdout)
        self.controller('0.5.7')                                 # the controller has it now
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.7'), got.stdout + got.stderr)

    def test_an_exit_whose_controller_has_said_nothing_stays(self):
        self.proxy('0.5.5')
        for mode in ('check', 'apply'):
            got = self.run_it(mode, STORAGEFORGE_UPDATE_ROLE='exit')
            self.assertEqual((got.returncode, self.calls(), self.here()), (0, [], '0.5.4'), got.stdout + got.stderr)
            self.assertIn('could not say now, signed and fresh, which release it runs', got.stdout)
        self.controller('latest; rm -rf /')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.calls(), self.here()), (0, [], '0.5.4'), 'not a release: nothing taken')

    def test_an_exit_installs_only_in_its_quiet_window(self):
        (self.clone / 'docker/edge-exit/.env').write_text('STORAGEFORGE_EDGE_WG_PORT=53311\n')
        self.proxy('0.5.5')
        self.controller('0.5.5')
        h = time.localtime().tm_hour

        def hh(n):
            return f'{(h + n) % 24:02d}:00'
        got = self.run_it('check', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW=f'{hh(2)}-{hh(3)}')
        self.assertEqual(got.returncode, 10, 'check says it is there, window or not')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW=f'{hh(2)}-{hh(3)}')
        self.assertEqual((got.returncode, self.calls(), self.here()), (0, [], '0.5.4'), got.stdout + got.stderr)
        self.assertIn(f'waits for the quiet window {hh(2)}-{hh(3)}', got.stdout)
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='25:00-26:00')
        self.assertEqual((got.returncode, self.calls()), (1, []))
        self.assertIn('it is HH:MM-HH:MM', got.stderr)
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW=f'{hh(-1)}-{hh(1)}')    # past midnight too
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)

    def test_an_exit_that_is_not_healthy_goes_back_to_the_images_it_kept(self):
        (self.clone / 'docker/edge-exit/.env').write_text('STORAGEFORGE_EDGE_WG_PORT=53311\n')
        self.proxy('0.5.5')
        self.controller('0.5.5')
        (self.tmp / 'unhealthy').write_text('0.5.5\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here(), (self.tmp / 'running').read_text().strip()), (1, '0.5.4', '0.5.4'), got.stderr)
        self.assertEqual(self.calls()[-1], '0.5.4: compose -f docker/edge-exit/compose.yml up -d --remove-orphans --no-build')
        self.assertNotIn('builder prune', ' '.join(self.calls()), 'nothing is pruned when it did not go through')

    def test_every_role_takes_the_pre_update_snapshot_just_before_it_installs(self):
        """before_install (issue #20) is where #22's pre-update snapshot is taken, in an exit as in the stack: through sudo -n with the
        release it comes before, only when a release is going in, nothing when the host has no sf-preupdate, and a failed one stops
        the update only when STORAGEFORGE_UPDATE_SNAPSHOT=required (sf-preupdate's own --require)."""
        tool = self.tmp / 'sf-preupdate'
        tool.write_text(f'#!/bin/sh\necho "$*" >> {self.tmp}/snapshots\n[ ! -e {self.tmp}/snap-fails ]\n')
        tool.chmod(0o755)
        (self.bin / 'sudo').write_text(f'#!/bin/sh\n[ "$1" = -n ] || exit 1\nshift\necho sudo >> {self.tmp}/snapshots\nexec "$@"\n')
        (self.bin / 'sudo').chmod(0o755)
        snaps = lambda: (self.tmp / 'snapshots').read_text().splitlines() if (self.tmp / 'snapshots').exists() else []
        (self.clone / 'docker/edge-exit/.env').write_text('STORAGEFORGE_EDGE_WG_PORT=53311\n')
        self.proxy('0.5.5')
        self.proxy('0.5.6')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_PREUPDATE_TOOL=str(tool))
        self.assertEqual((got.returncode, self.here(), snaps()), (0, '0.5.4', []), 'the controller said nothing: nothing goes in, no snapshot')
        self.controller('0.5.5')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_PREUPDATE_TOOL=str(tool))
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertEqual(snaps(), ['sudo', 'pre storageforge --release v0.5.5-proxy'])
        self.assertIn('pre-update snapshot of this host taken', got.stdout)
        self.assertLess(got.stdout.index('pre-update snapshot'), got.stdout.index('building 0.5.5'), 'before anything changes')
        self.controller('0.5.6')
        (self.tmp / 'snap-fails').write_text('')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_PREUPDATE_TOOL=str(tool), STORAGEFORGE_UPDATE_SNAPSHOT='required')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.5'), 'required: nothing installed without one')
        self.assertEqual(snaps()[-1], 'pre storageforge --release v0.5.6-proxy --require')
        self.assertNotIn('0.5.6: compose', ' '.join(self.calls()))
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_PREUPDATE_TOOL=str(tool))
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), 'try (the default): a failed snapshot does not hold the release back')
        self.assertIn('could not be taken: installing v0.5.6-proxy without one', got.stdout)
        self.proxy('0.5.7')
        self.controller('0.5.7')
        n = len(snaps())
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')         # no sf-preupdate on this host
        self.assertEqual((got.returncode, self.here(), len(snaps())), (0, '0.5.7', n), got.stdout + got.stderr)
        self.assertIn('pre-update snapshots are not set up on this host', got.stdout)

    def exit_ready_for(self, version):
        (self.clone / 'docker/edge-exit/.env').write_text('STORAGEFORGE_EDGE_WG_PORT=53311\n')
        self.proxy(version)
        self.controller(version)

    def test_an_exit_that_runs_but_is_not_ready_goes_back(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'notready').write_text('0.5.5\n')                    # running and healthy to Docker, but nginx does not answer
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here(), (self.tmp / 'running').read_text().strip()), (1, '0.5.4', '0.5.4'), got.stderr)
        self.assertIn('0.5.5-proxy did not become ready within 1 seconds and stay ready for 0 seconds (nginx: not ready: nothing '
                      'answers on port 80): going back to 0.5.4', got.stderr)
        self.assertIn('0.5.4 is running again', got.stderr)
        self.assertEqual(self.calls()[-1], '0.5.4: compose -f docker/edge-exit/compose.yml up -d --remove-orphans --no-build')
        self.assertIn('exec -T exit storageforge-edge-exit ready', (self.tmp / 'ready_asked').read_text())

    def test_an_exit_that_stops_being_ready_while_it_settles_goes_back(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'ready_left').write_text('2\n')                       # ready twice, then its loop hangs
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1', STORAGEFORGE_UPDATE_SETTLE='2')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('its loop has not finished a round lately', got.stderr)
        (self.tmp / 'ready_left').unlink()
        self.forget_failed()
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_SETTLE='1')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertGreater(len((self.tmp / 'ready_asked').read_text().splitlines()), 3, 'asked again and again while it settles')

    def test_a_nameserver_exit_is_asked_about_its_nameserver(self):
        self.exit_ready_for('0.5.5')
        (self.clone / 'docker/edge-exit/compose.nameserver.yml').write_text('services: {exit: {}}\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertIn('exec -T exit storageforge-edge-exit ready --nameserver', (self.tmp / 'ready_asked').read_text())

    def test_a_site_that_runs_but_is_not_ready_goes_back(self):
        (self.clone / 'docker/edge-site/.env').write_text('')
        self.proxy('0.5.5')
        self.controller('0.5.5')
        (self.tmp / 'notready').write_text('0.5.5\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='site', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here(), (self.tmp / 'running').read_text().strip()), (1, '0.5.4', '0.5.4'), got.stderr)
        self.assertIn('exec -T site storageforge-edge-site ready', (self.tmp / 'ready_asked').read_text())

    def test_a_controller_without_a_passing_health_check_goes_back(self):
        (self.clone / '.env').write_text('STORAGEFORGE_EDGE_DOMAIN=edge.example.net\n')
        self.proxy('0.5.5')
        (self.tmp / 'nohealthcheck').touch()                              # running, and no health check says it is healthy
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='edge', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('the controller does not pass its health check', got.stderr)
        (self.tmp / 'nohealthcheck').unlink()
        self.forget_failed()
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='edge')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)

    def test_a_controller_rolled_back_during_the_build_holds_the_restart(self):
        (self.clone / 'docker/edge-exit/.env').write_text('STORAGEFORGE_EDGE_WG_PORT=53311\n')
        self.proxy('0.5.5')
        self.proxy('0.5.6')
        self.controller('0.5.6')
        (self.tmp / 'controller_after_build').write_text('0.5.5\n')         # the controller went back while this one built
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('the controller runs 0.5.5 now, older than 0.5.6-proxy: 0.5.6-proxy is built but not started, 0.5.4 keeps running', got.stdout)
        self.assertEqual([c for c in self.calls() if ' up ' in c], [], 'nothing was restarted')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')         # the next run asks again, and takes what it runs now
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertIn('0.5.6-proxy is released, newer than 0.5.5, which the controller runs', got.stdout)

    def test_a_controller_that_cannot_be_reached_before_the_restart_holds_it(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'controller_after_build').write_text('')                 # disconnected: the node gives no release
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('the controller could not say now, signed and fresh, which release it runs: 0.5.5-proxy is built but not started',
                      got.stdout)
        self.assertEqual([c for c in self.calls() if ' up ' in c], [])

    def test_a_window_that_closes_during_the_build_holds_the_restart(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'clock').write_text('0330\n')
        (self.tmp / 'clock_after_build').write_text('0501\n')               # the build ran past the window
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='03:00-05:00')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('the quiet window 03:00-05:00 has closed (it is 05:01 here): 0.5.5-proxy is built but not started', got.stdout)
        self.assertEqual([c for c in self.calls() if ' up ' in c], [], 'the public exit was not restarted outside its window')
        (self.tmp / 'clock').write_text('0400\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='03:00-05:00')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)

    def test_a_slow_controller_answer_that_crosses_the_window_end_holds_the_restart(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'clock').write_text('0458\n')
        (self.tmp / 'clock_on_ask').write_text('0459\n0501\n')    # the question before the restart takes 04:59 to 05:01
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='03:00-05:00')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stdout + got.stderr)
        self.assertEqual(len((self.tmp / 'asked').read_text().splitlines()), 2, 'asked when choosing, and again after the build')
        self.assertIn('the quiet window 03:00-05:00 has closed (it is 05:01 here): 0.5.5-proxy is built but not started', got.stdout)
        self.assertEqual([c for c in self.calls() if ' up ' in c], [], 'the window is looked at after the controller answered')
        (self.tmp / 'clock').write_text('0458\n')
        (self.tmp / 'clock_on_ask').write_text('0459\n0459\n')     # the same, still inside the window when it answers
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='03:00-05:00')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)

    @staticmethod
    def place(name, room=90):
        """Minutes after the window's start that the updater gives a node of this name: cksum's checksum of it, within the window
        but its last half hour"""
        return int(subprocess.run(['cksum'], input=name, capture_output=True, text=True, check=True).stdout.split()[0]) % room

    def test_each_exit_waits_for_its_own_place_in_the_window(self):
        """issue #35, M1: exits on the same window are not all restarted in the same minutes"""
        self.exit_ready_for('0.5.5')
        (self.bin / 'sleep').write_text(f'#!/bin/sh\necho "$1" >> {self.tmp}/slept\nexec /usr/bin/sleep 0.2\n')
        names = [n for n in (f'exit-{i}' for i in range(40)) if self.place(n) > 0][:4]
        places = [self.place(n) for n in names]
        self.assertGreater(len(set(places)), 1, 'names give places across the window')
        self.assertTrue(all(0 < p < 90 for p in places), 'never in its last half hour (03:00-05:00 leaves 90 minutes)')
        (self.tmp / 'unbuildable').write_text('0.5.5\n')      # each run stops after its wait: nothing is installed, or written as failed
        (self.tmp / 'clock').write_text('0300\n')
        for name, at in zip(names, places):
            (self.tmp / 'slept').unlink(missing_ok=True)
            got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='03:00-05:00',
                              STORAGEFORGE_UPDATE_OFFSET=None, STORAGEFORGE_UPDATE_NODE=name)
            slot = f'{3 + at // 60:02d}:{at % 60:02d}'
            self.assertIn(f"0.5.5-proxy waits for this exit's place in the window, {slot} ({name}, {at} minutes after 03:00): {at} minutes",
                          got.stdout, got.stderr)
            self.assertEqual((self.tmp / 'slept').read_text().splitlines()[0], str(at * 60), 'it sleeps until its place')
            self.assertIn('0.5.5-proxy could not be built', got.stderr)
        self.assertFalse((self.clone / '.git' / 'storageforge-update.failed').exists(), 'a build that failed restarted nothing: tried again')
        name, at = names[0], places[0]
        (self.tmp / 'clock').write_text(f'{3 + at // 60:02d}{at % 60:02d}\n')        # its place has come: no wait
        (self.tmp / 'unbuildable').unlink()
        (self.tmp / 'slept').unlink()
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='03:00-05:00',
                          STORAGEFORGE_UPDATE_OFFSET=None, STORAGEFORGE_UPDATE_NODE=name)
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertIn(f"this exit's place in the window is {3 + at // 60:02d}:{at % 60:02d} ({name}): it has come", got.stdout)
        self.assertNotIn(str(at * 60), (self.tmp / 'slept').read_text().splitlines() if (self.tmp / 'slept').exists() else [])

    def test_the_place_in_the_window_can_be_set_and_must_be_inside_it(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'clock').write_text('2310\n')
        (self.tmp / 'unbuildable').write_text('0.5.5\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='23:00-01:00', STORAGEFORGE_UPDATE_OFFSET='70')
        self.assertIn("waits for this exit's place in the window, 00:10 (", got.stdout, 'past midnight too')
        self.assertIn('70 minutes after 23:00): 60 minutes', got.stdout)
        for bad, why in (('120', 'past the end of the window 23:00-01:00'), ('soon', 'it is a number of minutes')):
            got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WINDOW='23:00-01:00', STORAGEFORGE_UPDATE_OFFSET=bad)
            self.assertEqual(got.returncode, 1, bad)
            self.assertIn(why, got.stderr)
        before = len(self.calls())
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='edge', STORAGEFORGE_UPDATE_WINDOW='23:00-01:00', STORAGEFORGE_UPDATE_OFFSET=None)
        self.assertNotIn('place in the window', got.stdout, 'the controller is one: it has no place to take')
        self.assertGreaterEqual(len(self.calls()), before)

    def test_a_release_taken_back_is_not_tried_again_until_a_newer_one(self):
        """issue #35, L1: a release that never becomes ready is not installed and taken back every hour of every window"""
        self.exit_ready_for('0.5.5')
        (self.tmp / 'notready').write_text('0.5.5\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        failed = self.clone / '.git' / 'storageforge-update.failed'
        tag, why = failed.read_text().splitlines()
        self.assertEqual(tag, 'v0.5.5-proxy')
        self.assertRegex(why, r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ 0\.5\.5-proxy did not become ready within 1 seconds')
        self.assertIn('it is not tried again until a newer release comes', (self.tmp / 'syslog').read_text())
        calls = self.calls()
        for _ in range(2):                                                   # the next hours of the window
            got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
            self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stdout + got.stderr)
            self.assertIn('0.5.5-proxy was installed here and taken back (', got.stdout)
        self.assertEqual(self.calls(), calls, 'neither built nor restarted again')
        got = self.run_it('check', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual(got.returncode, 10)
        self.assertIn(f'0.5.5-proxy was installed here and taken back ({why}): it is not tried again until a newer release comes, '
                      f'or {failed} is removed', got.stdout)
        self.proxy('0.5.6')                                                 # the fixed release
        self.controller('0.5.6')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), got.stdout + got.stderr)
        self.assertFalse(failed.exists(), 'a release installed clears it')

    def test_a_release_that_could_not_be_started_is_written_down_too(self):
        self.exit_ready_for('0.5.5')
        (self.bin / 'docker').write_text((self.bin / 'docker').read_text().replace(
            '"compose up"*) echo "$version" > ', '"compose up"*) [ "$version" != 0.5.5 ] || exit 1; echo "$version" > '))
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        self.assertEqual((self.clone / '.git' / 'storageforge-update.failed').read_text().splitlines()[0], 'v0.5.5-proxy')
        self.assertIn('0.5.5-proxy could not be started', (self.clone / '.git' / 'storageforge-update.failed').read_text())

    # ── an exit's update turn (issue #44) ──
    def leased(self):
        f = self.tmp / 'leased'
        return f.read_text().splitlines() if f.exists() else []

    def test_an_exit_installs_in_its_turn_renews_it_before_the_restart_and_hands_it_on_healthy(self):
        self.exit_ready_for('0.5.5')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertEqual(self.leased(), ['--lease 0.5.5', '--lease 0.5.5', '--lease 0.5.5 --healthy'],
                         'asked, renewed just before the restart, and handed on once it stayed ready: for the release without its channel')
        self.assertIn('this exit has the turn to install 0.5.5', got.stdout)
        self.assertIn('the next exit may take its turn', got.stdout)

    def test_an_exit_waits_for_its_turn_while_another_holds_it(self):
        self.exit_ready_for('0.5.5')
        (self.bin / 'sleep').write_text(f'#!/bin/sh\necho "$1" >> {self.tmp}/slept\n')
        (self.tmp / 'lease_answers').write_text('lease wait - exit2 holds the turn for 0.5.5\n' * 3)
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_LEASE_POLL='30', STORAGEFORGE_UPDATE_LEASE_WAIT='60')
        self.assertEqual((got.returncode, self.calls(), self.here()), (0, [], '0.5.4'), got.stdout + got.stderr)
        self.assertIn('0.5.5-proxy waits for this exit\'s turn (exit2 holds the turn for 0.5.5): asked again in 30 seconds', got.stdout)
        self.assertIn('nothing installed this run', got.stdout)
        self.assertEqual(self.leased(), ['--lease 0.5.5'] * 3, 'asked again until its wait ran out; nothing to give back')
        self.assertEqual((self.tmp / 'slept').read_text().split(), ['30', '30'])
        (self.tmp / 'leased').unlink()
        (self.tmp / 'lease_answers').write_text('lease wait - exit2 holds the turn for 0.5.5\n')      # exit2 handed it on meanwhile
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_LEASE_POLL='30')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertEqual(self.leased()[:2], ['--lease 0.5.5', '--lease 0.5.5'])

    def test_a_halted_rollout_installs_nothing(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'lease_answers').write_text('lease halted - the rollout of 0.5.5 is halted: exit2 reported it failed (nginx)\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.calls(), self.here()), (0, [], '0.5.4'), got.stdout + got.stderr)
        self.assertIn('the rollout of 0.5.5 is halted: exit2 reported it failed (nginx): 0.5.5-proxy is not installed here', got.stdout)
        self.assertIn('is halted', (self.tmp / 'syslog').read_text())

    def test_an_exit_whose_release_failed_reports_it_and_halts_the_rollout(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'notready').write_text('0.5.5\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        last = self.leased()[-1]
        self.assertTrue(last.startswith('--lease 0.5.5 --failed 0.5.5-proxy did not become ready within 1 seconds'), self.leased())
        self.assertIn('the rollout to the other exits is halted', got.stdout)

    def test_a_turn_not_used_is_given_back(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'unbuildable').write_text('0.5.5\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual(got.returncode, 1, got.stdout + got.stderr)
        self.assertEqual(self.leased(), ['--lease 0.5.5', '--lease 0.5.5 --give-back'], 'a build that failed restarted nothing: no halt')
        (self.tmp / 'unbuildable').unlink()
        (self.tmp / 'leased').unlink()
        (self.tmp / 'controller_after_build').write_text('0.5.4\n')           # rolled back during the build: not started
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stdout + got.stderr)
        self.assertEqual(self.leased(), ['--lease 0.5.5', '--lease 0.5.5 --give-back'])
        (self.tmp / 'leased').unlink()
        self.controller('0.5.5')
        (self.tmp / 'lease_answers').write_text('lease granted 4102444800 exit1 holds the turn\nlease wait - exit2 holds the turn\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')       # its turn ran out during the build, and exit2 has it now
        self.assertEqual((got.returncode, self.here()), (0, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('this exit no longer has its turn for 0.5.5 (exit2 holds the turn)', got.stdout)

    def test_an_exit_whose_controller_or_container_knows_no_turns_goes_by_its_window(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'lease_answers').write_text('lease none - the controller hands out no update turns (it is older than them)\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertIn('no update turns (the controller hands out no update turns (it is older than them)): this exit goes by its window alone',
                      got.stdout)
        self.assertEqual(self.leased(), ['--lease 0.5.5'], 'no turn held: nothing renewed or reported')
        self.proxy('0.5.6')
        self.controller('0.5.6')
        (self.tmp / 'leased').unlink()
        (self.tmp / 'lease_rc').write_text('2\n')                          # the running exit's command has no --lease
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), got.stdout + got.stderr)
        self.assertIn("this exit's running release cannot ask for a turn", got.stdout)
        (self.tmp / 'lease_rc').write_text('3\n')                          # the controller cannot be reached: nothing taken
        self.proxy('0.5.7')
        self.controller('0.5.7')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit')
        self.assertEqual((got.returncode, self.calls()[-1].split(':')[0], self.here()), (0, '0.5.6', '0.5.6'), got.stdout + got.stderr)
        self.assertIn('whether this exit may take its turn for 0.5.7: nothing installed', got.stdout)

    def test_a_site_and_the_controller_take_no_turn(self):
        (self.clone / 'docker/edge-site/.env').write_text('')
        self.proxy('0.5.5')
        self.controller('0.5.5')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='site')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertEqual(self.leased(), [])

    def test_settling_wants_a_new_round_of_the_loop(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'round_frozen').write_text('1000\n')                  # ready each time, but the loop never finishes another round
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='2', STORAGEFORGE_UPDATE_SETTLE='1')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('its loop has finished no round since 1000', got.stderr)
        (self.tmp / 'round_frozen').unlink()
        self.forget_failed()
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_SETTLE='1')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)

    def test_a_second_passing_between_two_looks_at_the_clock_does_not_keep_a_frozen_round(self):
        # The clock moves a second on each time it is read, so every second boundary falls inside settled(): it must read the
        # clock once per look. Read twice, "no newer round" saw 1 second of the 2 to settle and "settled" saw 2, and kept it
        self.exit_ready_for('0.5.5')
        (self.tmp / 'round_frozen').write_text('1000\n')
        (self.tmp / 'epoch').write_text('1800000000\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='8', STORAGEFORGE_UPDATE_SETTLE='2')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('its loop has finished no round since 1000', got.stderr)
        (self.tmp / 'round_frozen').unlink()
        self.forget_failed()
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='8', STORAGEFORGE_UPDATE_SETTLE='2')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)

    def test_going_back_looks_at_the_release_before_at_least_once(self):
        # A second passes between each two reads of the clock: the release before is still looked at before its wait is over
        self.exit_ready_for('0.5.5')
        (self.tmp / 'notready').write_text('0.5.5\n')
        (self.tmp / 'epoch').write_text('1800000000\n')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here(), (self.tmp / 'running').read_text().strip()), (1, '0.5.4', '0.5.4'), got.stderr)
        self.assertIn('0.5.4 is running again', got.stderr)

    def test_a_ready_answer_without_its_round_is_not_ready(self):
        self.exit_ready_for('0.5.5')
        (self.tmp / 'ready_cmd').write_text('#!/bin/sh\necho "bundle: ready"\n')
        (self.tmp / 'ready_cmd').chmod(0o755)
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1')
        self.assertEqual((got.returncode, self.here()), (1, '0.5.4'), got.stdout + got.stderr)
        self.assertIn('the exit does not say when its loop last finished a round', got.stderr)

    def real_ready(self):
        """The stand-in answers `ready` with the exit's own readiness (storageforge_edge.exit.ready and node.loop_ready) for a
        joined exit with a bundle applied, whose loop pulls every second (fresh for 3 seconds); nginx is said to answer.
        Returns a function that marks a round of its loop, as the loop does."""
        import sys

        from edgefake import Edge
        from storageforge_edge import node as edgenode
        e = Edge()
        self.addCleanup(e.close)
        n = e.join('exit1')
        e.bundle('exit1', [('exit/a.conf', 0o644, 'a\n')])
        self.assertTrue(n.pull_once(e.transport, run=lambda argv, cwd, env: (0, ''))['ok'])
        run = e.root / 'run'
        run.mkdir()
        code = ('import sys; from storageforge_edge import exit as x; x.nginx_answers = lambda: (True, "nginx answers"); '
                'x.waf_answers = lambda: (True, "ModSecurity blocks"); x.bouncer_answers = lambda: (True, "bouncer answered"); '
                f'sys.exit(x.main(["--state", {json.dumps(str(n.path))}, "ready"]))')
        (self.tmp / 'ready_cmd').write_text(f'#!/bin/sh\nexport PYTHONPATH={HERE} STORAGEFORGE_EDGE_EXIT_RUN={run} '
                                            f'STORAGEFORGE_EDGE_PULL_EVERY=1\ncd {HERE}\nexec {sys.executable} -c \'{code}\'\n')
        (self.tmp / 'ready_cmd').chmod(0o755)
        self.assertEqual(edgenode.ready_fresh(1), 3)
        return lambda: edgenode.mark_ready(run, n, (True, 'the set in use is taken'), None, True)

    def test_a_loop_that_finished_one_round_and_hung_is_not_kept(self):
        self.exit_ready_for('0.5.5')
        mark = self.real_ready()
        mark()                                                            # one round, then the loop hangs: the marker stays as it is
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='1', STORAGEFORGE_UPDATE_SETTLE='1')
        self.assertEqual((got.returncode, self.here(), (self.tmp / 'running').read_text().strip()), (1, '0.5.4', '0.5.4'),
                         got.stdout + got.stderr)
        # Taken back either way: the round goes stale (ready says no), or settling ends first with no newer round. Which comes
        # first depends on where the second boundaries fall, and both are right
        self.assertRegex(got.stderr, r'bundle: not ready: its loop has not finished a round lately|its loop has finished no round since \d+')
        self.assertIn('0.5.4 is running again', got.stderr)

    def test_a_loop_that_goes_on_is_kept_after_settling_longer_than_its_rounds_may_be_old(self):
        self.exit_ready_for('0.5.5')
        mark = self.real_ready()
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                mark()
                stop.wait(0.5)
        t = threading.Thread(target=loop, daemon=True)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(stop.set)
        started = time.monotonic()
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='exit', STORAGEFORGE_UPDATE_WAIT='5', STORAGEFORGE_UPDATE_SETTLE='1')
        self.assertEqual((got.returncode, self.here()), (0, '0.5.5'), got.stdout + got.stderr)
        self.assertGreaterEqual(time.monotonic() - started, 3, 'a settle of 1 is stretched past the 3 seconds a round may be old')

    @unittest.skipUnless(shutil.which('ssh-keygen'), 'needs ssh-keygen')
    def test_signatures_are_checked_for_a_node_as_for_the_stack(self):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'ours', '-f', str(self.tmp / 'ours')], check=True)
        signers = self.tmp / 'signers'
        signers.write_text(f'release@storageforge namespaces="git" {(self.tmp / "ours.pub").read_text()}')
        (self.clone / 'docker/edge-site/.env').write_text('')
        self.proxy('0.5.5')
        self.controller('0.5.9')
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='site', STORAGEFORGE_UPDATE_SIGNERS=str(signers))
        self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), got.stdout + got.stderr)
        self.assertIn('not signed by a key', got.stderr)
        self.proxy('0.5.6', sign=str(self.tmp / 'ours'))
        files = 'docker/edge-site/compose.yml:docker/edge-site/compose.dns.yml'
        got = self.run_it('apply', STORAGEFORGE_UPDATE_ROLE='site', STORAGEFORGE_UPDATE_SIGNERS=str(signers), STORAGEFORGE_UPDATE_COMPOSE_FILES=files)
        self.assertEqual((got.returncode, self.here()), (0, '0.5.6'), got.stdout + got.stderr)
        self.assertEqual(self.calls()[0], '0.5.6: compose -f docker/edge-site/compose.yml -f docker/edge-site/compose.dns.yml build --quiet')
        self.assertIn('exec -T site storageforge-edge-site release --controller', (self.tmp / 'asked').read_text())

    def test_an_unknown_role_and_compose_files_outside_the_clone_are_refused(self):
        self.proxy('0.5.5')
        for env in ({'STORAGEFORGE_UPDATE_ROLE': 'router'},
                    {'STORAGEFORGE_UPDATE_ROLE': 'site', 'STORAGEFORGE_UPDATE_COMPOSE_FILES': '../../etc/compose.yml'},
                    {'STORAGEFORGE_UPDATE_ROLE': 'site', 'STORAGEFORGE_UPDATE_COMPOSE_FILES': '/etc/compose.yml'},
                    {'STORAGEFORGE_UPDATE_ROLE': 'site', 'STORAGEFORGE_UPDATE_COMPOSE_FILES': 'docker/edge-site/none.yml'}):
            got = self.run_it('apply', **env)
            self.assertEqual((got.returncode, self.calls(), self.here()), (1, [], '0.5.4'), env)


if __name__ == '__main__':
    unittest.main()
