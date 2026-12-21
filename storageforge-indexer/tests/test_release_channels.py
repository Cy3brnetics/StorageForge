"""Releases of all four maintained branches: the release workflow (.github/workflows/release.yml) and the one-line installer's
--auto-update (install.sh at the repository root). docker/update/storageforge-update and selfupdate.py, which read the same tags,
are tested in test_selfupdate.py.

What must hold: a tag is vX.Y.Z[.N] for main or the same with -mcp, -proxy or -mcp-proxy, and is released only when it is on its
branch and names the version in the code it tags; only main's release is marked the latest; the installer installs main's newest
release by default (never another branch's), writes the channel it installed, and with --auto-update installs the update service and
timer for that folder and channel, pointing at the shipped release signers, and touches nothing else. Every run here is in a temporary
folder with stand-in docker, systemctl and sudo: nothing reaches the real home, Docker or systemd."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent.parent
REPO = HERE.parent
WORKFLOW = REPO / '.github' / 'workflows' / 'release.yml'
INSTALL = REPO / 'install.sh'
GIT_ENV = {'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid', 'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.invalid',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_SYSTEM': '/dev/null', 'GIT_TERMINAL_PROMPT': '0'}


def git(cwd, *args):
    return subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={'PATH': os.environ['PATH'], 'HOME': str(cwd), **GIT_ENV}).stdout


def commit(work, version, message):
    init = work / 'storageforge-indexer' / 'storageforge_index' / '__init__.py'
    init.parent.mkdir(parents=True, exist_ok=True)
    init.write_text(f"__version__ = '{version}'\n")
    git(work, 'add', '-A')
    git(work, 'commit', '-q', '--allow-empty', '-m', message)
    return git(work, 'rev-parse', 'HEAD').strip()


def steps():
    return {s.get('name'): s for s in yaml.safe_load(WORKFLOW.read_text())['jobs']['draft']['steps']}


@unittest.skipUnless(shutil.which('git') and shutil.which('bash'), 'needs git and bash')
class Workflow(unittest.TestCase):
    """The workflow's own shell, run as the runner runs it (bash -eo pipefail), in a clone whose origin has the four branches."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.origin, self.work = self.tmp / 'origin', self.tmp / 'work'
        self.origin.mkdir()
        git(self.origin, 'init', '-q', '-b', 'main')
        self.sha = {'main': commit(self.origin, '0.7.0', 'main 0.7.0')}
        for branch, base in (('mcp', 'main'), ('proxy', 'main'), ('mcp-proxy', 'mcp'), ('sf-files', 'main')):
            git(self.origin, 'checkout', '-q', '-b', branch, base)
            self.sha[branch] = commit(self.origin, '0.7.0', f'{branch} 0.7.0')
        git(self.origin, 'checkout', '-q', 'main')
        self.sha['main 0.7.0.1'] = commit(self.origin, '0.7.0.1', 'main 0.7.0.1')
        git(self.tmp, 'clone', '-q', str(self.origin), str(self.work))
        tools = self.work / 'storageforge-indexer' / 'tools'
        tools.mkdir(parents=True)
        shutil.copy(HERE / 'tools' / 'release_notes.py', tools)
        (self.work / 'CHANGELOG.md').write_text('# Changelog\n\n## 0.7.0 — 2026-12-20\n\n- the notes of 0.7.0\n\n## 0.6.12 — 2026-12-01\n\n- older\n')
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        (self.bin / 'gh').write_text(f'#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done > {self.tmp}/gh-args\n')
        (self.bin / 'gh').chmod(0o755)

    def run_step(self, name, at, **env):
        """One step's `run`, at commit `at` checked out as the runner's checkout of the tag has it."""
        git(self.work, 'checkout', '-q', '--detach', at)
        out = self.tmp / 'output'
        out.write_text('')
        got = subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', steps()[name]['run']], cwd=self.work, capture_output=True, text=True,
                             env={'PATH': f'{self.bin}:{os.environ["PATH"]}', 'HOME': str(self.tmp), 'GITHUB_SHA': at, 'GITHUB_OUTPUT': str(out),
                                  'RUNNER_TEMP': str(self.tmp), **GIT_ENV, **env})
        return got, dict(line.split('=', 1) for line in out.read_text().splitlines() if '=' in line)

    def tag(self, tag, at):
        return self.run_step('The tag, its branch and its version', at, TAG=tag)

    def test_the_workflow_runs_on_every_release_tag_with_least_privilege(self):
        doc = yaml.safe_load(WORKFLOW.read_text())
        self.assertEqual(doc[True]['push']['tags'], ['v[0-9]*'])          # yaml reads `on:` as True
        self.assertEqual(doc['permissions'], {})
        self.assertEqual(doc['jobs']['draft']['permissions'], {'contents': 'write'})
        self.assertFalse(steps()[None]['with']['persist-credentials'])
        for step in steps().values():
            self.assertNotIn('${{', step.get('run', ''), f'{step.get("name")}: a value reaches the shell through env, never pasted into it')

    def test_each_branch_releases_its_own_tags(self):
        for tag, at, want in (('v0.7.0', 'main', ('0.7.0', 'main')), ('v0.7.0-mcp', 'mcp', ('0.7.0', 'mcp')), ('v0.7.0-proxy', 'proxy', ('0.7.0', 'proxy')),
                              ('v0.7.0-mcp-proxy', 'mcp-proxy', ('0.7.0', 'mcp-proxy')), ('v0.7.0-sf-files', 'sf-files', ('0.7.0', 'sf-files')), ('v0.7.0.1', 'main 0.7.0.1', ('0.7.0.1', 'main')),
                              ('v0.7.0-mcp-proxy', 'mcp', ('0.7.0', 'mcp-proxy'))):     # mcp is merged into mcp-proxy: its commit is on it
            with self.subTest(tag=tag, at=at):
                got, out = self.tag(tag, self.sha[at])
                self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
                self.assertEqual((out['version'], out['branch']), want)

    def test_a_tag_off_its_branch_is_refused(self):
        for tag, at in (('v0.7.0', 'mcp'), ('v0.7.0-mcp', 'proxy'), ('v0.7.0-proxy', 'mcp'), ('v0.7.0-mcp', 'mcp-proxy'), ('v0.7.0-proxy', 'mcp-proxy')):
            with self.subTest(tag=tag, at=at):
                got, out = self.tag(tag, self.sha[at])
                self.assertEqual((got.returncode, out), (1, {}))
                self.assertIn(f'is not on {tag.split("-", 1)[1] if "-" in tag else "main"}', got.stdout)

    def test_a_tag_that_is_not_a_release_or_not_the_code_s_version_is_refused(self):
        for tag in ('v0.7.0-rc1', 'v0.7.0-mcp-rc1', 'v0.7.0-nightly', 'v0.7.0-edge', 'v0.7-mcp', 'v0.7.0-', 'v0.7.0-MCP', 'v0.7.0-proxy-mcp'):
            with self.subTest(tag):
                got, out = self.tag(tag, self.sha['main'])
                self.assertEqual((got.returncode, out), (1, {}), got.stdout)
                self.assertIn('is not a release tag', got.stdout)
        for tag, at in (('v0.7.1', 'main'), ('v0.7.1-mcp', 'mcp'), ('v0.7.0', 'main 0.7.0.1')):
            with self.subTest(tag):
                got, out = self.tag(tag, self.sha[at])
                self.assertEqual((got.returncode, out), (1, {}), got.stdout)
                self.assertIn('the version in storageforge_index/__init__.py is', got.stdout)

    def test_notes_come_from_the_version_s_section(self):
        got, _ = self.run_step('Notes from the changelog', self.sha['mcp'], VERSION='0.7.0')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual((self.tmp / 'notes.md').read_text(), '- the notes of 0.7.0\n')
        got, _ = self.run_step('Notes from the changelog', self.sha['main'], VERSION='0.7.1')
        self.assertEqual(got.returncode, 1)

    def test_only_main_s_draft_is_the_latest_and_each_is_titled_by_its_branch(self):
        for tag, version, branch, title, latest in (('v0.7.0', '0.7.0', 'main', 'StorageForge 0.7.0', 'true'),
                                                    ('v0.7.0-mcp', '0.7.0', 'mcp', 'StorageForge 0.7.0 (mcp)', 'false'),
                                                    ('v0.7.0.1-mcp-proxy', '0.7.0.1', 'mcp-proxy', 'StorageForge 0.7.0.1 (mcp-proxy)', 'false')):
            with self.subTest(tag):
                got, _ = self.run_step('Draft release', self.sha['main'], TAG=tag, VERSION=version, BRANCH=branch, GH_TOKEN='x')
                self.assertEqual(got.returncode, 0, got.stderr)
                args = (self.tmp / 'gh-args').read_text().splitlines()
                self.assertEqual(args[:5], ['release', 'create', tag, '--draft', '--verify-tag'])
                self.assertIn(f'--latest={latest}', args)
                self.assertEqual(args[args.index('--title') + 1], title)
                self.assertEqual(args[-2:], [f'{self.tmp}/StorageForge-{tag[1:]}.tar.gz', f'{self.tmp}/SHA256SUMS'])


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux', 'needs git, sh and Linux')
class Installer(unittest.TestCase):
    """install.sh against a local repository with releases on two branches, with stand-in docker, systemctl and sudo."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.upstream, self.bin, self.units, self.dir = self.tmp / 'upstream', self.tmp / 'bin', self.tmp / 'units', self.tmp / 'sf'
        for d in (self.upstream, self.bin, self.units):
            d.mkdir()
        update = self.upstream / 'storageforge-indexer' / 'docker' / 'update'
        update.mkdir(parents=True)
        for name in ('storageforge-update', 'storageforge-update.timer', 'storageforge-update.service', 'release_signers'):
            shutil.copy2(HERE / 'docker' / 'update' / name, update)
        git(self.upstream, 'init', '-q', '-b', 'main')
        commit(self.upstream, '0.7.0', 'main 0.7.0')
        git(self.upstream, 'tag', '-a', '-m', '0.7.0', 'v0.7.0')
        git(self.upstream, 'checkout', '-q', '-b', 'mcp')
        for v in ('0.7.0', '0.8.0'):
            commit(self.upstream, v, f'mcp {v}')
            git(self.upstream, 'tag', '-a', '-m', v, f'v{v}-mcp')
        commit(self.upstream, '0.9.0', 'mcp 0.9.0-rc1')           # a commit of its own: of two tags on one, git names the newer
        git(self.upstream, 'tag', '-a', '-m', 'rc', 'v0.9.0-rc1')
        git(self.upstream, 'checkout', '-q', 'main')
        for name, body in (('docker', f'echo "docker $*" >> {self.tmp}/calls'), ('systemctl', f'echo "systemctl $*" >> {self.tmp}/calls'),
                           ('sudo', f'echo "sudo $*" >> {self.tmp}/calls; exit 1')):
            (self.bin / name).write_text(f'#!/bin/sh\n{body}\n')
            (self.bin / name).chmod(0o755)

    def install(self, *args, **env):
        return subprocess.run([shutil.which('sh'), str(INSTALL), '--dir', str(self.dir), *args], capture_output=True, text=True,
                              env={'PATH': f'{self.bin}:{os.environ["PATH"]}', 'HOME': str(self.tmp), 'STORAGEFORGE_REPO': str(self.upstream),
                                   'STORAGEFORGE_UNIT_DIR': str(self.units), **GIT_ENV, **env})

    def calls(self, prog):
        f = self.tmp / 'calls'
        return [c.split(' ', 1)[1] for c in f.read_text().splitlines() if c.startswith(prog + ' ')] if f.exists() else []

    def env(self):
        return (self.dir / 'storageforge-indexer' / '.env').read_text().splitlines()

    def head(self):
        return git(self.dir, 'describe', '--tags', '--exact-match', 'HEAD').strip()

    def test_without_auto_update_main_s_newest_release_and_nothing_of_systemd(self):
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.head(), 'v0.7.0', 'never another branch\'s v0.8.0-mcp, nor an -rc1')
        self.assertIn('STORAGEFORGE_UPDATE_CHANNEL=main', self.env())
        self.assertEqual((self.calls('systemctl'), self.calls('sudo'), list(self.units.iterdir())), ([], [], []))
        self.assertNotIn('Automatic updates', got.stdout)

    def test_auto_update_on_a_branch_installs_the_service_and_timer_for_that_channel(self):
        got = self.install('--branch', 'mcp', '--auto-update')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        app = self.dir / 'storageforge-indexer'
        self.assertIn('STORAGEFORGE_UPDATE_CHANNEL=mcp', self.env())
        service = (self.units / 'storageforge-update.service').read_text().splitlines()
        for line in (f'User={subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()}', f'Environment=STORAGEFORGE_DIR={app}',
                     'Environment=STORAGEFORGE_UPDATE_CHANNEL=mcp', f'Environment=STORAGEFORGE_UPDATE_SIGNERS={app}/docker/update/release_signers',
                     f'ExecStart={app}/docker/update/storageforge-update apply'):
            self.assertIn(line, service)
        self.assertNotIn('STORAGEFORGE_UPDATE_TRUST_REMOTE', '\n'.join(service))
        self.assertTrue((app / 'docker' / 'update' / 'release_signers').is_file())
        self.assertEqual((self.units / 'storageforge-update.timer').read_text(), (HERE / 'docker' / 'update' / 'storageforge-update.timer').read_text())
        self.assertEqual(self.calls('systemctl'), ['daemon-reload', 'enable --now storageforge-update.timer'])
        self.assertEqual(self.calls('sudo'), [])
        self.assertIn('Automatic updates are on', got.stdout)
        self.assertIn('mcp release', got.stdout)

    def test_auto_update_from_a_branch_release_follows_its_branch_and_no_start_enables_nothing(self):
        got = self.install('--ref', 'v0.8.0-mcp', '--auto-update', '--no-start')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.head(), 'v0.8.0-mcp')
        self.assertIn('Environment=STORAGEFORGE_UPDATE_CHANNEL=mcp', (self.units / 'storageforge-update.service').read_text())
        self.assertEqual(self.calls('systemctl'), ['daemon-reload'])
        self.assertIn('systemctl enable --now storageforge-update.timer', got.stdout)
        self.assertEqual([c for c in self.calls('docker') if c.startswith('compose up')], [])

    def test_auto_update_needs_systemd_and_says_so(self):
        (self.bin / 'systemctl').unlink()
        tools = self.tmp / 'tools'                    # what install.sh runs, and no systemctl
        tools.mkdir()
        for name in ('sh', 'git', 'id', 'uname', 'grep', 'mktemp', 'cat', 'chmod', 'dirname', 'mkdir', 'ls', 'od', 'tr', 'head', 'rm', 'install'):
            (tools / name).symlink_to(shutil.which(name))
        got = self.install('--auto-update', PATH=f'{self.bin}:{tools}')
        self.assertEqual(got.returncode, 1)
        self.assertIn('--auto-update needs systemd', got.stderr)
        self.assertEqual(list(self.units.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
