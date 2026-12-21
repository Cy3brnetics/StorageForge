"""Random tests of the backup tools' adapter (backuptools.py, BK-03) with hostile values: a folder, a repository folder, exclude rules, a
backend address and a host name built from every piece of shell syntax test_props_scripts uses. Each value is refused with a ValueError, or
it reaches the conf and the tool as data: one quoted word in the conf, one word of the tool's command line (a path, never read as an
option), or a line of the exclude file. The conf and the bk_* kit are checked as text here; HostileInBash runs them in bash."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from props import HAVE, example, given, settings, st, scaled
from storageforge_index import backuptools as bt
from storageforge_index import pqpolicy
from test_props_scripts import hostile, runnable
from test_backuptools import ALL_KEX_SSH, STAND_IN

path = st.builds(lambda a, b: '/' + a + ('/' + b if b else ''), hostile, hostile | st.just(''))


def build(tool, kind, src, repo, excludes, where, host):
    j = {'id': 'p1-s1', 'tool': tool, 'kind': kind, 'src': src, 'host': host, 'key_secret': 'K', 'keep': {'daily': 3}, 'excludes': excludes}
    if kind == 'local':
        j['repo'] = repo
    elif kind == 'host':
        j.update(repo=repo, repo_host='backup01', repo_port=22)
    else:
        j.update(backend='s3', where=where, credentials=[])
    try:
        return bt.validate(j)
    except ValueError as exc:
        assert str(exc), 'refused with no reason'
        return None


inputs = st.tuples(st.sampled_from(bt.TOOLS), st.sampled_from(('local', 'host', 'backend')), path, path,
                   st.lists(hostile, max_size=3), hostile, hostile | st.just('nas01'))


@unittest.skipUnless(HAVE, 'needs hypothesis (pip install hypothesis; CI has it)')
class HostileValues(unittest.TestCase):
    @settings(max_examples=scaled(40, 1500))
    @given(inputs)
    def test_a_value_is_refused_or_stays_one_word(self, args):
        j = build(*args)
        if j is None:
            return
        text = bt.conf_lines(j) + 'EXCLUDES=(' + ' '.join(shlex.quote(x) for x in j['excludes']) + ')\n'
        self.assertFalse(runnable(text + bt.BASH), text)
        for verb in bt.VERBS:
            kw = {'snapshot': {'restic': 'abcdef12', 'borg': 'sf-p1-s1.2026-01-01T00:00:00', 'kopia': 'k' + 'a' * 32}[j['tool']], 'rel': 'x',
                  'target': '/t'} if verb in ('ls', 'restore') else {}
            for c in bt.words(j, verb, **kw):
                for w in c['argv'][1:]:
                    self.assertFalse(w.startswith('-') and not w.startswith('--') and w not in ('-o', '-l'), (verb, w))
                self.assertFalse(set(j['excludes']) & set(c['argv']), 'an exclude rule is a line of the exclude file')
                if verb == 'backup' and j['tool'] != 'kopia':
                    self.assertEqual(c['argv'][-1], j['src'])


@unittest.skipUnless(HAVE, 'needs hypothesis (pip install hypothesis; CI has it)')
class HostileInBash(unittest.TestCase):
    """The same values, through bash: the conf sourced and bk_*_backup run against a stand-in tool."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix='sf-bkp-'))
        cls.bin, cls.fake = cls.tmp / 'bin', cls.tmp / 'fake'
        cls.bin.mkdir()
        cls.fake.mkdir()
        for t in bt.TOOLS:
            (cls.bin / t).write_text(STAND_IN)
            (cls.bin / t).chmod(0o755)
        (cls.bin / 'ssh').write_text(ALL_KEX_SSH)
        (cls.bin / 'ssh').chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @settings(max_examples=scaled(15, 500), deadline=None)
    @given(inputs)
    @example(('restic', 'host', '/srv/a', '/backup/a', [], 'x', 'nas01'))
    @example(('borg', 'host', '/srv/a', '/backup/a', [], 'x', 'nas01'))
    @example(('kopia', 'host', '/srv/a', '/backup/a', [], 'x', 'nas01'))
    def test_the_tool_gets_the_values_as_given(self, args):
        j = build(*args)
        if j is None:
            return
        for f in self.fake.glob('*'):
            f.unlink()
        etc, var = self.tmp / 'etc', self.tmp / 'var'
        (etc / 'jobs').mkdir(parents=True, exist_ok=True)
        (etc / 'jobs' / 'p1-s1.repokey').write_text('key\n')
        canary = self.tmp / 'canary'
        script = (f'ETC={shlex.quote(str(etc))} VAR={shlex.quote(str(var))}\ndie() {{ exit 2; }}\nsfcanary() {{ touch {shlex.quote(str(canary))}; }}\n'
                  + pqpolicy.SHELL_FN + pqpolicy.KEX_FOR + bt.BASH + f'ID=p1-s1 SRC={shlex.quote(j["src"])}\n' + bt.conf_lines(j)
                  + 'EXCLUDES=(' + ' '.join(shlex.quote(x) for x in j['excludes']) + ')\nbk_paths\nbk backup\n')
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True).returncode, 0, script[-2000:])
        subprocess.run(['bash', '-c', script], capture_output=True, timeout=30,
                       env={'PATH': f'{self.bin}:/usr/bin:/bin', 'FAKE_DIR': str(self.fake), 'HOME': str(self.tmp)})
        self.assertFalse(canary.exists(), 'a value ran as a command')
        argv = (self.fake / 'call.1.argv').read_bytes().decode().split('\0')[:-1]
        want = bt.words(j, 'backup', etc=str(etc), var=str(var), cache=str(var / 'cache'))[0]['argv']
        self.assertEqual(argv, want)
        if j['excludes'] and j['tool'] != 'kopia':
            self.assertEqual((var / 'jobs' / 'p1-s1' / 'excludes').read_bytes().decode(), ''.join(x + '\n' for x in j['excludes']))


if __name__ == '__main__':
    unittest.main()
