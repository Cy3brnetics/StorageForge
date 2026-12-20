"""Never as root, and never the host's /etc (#32): tests/rootguard.py's guard, its drop, and the check at the end of a run.

Named to sort first, so `python -m unittest discover -s tests` imports it, and so refuses or drops root, before any other test module.
Nothing here becomes root or drops from it: the uid is handed in."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import pwd
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock



def user(name, uid, home='/nonexistent'):
    return pwd.struct_passwd((name, 'x', uid, uid, '', home, '/bin/sh'))


class Guard(unittest.TestCase):
    def test_a_normal_user_runs_and_nothing_is_dropped(self):
        drops = []
        rootguard.guard(euid=1000, environ={}, dropper=drops.append)
        rootguard.guard(euid=1000, environ={rootguard.OPT_IN: '1'}, dropper=drops.append)
        self.assertEqual(drops, [])

    def test_root_without_the_opt_in_is_refused(self):
        for env in ({}, {rootguard.OPT_IN: '0'}, {rootguard.OPT_IN: 'yes'}, {rootguard.OPT_IN: ''}):
            with self.assertRaises(rootguard.Refused) as got:
                rootguard.guard(euid=0, environ=env, dropper=lambda who: self.fail('dropped without the opt-in'))
            self.assertEqual(got.exception.code, 2)
            self.assertIn('SF_TESTS_ALLOW_ROOT=1', got.exception.why)
            self.assertIn('sudoers', got.exception.why)

    def test_root_with_the_opt_in_drops_to_the_user_sudo_came_from(self):
        drops = []
        with mock.patch.object(rootguard.pwd, 'getpwuid', lambda uid: user('gabe', uid)):
            rootguard.guard(euid=0, environ={rootguard.OPT_IN: '1', 'SUDO_UID': '1000'}, dropper=drops.append)
        self.assertEqual([(w.pw_name, w.pw_uid) for w in drops], [('gabe', 1000)])

    def test_a_named_user_comes_first_and_root_is_never_a_target(self):
        users = {'tester': user('tester', 1500), 'root': user('root', 0)}
        with mock.patch.object(rootguard.pwd, 'getpwnam', users.__getitem__), \
             mock.patch.object(rootguard.pwd, 'getpwuid', lambda uid: user('other', uid)):
            self.assertEqual(rootguard.target({rootguard.AS_USER: 'tester', 'SUDO_UID': '1000'}).pw_uid, 1500)
            self.assertEqual(rootguard.target({rootguard.AS_USER: '1600'}).pw_uid, 1600)
            for bad in ('root', 'ghost'):
                with self.assertRaises(rootguard.Refused):
                    rootguard.target({rootguard.AS_USER: bad})
            with self.assertRaises(rootguard.Refused):
                rootguard.target({rootguard.AS_USER: '0'})

    def test_without_sudo_the_checkouts_owner_then_nobody(self):
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.object(rootguard.pwd, 'getpwuid', lambda uid: user('owner', uid)), \
             mock.patch.object(rootguard.pwd, 'getpwnam', lambda n: user(n, 65534)):
            mine = os.stat(d).st_uid
            got = rootguard.target({'SUDO_UID': '0'}, checkout=Path(d))
            self.assertEqual(got.pw_uid, mine if mine else 65534)
            fake = mock.Mock(**{'stat.return_value.st_uid': 0})
            self.assertEqual(rootguard.target({}, checkout=fake).pw_name, 'nobody')

    def test_the_drop_sets_groups_gid_then_uid_and_root_cannot_come_back(self):
        calls = []
        rec = lambda name: (lambda *a: calls.append((name, a)))   # noqa: E731
        with tempfile.TemporaryDirectory() as home, \
             mock.patch.multiple(rootguard.os, initgroups=rec('initgroups'), setresgid=rec('setresgid'), setresuid=rec('setresuid'),
                                 setuid=mock.Mock(side_effect=PermissionError), access=lambda p, m: True), \
             mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': '/run/user/0'}):
            rootguard.drop(user('tester', 1500, home), checkout=Path(home))
            self.assertEqual(os.environ['HOME'], home)
            self.assertEqual(os.environ['USER'], 'tester')
            self.assertNotIn('XDG_RUNTIME_DIR', os.environ)
        self.assertEqual([c[0] for c in calls], ['initgroups', 'setresgid', 'setresuid'])
        self.assertEqual(calls[2][1], (1500, 1500, 1500))

    def test_a_user_who_cannot_write_the_checkout_is_refused(self):
        with mock.patch.multiple(rootguard.os, initgroups=mock.Mock(), setresgid=mock.Mock(), setresuid=mock.Mock(),
                                 setuid=mock.Mock(side_effect=PermissionError), access=lambda p, m: False), \
             mock.patch.dict(os.environ, {}), \
             mock.patch.object(rootguard.tempfile, 'mkdtemp', lambda prefix: '/tmp/x'):
            with self.assertRaises(rootguard.Refused) as got:
                rootguard.drop(user('nobody', 65534), checkout=Path('/srv/sf'))
        self.assertIn('cannot write /srv/sf', got.exception.why)

    def test_a_refusal_stops_the_whole_process_with_its_reason(self):
        # discovery would catch a SystemExit raised at import and run the other modules: the refusal must end the process itself
        here = Path(__file__).resolve().parent
        r = subprocess.run([sys.executable, '-c', 'import rootguard; rootguard.refuse_loudly(rootguard.guard, euid=0, environ={}); print("ran on")'],
                           cwd=here, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertNotIn('ran on', r.stdout)
        self.assertIn('does not run as root', r.stderr)

    def test_every_way_in_calls_the_guard(self):
        here = Path(__file__).resolve().parent
        self.assertIn('rootguard.refuse_loudly(rootguard.guard)', (here / 'run.py').read_text())
        self.assertIn('rootguard.refuse_loudly(rootguard.guard)', (here / 'conftest.py').read_text())
        first = sorted(p.name for p in here.glob('test*.py'))[0]
        self.assertEqual(first, Path(__file__).name, 'discovery must import this module before any other')


SWEEP = r"""
import importlib, os, sys
import rootguard
os.geteuid = lambda: 0                       # as root, for the guard; nothing here is really root
for k in (rootguard.OPT_IN, rootguard.ROOT_ONLY, rootguard.CHECKED_BY):
    os.environ.pop(k, None)
class Stopped(BaseException):
    pass
def refuse(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except rootguard.Refused:
        raise Stopped()
rootguard.refuse_loudly = refuse
for name in sys.argv[1:]:
    rootguard._installed = False
    sys.modules.pop(name, None)
    try:
        importlib.import_module(name)
    except Stopped:
        continue
    except BaseException as e:
        print(f'{name} (import failed before any refusal: {type(e).__name__})')
        continue
    print(name)
"""


class EveryModule(unittest.TestCase):
    """Every test file refuses root on its own, whichever way it is run (#32): one module run alone used to write the host."""
    here = Path(__file__).resolve().parent

    def test_every_test_module_refuses_root_when_run_alone(self):
        names = sorted(p.stem for p in self.here.glob('test_*.py'))
        self.assertGreater(len(names), 300)
        env = {**os.environ, 'PYTHONPATH': os.pathsep.join(filter(None, (str(self.here.parent), os.environ.get('PYTHONPATH'))))}
        r = subprocess.run([sys.executable, '-c', SWEEP, *names], cwd=self.here, env=env, capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        self.assertEqual(r.stdout.split('\n')[:-1], [], 'these test modules can be run alone as root: start them with the guard '
                                                       '(tests/README.md, never as root)')

    def test_the_guard_is_every_test_modules_first_statement(self):
        import ast
        late = []
        for f in sorted(self.here.glob('test_*.py')):
            body = ast.parse(f.read_text()).body
            i = 1 if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) else 0
            while i < len(body) and isinstance(body[i], ast.ImportFrom) and body[i].module == '__future__':
                i += 1
            ok = (i + 1 < len(body) and 'rootguard' in ast.unparse(body[i]) and isinstance(body[i], (ast.Try, ast.Import))
                  and ast.unparse(body[i + 1]) == 'rootguard.install()')
            if not ok:
                late.append(f.name)
        self.assertEqual(late, [], 'rootguard.install() must come before anything else is imported')


class RootOnly(unittest.TestCase):
    """The one test that needs root (a chroot) runs as root alone, in the Docker test stage, and nothing else does."""
    ID = 'test_platform.ScriptHeaderTests.test_job_keys_read_the_job_folder_and_nothing_else'

    def test_it_stays_root_only_for_a_listed_test_through_unittest(self):
        held = []
        rootguard.guard(euid=0, environ={rootguard.ROOT_ONLY: self.ID}, dropper=lambda w: self.fail('dropped'), only=held.append)
        self.assertEqual(held, [self.ID])
        for env, only in (({rootguard.ROOT_ONLY: 'test_x.A.test_b'}, held.append),       # not listed
                          ({rootguard.ROOT_ONLY: self.ID}, None),                          # run.py and pytest cannot hold a run to one test
                          ({rootguard.ROOT_ONLY: ''}, held.append)):
            with self.assertRaises(rootguard.Refused):
                rootguard.guard(euid=0, environ=env, dropper=lambda w: self.fail('dropped'), only=only)
        self.assertEqual(held, [self.ID])
        drops = []
        with mock.patch.object(rootguard, 'target', lambda env: user('tester', 1500)):
            rootguard.guard(euid=0, environ={rootguard.OPT_IN: '1', rootguard.ROOT_ONLY: self.ID}, dropper=drops.append, only=held.append)
        self.assertEqual((len(drops), held), (1, [self.ID]), 'the opt-in drops: it wins')

    def test_a_held_run_stops_before_any_other_test_or_class_setup(self):
        ran, stops = [], []

        class Stop(Exception):
            pass

        def stop(why):
            stops.append(why)
            raise Stop

        class ScriptHeaderTests(unittest.TestCase):
            setUpClass = classmethod(lambda cls: ran.append('setUpClass'))

            def test_job_keys_read_the_job_folder_and_nothing_else(self):
                ran.append('the root test')

            def test_other(self):
                ran.append('other')
        ScriptHeaderTests.__module__, ScriptHeaderTests.__qualname__ = 'test_platform', 'ScriptHeaderTests'   # its id, as discovered
        mine, other = ScriptHeaderTests('test_job_keys_read_the_job_folder_and_nothing_else'), ScriptHeaderTests('test_other')
        with mock.patch.object(unittest.TestSuite, 'run', unittest.TestSuite.run), \
             mock.patch.object(unittest.TestCase, 'run', unittest.TestCase.run):
            rootguard.hold_to(self.ID, stop=stop)
            with self.assertRaises(Stop):
                unittest.TestSuite([unittest.TestSuite([mine, other])]).run(unittest.TestResult())
            self.assertEqual(ran, [])
            with self.assertRaises(Stop):
                other.run(unittest.TestResult())
            result = unittest.TestResult()
            unittest.TestSuite([mine]).run(result)
            self.assertEqual((ran, result.wasSuccessful()), (['setUpClass', 'the root test'], True))
        self.assertEqual(len(stops), 2)
        self.assertIn('test_other', stops[0])

    def test_the_docker_test_stage_runs_only_that_test_as_root(self):
        dockerfile = (self.here_ / 'Dockerfile').read_text()
        stage = dockerfile.split('FROM build AS test', 1)[1].split('\nFROM ', 1)[0]
        steps = [s for s in stage.split('&&') if 'unittest' in s]
        self.assertEqual(len(steps), 2, steps)
        self.assertIn('SF_TESTS_ALLOW_ROOT=1', steps[0])
        root = steps[1]
        self.assertNotIn('SF_TESTS_ALLOW_ROOT', root)
        self.assertIn(f'{rootguard.ROOT_ONLY}={self.ID}', root)
        self.assertIn(self.ID, rootguard.ROOT_TESTS)
        self.assertIn('-p test_platform.py', root)
        self.assertIn('-k ' + self.ID.rsplit('.', 1)[1], root)

    here_ = Path(__file__).resolve().parents[1]


class HostCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, self.tmp)
        for d in ('sudoers.d', 'systemd/system/multi-user.target.wants', 'sbin'):
            (self.tmp / d).mkdir(parents=True)
        (self.tmp / 'sbin' / 'theirs').write_text('#!/bin/sh\n')
        self.watched = tuple(str(self.tmp / d) for d in ('sudoers.d', 'systemd/system', 'sbin'))
        self.appears = (str(self.tmp / 'etc-storageforge'),)
        self.nft = self.tmp / 'nft'
        self.tables('table inet filter')

    def tables(self, *lines):
        self.nft.write_text('#!/bin/sh\nprintf "%s\\n" ' + ' '.join(f"'{t}'" for t in lines) + '\n')
        self.nft.chmod(0o755)

    def snap(self):
        return rootguard.snapshot(self.watched, self.appears, nft=str(self.nft))

    def test_an_untouched_host_has_no_changes(self):
        before = self.snap()
        self.assertEqual(rootguard.changes(before, self.snap()), [])

    def test_what_the_root_runs_left_behind_is_each_found(self):
        before = self.snap()
        (self.tmp / 'sudoers.d' / 'storageforge-agentctl').write_text('x\n')
        (self.tmp / 'systemd/system/sf-fence.service').write_text('[Unit]\n')
        (self.tmp / 'systemd/system/multi-user.target.wants/sf-sentinel.service').symlink_to('/x')
        (self.tmp / 'sbin' / 'storageforge-fence').write_text('#!/bin/bash\n')
        (self.tmp / 'sbin' / 'theirs').write_text('#!/bin/sh\nchanged\n')
        (self.tmp / 'etc-storageforge').mkdir()
        self.tables('table inet filter', 'table inet storageforge_fence', 'table bridge storageforge_fence_bridge')
        found = '\n'.join(rootguard.changes(before, self.snap()))
        for want in ('added    ' + str(self.tmp / 'sudoers.d/storageforge-agentctl'), 'sf-fence.service', 'sf-sentinel.service',
                     'added    ' + str(self.tmp / 'sbin/storageforge-fence'), 'changed  ' + str(self.tmp / 'sbin/theirs'),
                     'appeared ' + str(self.tmp / 'etc-storageforge'), 'table inet storageforge_fence loaded',
                     'table bridge storageforge_fence_bridge loaded'):
            self.assertIn(want, found)
        self.assertIn('CHANGED THIS MACHINE', rootguard.report(found.splitlines()))

    def test_a_folder_it_may_not_list_is_still_watched_by_its_mtime(self):
        sd = self.tmp / 'sudoers.d'
        with mock.patch.object(rootguard.os, 'walk', lambda *a, **k: iter(())):   # as /etc/sudoers.d (0750 root) walks for a normal user
            before = self.snap()
            os.utime(sd, ns=(os.stat(sd).st_atime_ns, os.stat(sd).st_mtime_ns + 10**9))
            self.assertIn('changed  ' + str(sd), rootguard.changes(before, self.snap()))

    def test_the_paths_the_root_runs_wrote_are_watched(self):
        watched = set(rootguard.WATCHED)
        for p in ('/etc/sudoers.d', '/etc/systemd/system', '/usr/local/sbin', '/usr/local/bin', '/etc/group', '/var/cache/storageforge'):
            self.assertIn(p, watched)
        self.assertIn(os.path.join(pwd.getpwuid(0).pw_dir, '.local/share/storageforge'), watched)

    def test_a_watched_file_and_a_folder_that_appears_are_each_found(self):
        group, cache = self.tmp / 'group', self.tmp / 'cache-storageforge'
        group.write_text('root:x:0:\n')
        before = rootguard.snapshot((str(group), str(cache)), ())
        with group.open('a') as g:
            g.write('storageforge-agent:x:999:\n')
        (cache / 'kopia').mkdir(parents=True)
        (cache / 'kopia' / 'p12-s1').write_text('x')
        found = rootguard.changes(before, rootguard.snapshot((str(group), str(cache)), ()))
        self.assertIn('changed  ' + str(group), found)
        self.assertIn('added    ' + str(cache), found)
        self.assertIn('added    ' + str(cache / 'kopia' / 'p12-s1'), found)

    def test_nft_that_this_user_may_not_list_is_left_out(self):
        self.nft.write_text('#!/bin/sh\necho "Operation not permitted" >&2; exit 1\n')
        before = self.snap()
        self.assertIsNone(before['nft'])
        self.assertEqual(rootguard.changes(before, self.snap()), [])
        self.assertIsNone(rootguard.nft_tables(str(self.tmp / 'no-such-nft')))
