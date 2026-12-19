"""Never as root, and never the host's /etc (#32): tests/rootguard.py's guard, its drop, and the check at the end of a run.

Named to sort first, so `python -m unittest discover -s tests` imports it, and so refuses or drops root, before any other test module.
Nothing here becomes root or drops from it: the uid is handed in."""
import os
import pwd
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import rootguard

rootguard.install()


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

    def test_nft_that_this_user_may_not_list_is_left_out(self):
        self.nft.write_text('#!/bin/sh\necho "Operation not permitted" >&2; exit 1\n')
        before = self.snap()
        self.assertIsNone(before['nft'])
        self.assertEqual(rootguard.changes(before, self.snap()), [])
        self.assertIsNone(rootguard.nft_tables(str(self.tmp / 'no-such-nft')))
