"""What the exit makes for the processes that are not root: NSD (uid 10006) and nginx's workers (nobody). The exit's root has CAP_CHOWN,
SETUID, SETGID and NET_ADMIN only (docker/edge-exit/compose.yml): no DAC_OVERRIDE, DAC_READ_SEARCH or FOWNER, so it enters a folder
only through its mode, and changes a mode only on what is its own; and its umask is 077 (entrypoint.sh). In the lab that refused
NSD its configuration (a zones/ given to NSD before its xfr/, which root could then no longer enter) and the workers their error pages.

    NoDacRootModel   exitdns.Secondary.sync against a model of that root's file system: from nothing, twice, and from what the older
                     code left, every step one that root can take; the folders end root's, in NSD's group, and nothing wider
    NoDacRootReal    the same as a real root of a user namespace with those capabilities only, on a tmpfs of its own, with NSD stood
                     in for by a script that runs as 10006 and reads and writes what NSD does; and the nginx set rendered there and
                     an error page read as nobody (skips where user namespaces with a subordinate uid range cannot be made)
    NginxTree        the nginx set's folders and error pages, rendered under a 077 umask: the workers reach the error pages and the
                     run folder's tmp/, and nothing else of the tree
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_edge import exit as ex
from storageforge_edge import exitdns

DNS = json.dumps({'version': 1, 'primary': ['172.22.208.254', 5300],
                  'tsig': {'name': 'xfr-exit1', 'algorithm': 'hmac-sha256', 'secret': {'sealed': 'x'}},
                  'zones': [{'name': 'example.org', 'secondary': None}]})
SECRET = 'c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ=='


class Key:
    """The exit's seal key, as far as sync asks it: the TSIG secret, opened."""
    def open(self, sealed, context):
        return SECRET.encode()


# ── a model of the exit's root ──────────────────────────────────────
class NoDacOs:
    """The os functions exitdns uses, over a file system kept here, as the exit's root has them: uid 0 with CAP_CHOWN and none of
    DAC_OVERRIDE, DAC_READ_SEARCH or FOWNER, umask 077. base is the run tmpfs (root's, 0711); what is above it is not modelled."""
    O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_TRUNC = os.O_RDONLY, os.O_WRONLY, os.O_RDWR, os.O_CREAT, os.O_EXCL, os.O_TRUNC
    O_DIRECTORY, O_NOFOLLOW = os.O_DIRECTORY, os.O_NOFOLLOW

    def __init__(self, base: Path):
        self.base = str(base)
        self.nodes = {self.base: {'kind': 'dir', 'uid': 0, 'gid': 0, 'mode': 0o711}}
        self.fds, self.next_fd, self.chowned = {}, 100, []

    # who may: owner bits for the owner, group bits for the group, the rest for anyone else; root is no exception here
    def may(self, path, want, uid=0, gid=0) -> bool:
        n = self.nodes[path]
        bits = n['mode'] >> 6 if n['uid'] == uid else n['mode'] >> 3 if n['gid'] == gid else n['mode']
        return bits & want == want

    def reach(self, path, uid=0, gid=0) -> bool:
        """Every folder from base to path's parent searchable by uid."""
        parts, p = Path(path).relative_to(self.base).parts[:-1], self.base
        for part in parts:
            if not self.may(p, 1, uid, gid):
                return False
            p = f'{p}/{part}'
            if p not in self.nodes:
                return False
        return self.may(p, 1, uid, gid)

    def _path(self, path) -> str:
        p = os.fspath(path)
        if not p.startswith(self.base + '/'):
            raise AssertionError(f'outside the run folder: {p}')
        if not self.reach(p):
            raise PermissionError(errno.EACCES, 'Permission denied', p)
        return p

    def _parent_writable(self, p):
        if not self.may(os.path.dirname(p), 3):
            raise PermissionError(errno.EACCES, 'Permission denied', p)

    def geteuid(self):
        return 0

    def mkdir(self, path, mode=0o777):
        p = self._path(path)
        if p in self.nodes:
            raise FileExistsError(errno.EEXIST, 'File exists', p)
        self._parent_writable(p)
        self.nodes[p] = {'kind': 'dir', 'uid': 0, 'gid': 0, 'mode': mode & ~0o077}

    def open(self, path, flags, mode=0o777):
        p = self._path(path)
        n = self.nodes.get(p)
        if n is None:
            if not flags & os.O_CREAT:
                raise FileNotFoundError(errno.ENOENT, 'No such file or directory', p)
            self._parent_writable(p)
            n = self.nodes[p] = {'kind': 'file', 'uid': 0, 'gid': 0, 'mode': mode & ~0o077, 'data': b''}
        else:
            if flags & os.O_CREAT and flags & os.O_EXCL:
                raise FileExistsError(errno.EEXIST, 'File exists', p)
            if n['kind'] == 'link':
                if flags & os.O_NOFOLLOW:
                    raise OSError(errno.ELOOP, 'Too many levels of symbolic links', p)
                raise AssertionError(f'followed a link: {p}')
            if flags & os.O_DIRECTORY and n['kind'] != 'dir':
                raise NotADirectoryError(errno.ENOTDIR, 'Not a directory', p)
            if not self.may(p, {os.O_RDONLY: 4, os.O_WRONLY: 2, os.O_RDWR: 6}[flags & 3]):
                raise PermissionError(errno.EACCES, 'Permission denied', p)
            if flags & os.O_TRUNC:
                n['data'] = b''
        self.next_fd += 1
        self.fds[self.next_fd] = p
        return self.next_fd

    def _chown(self, p, uid, gid):
        n = self.nodes[p]
        n['uid'] = n['uid'] if uid == -1 else uid
        n['gid'] = n['gid'] if gid == -1 else gid
        self.chowned.append(p)

    def chown(self, path, uid, gid, *, follow_symlinks=True):
        p = self._path(path)
        if p not in self.nodes:
            raise FileNotFoundError(errno.ENOENT, 'No such file or directory', p)
        if follow_symlinks and self.nodes[p]['kind'] == 'link':
            raise AssertionError(f'chown followed a link: {p}')
        self._chown(p, uid, gid)                      # CAP_CHOWN: any owner, once the path is reached

    def fchown(self, fd, uid, gid):
        self._chown(self.fds[fd], uid, gid)

    def _chmod(self, p, mode):
        if self.nodes[p]['uid'] != 0:                 # no CAP_FOWNER
            raise PermissionError(errno.EPERM, 'Operation not permitted', p)
        self.nodes[p]['mode'] = mode

    def fchmod(self, fd, mode):
        self._chmod(self.fds[fd], mode)

    def chmod(self, path, mode):
        self._chmod(self._path(path), mode)

    def write(self, fd, data):
        self.nodes[self.fds[fd]]['data'] += bytes(data)
        return len(data)

    def close(self, fd):
        del self.fds[fd]

    def unlink(self, path):
        p = self._path(path)
        if p not in self.nodes:
            raise FileNotFoundError(errno.ENOENT, 'No such file or directory', p)
        self._parent_writable(p)
        del self.nodes[p]

    def replace(self, src, dst):
        s, d = self._path(src), self._path(dst)
        self._parent_writable(s)
        self._parent_writable(d)
        self.nodes[d] = self.nodes.pop(s)

    # as NSD (10006) or another uid sees it
    def can(self, path, want, uid, gid=None) -> bool:
        p = os.fspath(path)
        return self.reach(p, uid, uid if gid is None else gid) and self.may(p, want, uid, uid if gid is None else gid)

    def mode(self, rel) -> tuple[int, int, int]:
        n = self.nodes[f'{self.base}/{rel}']
        return n['uid'], n['gid'], n['mode']


class NoDacRootModel(unittest.TestCase):
    def setUp(self):
        self.run = Path('/run/storageforge-edge-exit')
        self.fs = NoDacOs(self.run)
        self.popen = mock.MagicMock()
        self.popen.return_value.poll.return_value = 0          # NSD here exits at once: every sync starts it again
        for p in (mock.patch.object(exitdns, 'os', self.fs), mock.patch('shutil.which', return_value='/usr/sbin/nsd'),
                  mock.patch.object(exitdns.subprocess, 'Popen', self.popen)):
            p.start()
            self.addCleanup(p.stop)
        self.s = exitdns.Secondary(Path('/var/lib/storageforge-edge-exit'), self.run)

    def sync(self):
        return self.s.sync({'dns.json': DNS}, Key(), 'exit1')

    def assert_nsds(self):
        """root's, in NSD's group: NSD reads its configuration and writes its zones and transfers, root can enter every folder again,
        and no one else reaches the TSIG secret."""
        U = exitdns.UID
        self.assertEqual(self.fs.mode('nsd'), (0, U, 0o750))
        self.assertEqual(self.fs.mode('nsd/nsd.conf'), (0, U, 0o640))
        self.assertEqual(self.fs.mode('nsd/zones'), (0, U, 0o770))
        self.assertEqual(self.fs.mode('nsd/zones/xfr'), (0, U, 0o770))
        conf = self.run / 'nsd' / 'nsd.conf'
        self.assertTrue(self.fs.can(conf, 4, U))
        self.assertIn(f'secret: "{SECRET}"', self.fs.nodes[str(conf)]['data'].decode())
        for d in ('nsd/zones', 'nsd/zones/xfr'):
            self.assertTrue(self.fs.can(self.run / d, 3, U), f'NSD writes in {d}')
            self.assertTrue(self.fs.reach(f'{self.run}/{d}/x'), f'root enters {d} again')
        for uid in (65534, 10005):                     # nginx's workers, Authelia
            self.assertFalse(self.fs.can(conf, 4, uid), uid)
        self.assertFalse(self.fs.nodes.get(f'{self.run}/nsd/.nsd.conf.new'))
        _, kw = self.popen.call_args
        self.assertEqual((kw['user'], kw['group'], kw['extra_groups']), (U, U, []))

    def test_from_nothing_twice(self):
        for _ in range(2):
            self.assertEqual(self.sync(), 'nameserver: started for example.org')
            self.assert_nsds()
        self.assertEqual(self.popen.call_count, 2)

    def test_from_what_the_older_code_left(self):
        """It made zones/ and xfr/ root's, gave zones/ (0700) to NSD, and then could not reach xfr/: Permission denied on every pull."""
        b = self.fs.base
        self.fs.nodes.update({f'{b}/nsd': {'kind': 'dir', 'uid': 0, 'gid': 0, 'mode': 0o700},
                              f'{b}/nsd/zones': {'kind': 'dir', 'uid': exitdns.UID, 'gid': exitdns.UID, 'mode': 0o700},
                              f'{b}/nsd/zones/xfr': {'kind': 'dir', 'uid': 0, 'gid': 0, 'mode': 0o700},
                              f'{b}/nsd/nsd.conf': {'kind': 'file', 'uid': 0, 'gid': 0, 'mode': 0o600, 'data': b'old'}})
        self.assertFalse(self.fs.reach(f'{b}/nsd/zones/xfr'), 'the model refuses root what the lab\'s exit was refused')
        for _ in range(2):
            self.assertEqual(self.sync(), 'nameserver: started for example.org')
            self.assert_nsds()

    def test_from_the_labs_hand_made_folders_and_nsds_own_files(self):
        """zones/ NSD's 0755 and xfr/ NSD's 0700, with a zone file and a transfer folder NSD made: root takes the folders back and
        leaves NSD's files as they are."""
        b, U = self.fs.base, exitdns.UID
        self.fs.nodes.update({f'{b}/nsd': {'kind': 'dir', 'uid': 0, 'gid': U, 'mode': 0o750},
                              f'{b}/nsd/zones': {'kind': 'dir', 'uid': U, 'gid': U, 'mode': 0o755},
                              f'{b}/nsd/zones/example.org.zone': {'kind': 'file', 'uid': U, 'gid': U, 'mode': 0o600, 'data': b''},
                              f'{b}/nsd/zones/xfr': {'kind': 'dir', 'uid': U, 'gid': U, 'mode': 0o700},
                              f'{b}/nsd/zones/xfr/nsd.AbCdEf': {'kind': 'dir', 'uid': U, 'gid': U, 'mode': 0o700},
                              f'{b}/nsd/nsd.conf': {'kind': 'file', 'uid': 0, 'gid': U, 'mode': 0o640, 'data': b'old'}})
        self.assertEqual(self.sync(), 'nameserver: started for example.org')
        self.assert_nsds()
        self.assertEqual(self.fs.mode('nsd/zones/example.org.zone'), (U, U, 0o600))
        self.assertEqual(self.fs.mode('nsd/zones/xfr/nsd.AbCdEf'), (U, U, 0o700))

    def test_a_link_nsd_put_in_place_of_xfr_is_not_followed(self):
        """NSD can write in zones/: a link there to a file of root's is refused, and nothing outside is given to NSD's group."""
        b = self.fs.base
        self.sync()
        del self.fs.nodes[f'{b}/nsd/zones/xfr']
        self.fs.nodes[f'{b}/nsd/zones/xfr'] = {'kind': 'link', 'uid': exitdns.UID, 'gid': exitdns.UID, 'mode': 0o777,
                                                'target': '/var/lib/storageforge-edge-exit/seal.key'}
        self.fs.chowned.clear()
        said = self.sync()
        self.assertTrue(said.startswith('nameserver: not started'), said)
        self.assertNotIn(f'{b}/nsd/zones/xfr', self.fs.chowned)


# ── the real thing, in a user namespace ─────────────────────────────
CAPS = '-all,+chown,+setuid,+setgid,+net_admin'      # the exit's, from compose.yml
# NSD's stand-in: as 10006, it reads its configuration and writes a zone file in zonesdir and a folder in xfrdir, as NSD does; and
# with hold beside it, it stays, as NSD does, its pid where root can read it
STUB = r'''#!/bin/sh
[ "$(id -u):$(id -g)" = "10006:10006" ] || exit 10
conf=$3
cat "$conf" > /dev/null || exit 11
zones=$(sed -n 's/^ *zonesdir: "\(.*\)"$/\1/p' "$conf")
echo '; a zone' > "$zones/example.org.zone" || exit 12
mkdir "$zones/xfr/nsd.$$" || exit 13
[ -e "$(dirname "$0")/hold" ] || exit 0
umask 022
echo $$ > "$zones/pid"
exec sleep 600
'''
# run as that root, umask 077: the run folder as compose makes it, then sync twice (fresh, or from what the older code left) with
# NSD done at once, then once with NSD staying, which the exit stops (it cannot signal it); then the nginx set rendered and one
# error page read as nobody
HELPER = r'''
import errno, json, os, pathlib, shutil, stat, subprocess, sys, time
from storageforge_edge import exit as ex, exitdns
base, start, stub, dns, secret = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
# NSD's supervisor runs as 10006 too, which cannot reach this test's own Python (under its user's 0700 folders): the system's will do
sys.executable = shutil.which('python3', path='/usr/bin:/bin') or sys.executable
bindir = base / 'bin'
bindir.mkdir()
(bindir / 'nsd').write_text(stub)
os.chmod(bindir / 'nsd', 0o755)
os.chmod(bindir, 0o755)
os.environ['PATH'] = f'{bindir}:{os.environ["PATH"]}'
os.umask(0o077)
run = base / 'run'
run.mkdir()
os.chmod(run, 0o711)
if start == 'older':
    for d in ('nsd', 'nsd/zones', 'nsd/zones/xfr'):
        (run / d).mkdir(mode=0o700)
    (run / 'nsd' / 'nsd.conf').write_text('old')
    os.chown(run / 'nsd' / 'zones', exitdns.UID, exitdns.UID)
class Key:
    def open(self, sealed, context):
        return secret.encode()
s = exitdns.Secondary(base / 'state', run)
said = []
for _ in range(2):
    said.append([s.sync({'dns.json': dns}, Key(), 'exit1'), s.proc.wait(10) if s.proc else None])
(bindir / 'hold').touch()
os.chmod(bindir / 'hold', 0o644)
held = [s.sync({'dns.json': dns}, Key(), 'exit1')]
pid = run / 'nsd' / 'zones' / 'pid'
for _ in range(100):
    if pid.exists() and pid.read_text().strip():
        break
    time.sleep(0.05)
nsd, proc = int(pid.read_text()), s.proc
try:
    os.kill(nsd, 0)
except OSError as exc:
    held.append(errno.errorcode[exc.errno])       # EPERM: alive, and not this root's to signal
s.stop()
try:
    os.kill(nsd, 0)
    held.append('still there')
except OSError as exc:
    held.append(errno.errorcode[exc.errno])       # ESRCH: gone
held.append(proc.returncode)
def mode(p):
    st = os.stat(p)
    return [st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)]
modes = {rel: mode(run / rel) for rel in ('nsd', 'nsd/nsd.conf', 'nsd/zones', 'nsd/zones/xfr')}
import grp, pwd
os.environ.update({'STORAGEFORGE_EDGE_EXIT_RUN': str(run), 'STORAGEFORGE_EDGE_EXIT_LOGS': str(base / 'logs'),
                   'STORAGEFORGE_EDGE_EXIT_NGINX_USER': f'nobody {grp.getgrgid(pwd.getpwnam("nobody").pw_gid).gr_name}'})
(base / 'state').mkdir(mode=0o700)
ids = ex._nobody()
live = ex.put_live(ex.sample_set(), base / 'state')
page = live.parent / 'errors' / '403.html'
read = subprocess.run(['cat', str(page)], user=ids[0], group=ids[1], extra_groups=[], capture_output=True, text=True)
nginx = {rel: mode(live.parent / rel) for rel in ('.', 'errors', 'errors/403.html', 'common', 'http')}
print(json.dumps({'said': said, 'held': held, 'modes': modes, 'nginx': nginx, 'page': [read.returncode, read.stderr.strip()],
                  'nobody': ids}))
'''


def _mountpoint() -> str | None:
    """A folder every uid can pass through to, to put the test's tmpfs on (in its own mount namespace: hidden from nothing outside)."""
    for d in ('/mnt', '/media', '/srv', '/opt', '/var/tmp'):
        p, ok = Path(d), True
        if not p.is_dir() or p.is_symlink():
            continue
        for q in (p, *p.parents):
            ok = ok and bool(q.stat().st_mode & stat.S_IXOTH)
        if ok:
            return d
    return None


@unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('unshare') and shutil.which('setpriv'), 'needs unshare and setpriv')
class NoDacRootReal(unittest.TestCase):
    def ns(self, *argv, timeout=60):
        """argv as a root of a new user and mount namespace (with this user's subordinate uids mapped) holding the exit's capabilities
        only, with a tmpfs of its own as $0."""
        script = 'mount -t tmpfs -o mode=0755 tmpfs "$0" && cd / && caps=$1 && shift && exec setpriv --bounding-set "$caps" --inh-caps -all "$@"'
        env = {**os.environ, 'PYTHONPATH': str(Path(exitdns.__file__).parent.parent)}
        return subprocess.run(['unshare', '--map-root-user', '--map-auto', '--mount', 'sh', '-c', script, self.point, CAPS, *argv],
                              capture_output=True, text=True, timeout=timeout, env=env)

    def setUp(self):
        if not shutil.which('python3', path='/usr/bin:/bin'):
            self.skipTest('no python3 in /usr/bin or /bin for the supervisor to run as 10006 (a venv in a home folder may be closed to it)')
        self.point = _mountpoint()
        if not self.point:
            self.skipTest('no folder every uid can pass through to, for the tmpfs')
        probe = self.ns('sh', '-c', 'touch "$0/f" && chown 10006:10006 "$0/f" && chown "$(id -u nobody):$(id -g nobody)" "$0/f" '
                        '&& grep ^CapEff /proc/self/status', self.point)
        if probe.returncode:
            self.skipTest(f'no user namespace with subordinate uids and a tmpfs here: {probe.stderr.strip()[-300:]}')
        if probe.stdout.split()[-1] != '00000000000010c1':
            self.skipTest(f'setpriv did not leave the exit\'s capabilities only: {probe.stdout.strip()}')

    def helper(self, start):
        done = self.ns(sys.executable, '-c', HELPER, self.point, start, STUB, DNS, SECRET)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout.strip().splitlines()[-1])

    def check(self, got):
        U = exitdns.UID
        self.assertEqual(got['said'], [['nameserver: started for example.org', 0]] * 2,
                         'NSD (here its stand-in, as 10006) read its configuration and wrote in zones/ and xfr/, twice')
        self.assertEqual(got['held'], ['nameserver: started for example.org', 'EPERM', 'ESRCH', 128 + 15],
                         'NSD staying is stopped by the exit\'s root, which may not signal it, through its supervisor')
        self.assertEqual(got['modes'], {'nsd': [0, U, 0o750], 'nsd/nsd.conf': [0, U, 0o640], 'nsd/zones': [0, U, 0o770],
                                        'nsd/zones/xfr': [0, U, 0o770]})
        self.assertEqual(got['page'], [0, ''], 'a worker (nobody) reads the error page')
        g = got['nobody'][1]
        self.assertEqual(got['nginx'], {'.': [0, g, 0o710], 'errors': [0, g, 0o750], 'errors/403.html': [0, g, 0o640],
                                        'common': [0, 0, 0o700], 'http': [0, 0, 0o700]})

    def test_from_nothing_twice(self):
        self.check(self.helper('fresh'))

    def test_from_what_the_older_code_left(self):
        self.check(self.helper('older'))


class NsdSupervisor(unittest.TestCase):
    """NSD is stopped by closing its supervisor's stdin, never by a signal from the exit (whose root has no CAP_KILL); here as one
    user, with NSD stood in for by a script that stays."""

    def test_closing_its_stdin_stops_nsd_and_a_changed_set_starts_it_again(self):
        tmp = Path(tempfile.mkdtemp(prefix='sfe-nsd-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / 'bin').mkdir()
        (tmp / 'bin' / 'nsd').write_text('#!/bin/sh\necho $$ > "$(dirname "$0")/pid.new" && mv "$(dirname "$0")/pid.new" "$(dirname "$0")/pid"\n'
                                         'exec sleep 600\n')
        os.chmod(tmp / 'bin' / 'nsd', 0o755)
        s = exitdns.Secondary(tmp / 'state', tmp / 'run')
        (tmp / 'run').mkdir()
        pids = []
        with mock.patch.dict(os.environ, {'PATH': f'{tmp / "bin"}:{os.environ["PATH"]}'}):
            for text in (DNS, DNS.replace('example.org', 'example.net')):
                (tmp / 'bin' / 'pid').unlink(missing_ok=True)
                self.assertTrue(s.sync({'dns.json': text}, Key(), 'exit1').startswith('nameserver: started for'))
                for _ in range(200):
                    if (tmp / 'bin' / 'pid').exists():
                        break
                    time.sleep(0.05)
                pids.append((int((tmp / 'bin' / 'pid').read_text()), s.proc))
        s.stop()
        for pid, proc in pids:
            self.assertEqual(proc.returncode, 128 + 15, 'NSD was stopped (SIGTERM) by its supervisor')
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
        self.assertIsNone(s.proc)


# ── the nginx set ───────────────────────────────────────────────────
class NginxTree(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfe-perms-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_EXIT_RUN': str(self.tmp / 'run'), 'STORAGEFORGE_EDGE_EXIT_LOGS': str(self.tmp / 'logs')})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(os.umask, os.umask(0o077))
        self.state = self.tmp / 'state'
        self.state.mkdir()

    def modes(self, out):
        return {str(p.relative_to(out)): stat.S_IMODE(p.stat().st_mode) for p in (out, *out.rglob('*'))}

    def test_the_workers_reach_the_error_pages_through_their_group_and_nothing_else(self):
        gid = os.getgid()
        with mock.patch.object(ex, '_nobody', return_value=(os.getuid(), gid)):
            ex.render(ex.sample_set(), self.tmp / 'run' / 'nginx', self.state)
        out = self.tmp / 'run' / 'nginx'
        modes = self.modes(out)
        self.assertEqual(stat.S_IMODE((self.tmp / 'run').stat().st_mode), 0o711, 'the run folder, made here, is not the umask\'s')
        self.assertEqual(modes.pop('.'), 0o710)
        self.assertEqual(modes.pop('errors'), 0o750)
        pages = [k for k in modes if k.startswith('errors/')]
        self.assertIn('errors/403.html', pages)
        for k in pages:
            self.assertEqual(modes.pop(k), 0o640, k)
            self.assertEqual((out / k).stat().st_gid, gid, k)
        for k, m in modes.items():
            self.assertEqual(m, 0o700 if (out / k).is_dir() else 0o600, f'{k}: root\'s alone')
        self.assertEqual(stat.S_IMODE((self.tmp / 'run' / 'tmp').stat().st_mode), 0o710, 'the workers\' temporary folders are in it')
        for d in ('acme', 'acme/.well-known', 'acme/.well-known/acme-challenge'):
            self.assertEqual(stat.S_IMODE((self.tmp / 'run' / d).stat().st_mode), 0o755, d)

    def test_with_no_group_to_give_the_pages_are_everyones(self):
        """Not root, or no worker user named: nginx's workers may be anyone, so the group's bits go to everyone too."""
        with mock.patch.object(ex, '_nobody', return_value=None):
            ex.render(ex.sample_set(), self.tmp / 'out', self.state)
        modes = self.modes(self.tmp / 'out')
        self.assertEqual((modes['.'], modes['errors'], modes['errors/403.html'], modes['common']), (0o711, 0o755, 0o644, 0o700))
        self.assertEqual(stat.S_IMODE((self.tmp / 'run' / 'tmp').stat().st_mode), 0o711)


if __name__ == '__main__':
    unittest.main()
