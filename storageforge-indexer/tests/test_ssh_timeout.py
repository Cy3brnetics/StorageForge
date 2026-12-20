"""A command that hangs on the host ends at its timeout, over the master connection too.

The owner's scan of 10.42.0.100 (2026-12-15) sat at "Reading the host" for 279 minutes: the inventory's 90 s timeout killed ssh, but
the master connection kept the command's stderr open while the host's side ran, and closing it waited for that side to end, which
it never did. Transport._expire now stops the master when the run has not ended a moment after the kill. The real OpenSSH, both
ends: an unprivileged sshd on 127.0.0.1."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

from storageforge_index import remote

SSHD = shutil.which('sshd') or next((p for p in ('/usr/sbin/sshd', '/usr/bin/sshd') if os.path.exists(p)), None)


class Words(unittest.TestCase):
    def test_the_timeout_says_who_and_how_long_and_not_the_command_line(self):
        e = remote.CommandTimeout(['ssh', '-o', 'KexAlgorithms=x', '--', 'root@h', "sh -c 'secret'"], 90, 'root@h')
        self.assertIsInstance(e, subprocess.TimeoutExpired)
        self.assertEqual(str(e), 'ssh root@h: no answer within 90 s (the command was stopped)')
        self.assertNotIn('secret', str(e))


@unittest.skipUnless(SSHD, 'needs sshd (CI has it)')
class RealSshd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        key, cls.client_key = cls.tmp / 'host_key', cls.tmp / 'client_key'
        for k in (key, cls.client_key):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(k)], check=True)
        (cls.tmp / 'authorized').write_text((cls.tmp / 'client_key.pub').read_text())
        (cls.tmp / 'authorized').chmod(0o600)
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            cls.port = s.getsockname()[1]
        conf = cls.tmp / 'sshd_config'
        conf.write_text(f'Port {cls.port}\nListenAddress 127.0.0.1\nHostKey {key}\nPidFile {cls.tmp}/pid\nAuthorizedKeysFile {cls.tmp}/authorized\n'
                        'PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n')
        cls.sshd = subprocess.Popen([SSHD, '-D', '-e', '-f', str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.sshd.wait)
        cls.addClassCleanup(cls.sshd.kill)
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(('127.0.0.1', cls.port)) == 0:
                    return
            time.sleep(0.05)
        raise unittest.SkipTest('sshd would not start here')

    def transport(self):
        t = remote.Transport(host='127.0.0.1', user=os.environ.get('USER') or 'root', port=self.port, key=str(self.client_key),
                             known_hosts=str(self.tmp / 'known_hosts'), isolated=True, direct=True,
                             kex=['-o', 'KexAlgorithms=mlkem768x25519-sha256'])
        self.addCleanup(t.close)
        return t

    def timed(self, t, script, timeout):
        """run() in a thread, so a hang fails the test instead of holding it: (exception or output, seconds)."""
        got = {}

        def go():
            t0 = time.monotonic()
            try:
                got['r'] = t.run(script, timeout=timeout)
            except Exception as e:                     # noqa: BLE001 - what it raised is the result
                got['r'] = e
            got['s'] = time.monotonic() - t0
        th = threading.Thread(target=go, daemon=True)
        th.start()
        th.join(timeout + remote.MASTER_GRACE + 15)
        self.assertFalse(th.is_alive(), f'{script!r} with timeout={timeout} was still running long after it')
        return got['r'], got['s']

    def test_a_command_that_hangs_as_the_first_ends_at_its_timeout(self):
        t = self.transport()
        r, s = self.timed(t, 'sleep 120', 2)
        self.assertIsInstance(r, remote.CommandTimeout)
        self.assertIn('no answer within 2 s', str(r))
        self.assertLess(s, 2 + remote.MASTER_GRACE + 5)
        self.assertEqual(t.run('echo again', timeout=20).strip(), 'again', 'the next command opens a new master')

    def test_one_that_hangs_after_others_rode_on_the_master_too(self):
        t = self.transport()
        self.assertEqual(t.run('echo first', timeout=20).strip(), 'first')
        r, s = self.timed(t, 'sleep 120', 2)
        self.assertIsInstance(r, remote.CommandTimeout)
        self.assertLess(s, 2 + remote.MASTER_GRACE + 5)
        self.assertEqual(t.run('echo again', timeout=20).strip(), 'again')

    def test_a_command_that_ends_in_time_keeps_the_master(self):
        t = self.transport()
        self.assertEqual(t.run('sleep 1; echo slow', timeout=10).strip(), 'slow')
        self.assertTrue(os.listdir(t._ctl_dir), 'the master is still there for the next command')
        r, s = self.timed(t, 'echo quick', 10)
        self.assertEqual(r.strip(), 'quick')


    def in_thread(self, fn, limit):
        """fn() in a thread, failing the test if it is still running after limit seconds: (exception or result, seconds)."""
        got = {}

        def go():
            t0 = time.monotonic()
            try:
                got['r'] = fn()
            except Exception as e:                     # noqa: BLE001 - what it raised is the result
                got['r'] = e
            got['s'] = time.monotonic() - t0
        th = threading.Thread(target=go, daemon=True)
        th.start()
        th.join(limit)
        self.assertFalse(th.is_alive(), f'still running after {limit} s')
        return got['r'], got['s']

    def test_output_over_its_cap_then_a_hang_still_ends(self):
        t = self.transport()
        with mock.patch.object(remote, 'MAX_REMOTE_OUTPUT', 1 << 16), \
                mock.patch.object(remote.read_capped, '__defaults__', (1 << 16,)):
            r, s = self.in_thread(lambda: t.run('head -c 200000 /dev/zero; exec sleep 120', timeout=3), 3 + remote.MASTER_GRACE + 15)
        self.assertIsInstance(r, remote.RemoteError, r)
        self.assertLess(s, 3 + remote.MASTER_GRACE + 5, 'the time limit stays armed while the pipes are closed')
        self.assertEqual(t.run('echo again', timeout=20).strip(), 'again')

    def test_the_container_survey_has_a_time_limit(self):
        from storageforge_index.runtimes import docker
        t = self.transport()
        with mock.patch.object(docker, 'STREAM_TIMEOUT', 2):
            r, s = self.in_thread(lambda: docker._stream(t, 'exec sleep 120'), 2 + remote.MASTER_GRACE + 15)
        self.assertIsInstance(r, remote.CommandTimeout, r)
        self.assertIn('container survey', repr(r.cmd))
        self.assertLess(s, 2 + remote.MASTER_GRACE + 5)

    def test_a_checksum_pass_that_sends_nothing_is_stopped(self):
        from storageforge_index import scanner
        t = self.transport()
        db = mock.MagicMock()
        db.checksum_candidates.return_value = [(1, '/tmp', 'a'), (2, '/tmp', 'b')]
        with mock.patch.object(scanner, 'CHECKSUM_STALL', 5), mock.patch.object(scanner, 'checksum_command', lambda nice: 'cat >/dev/null; exec sleep 120'):
            r, s = self.in_thread(lambda: scanner.checksum_pass(db, None, t, 1, 0), 5 + 5 + remote.MASTER_GRACE + 15)
        self.assertIsInstance(r, remote.CommandTimeout, r)
        self.assertLess(s, 5 + 5 + remote.MASTER_GRACE + 5)
        db.set_checksums.assert_not_called()


class Local(unittest.TestCase):
    def test_a_child_left_behind_holding_the_output_is_killed_with_its_group(self):
        t = remote.Transport(host='localhost', local=True)
        t0 = time.monotonic()
        self.assertEqual(t.run('sleep 30 >/dev/null & echo hi', timeout=2).strip(), 'hi', 'the shell itself ended in time')
        self.assertLess(time.monotonic() - t0, 10)

    def test_a_local_command_that_hangs_times_out(self):
        t = remote.Transport(host='localhost', local=True)
        with self.assertRaises(remote.CommandTimeout) as caught:
            t.run('sleep 30', timeout=1)
        self.assertIn('this machine', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
