"""SF Files' host helper against the races a person who can write in a folder under the roots could run while root saves a file there
(the security review of phase 2). The helper runs as root in a user namespace of the test's own (`unshare -r`), so its chown, chmod and
rename are root's; the test is the attacker, racing it while the content streams in. Skips where user namespaces are not allowed.

SFF_TEST_HELPER=path runs them against another helper (to show they fail on one without the fix)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from storageforge_files import transport


def userns() -> bool:
    if not shutil.which('unshare'):
        return False
    try:
        return subprocess.run(['unshare', '-r', 'true'], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


USERNS = userns()


def helper_source() -> str:
    own = os.environ.get('SFF_TEST_HELPER')
    return Path(own).read_text() if own else transport.helper_text()


@unittest.skipUnless(USERNS and shutil.which('bash'), 'needs user namespaces (unshare -r) and bash')
class Races(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sffr-', dir='/tmp'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'root'
        (self.root / 'home').mkdir(parents=True)
        self.outside = self.tmp / 'outside'
        self.outside.mkdir()
        (self.tmp / 'roots').write_text(f'{self.root}\n')
        self.helper = self.tmp / 'helper'
        self.helper.write_text(helper_source().replace('ROOTS=/etc/storageforge-files/roots', f'ROOTS={self.tmp}/roots')
                               .replace('LIMITS=/etc/storageforge-files/max-read', f'LIMITS={self.tmp}/max-read'))

    def start(self, target: Path, size: int, loaded: str | None) -> subprocess.Popen:
        proc = subprocess.Popen(['unshare', '-r', 'bash', str(self.helper)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        proc.stdin.write(transport.write_request(os.fsencode(target), size, loaded))
        proc.stdin.flush()
        return proc

    def temp_of(self, folder: Path) -> str:
        for _ in range(200):
            found = [p.name for p in folder.iterdir() if p.name.startswith('.sff-write')]
            if found and ((folder / found[0]).is_file() or (folder / found[0] / 'payload').is_file()):
                return found[0]
            time.sleep(0.02)
        self.fail('the helper made no temporary file')

    def finish(self, proc, data: bytes) -> bytes:
        proc.stdin.write(data)
        proc.stdin.close()
        proc.stdin = None
        return proc.communicate(timeout=30)[0]

    def test_save_stages_privately_and_commits_the_requested_content(self):
        target = self.root / 'home' / 'notes'
        target.write_bytes(b'old')
        proc = self.start(target, 3, hashlib.sha256(b'old').hexdigest())
        stage = target.parent / self.temp_of(target.parent)
        private = stage.is_dir() and stage.stat().st_mode & 0o7777 == 0o700
        out = self.finish(proc, b'new')
        self.assertTrue(private)
        self.assertTrue(out.startswith(b'OK write '), out)
        self.assertFalse(target.is_symlink())
        self.assertEqual(target.read_bytes(), b'new')
        self.assertFalse(stage.exists())

    def test_a_temporary_file_swapped_for_a_symlink_does_not_hand_root_another_file(self):
        target = self.root / 'home' / 'notes.txt'
        target.write_bytes(b'old content\n')
        os.chmod(target, 0o666)
        victim = self.outside / 'victim'
        victim.write_bytes(b'VICTIM-1234\n')
        os.chmod(victim, 0o600)
        proc = self.start(target, 12, hashlib.sha256(b'old content\n').hexdigest())
        tmp = self.temp_of(self.root / 'home')
        os.rename(self.root / 'home' / tmp, self.root / 'home' / 'stolen')
        os.symlink(victim, self.root / 'home' / tmp)
        out = self.finish(proc, b'new content\n')
        self.assertTrue(out.startswith(b'ERR '), out)
        self.assertFalse(target.is_symlink())
        self.assertEqual(target.read_bytes(), b'old content\n')
        self.assertEqual(oct(victim.stat().st_mode & 0o777), '0o600')
        self.assertEqual(victim.read_bytes(), b'VICTIM-1234\n')

    def test_a_folder_swapped_for_a_symlink_while_it_streams_does_not_send_the_file_elsewhere(self):
        target = self.root / 'home' / 'cron'
        proc = self.start(target, 5, None)
        self.temp_of(self.root / 'home')
        os.rename(self.root / 'home', self.root / 'home-moved')
        os.symlink(self.outside, self.root / 'home')
        out = self.finish(proc, b'* * *')
        self.assertTrue(out.startswith(b'ERR '), out)
        self.assertFalse((self.root / 'home-moved' / 'cron').exists())
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_a_root_owned_folder_others_may_write_in_is_refused_unless_sticky(self):
        open_dir = self.root / 'shared'
        open_dir.mkdir()
        os.chmod(open_dir, 0o777)                 # owned by the namespace's root, writable by all, not sticky
        out = self.finish(self.start(open_dir / 'x', 1, None), b'x')
        self.assertTrue(out.startswith(b'ERR denied'), out)
        os.chmod(open_dir, 0o1777)
        out = self.finish(self.start(open_dir / 'x', 1, None), b'x')
        self.assertTrue(out.startswith(b'OK write'), out)

    def test_a_symlink_planted_in_the_trash_is_refused_not_followed(self):
        target = self.root / 'home' / 'b.txt'
        target.write_bytes(b'secret-ish old\n')
        day = time.strftime('%Y-%m-%d')
        planted = Path(f'{self.root}/.storageforge-trash/{day}{self.root}')
        planted.mkdir(parents=True)
        os.chmod(self.root / '.storageforge-trash', 0o700)
        os.symlink(self.outside, planted / 'home')
        out = self.finish(self.start(target, 4, hashlib.sha256(b'secret-ish old\n').hexdigest()), b'abcd')
        self.assertEqual(list(self.outside.iterdir()), [])
        self.assertTrue(out.startswith(b'ERR denied'), out)
        self.assertEqual(target.read_bytes(), b'secret-ish old\n')                # refused before the rename

    def test_a_trash_folder_of_someone_elses_mode_is_refused(self):
        target = self.root / 'home' / 'c.txt'
        target.write_bytes(b'c')
        (self.root / '.storageforge-trash').mkdir(mode=0o777)
        os.chmod(self.root / '.storageforge-trash', 0o777)
        out = self.finish(self.start(target, 1, hashlib.sha256(b'c').hexdigest()), b'd')
        self.assertTrue(out.startswith(b'ERR denied'), out)

    def test_a_setuid_or_setgid_file_is_not_rewritten(self):
        for mode in (0o4755, 0o2755):
            tool = self.root / 'home' / f'tool{mode:o}'
            tool.write_bytes(b'x')
            os.chmod(tool, mode)
            out = self.finish(self.start(tool, 2, hashlib.sha256(b'x').hexdigest()), b'yy')
            self.assertTrue(out.startswith(b'ERR denied'), out)
            self.assertEqual((tool.read_bytes(), tool.stat().st_mode & 0o7777), (b'x', mode))


if __name__ == '__main__':
    unittest.main()
