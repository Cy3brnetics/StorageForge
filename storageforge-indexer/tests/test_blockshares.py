"""The parts the three block-disk share kinds (iSCSI, NBD, NVMe over TCP) share, in blockshares.py: the sparse image on the server,
the blank-disk decision a client helper runs at boot, the one-client rule and the format note. The Bash runs against stand-ins only."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_index import blockshares, netshares

# the share script's own words, as the report prints them
SAY = r'''
ok() { echo "ok $*"; }; doing() { echo "doing $*"; }; missing() { echo "missing $*"; }; info() { echo "info $*"; }
conflict() { echo "conflict $*"; }
act() { if ((APPLY)); then doing "$*"; return 0; fi; missing "would: $*"; return 1; }
'''


class Image(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.img = self.tmp / 'd.img'

    def image(self, size, unit='GB', grow=1, apply=1):
        text = f'set -euo pipefail\nAPPLY={apply}\n{SAY}{blockshares.BASH}\nrc=0; blk_image "$1" "$2" "$3" "$4" || rc=$?\necho "rc=$rc"\n'
        r = subprocess.run(['bash', '-s', '--', str(self.img), str(size), unit, str(grow)], input=text, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stderr, '')
        return r.stdout

    def size(self):
        return self.img.stat().st_size >> 30

    def test_a_missing_image_is_made_sparse_and_a_check_makes_nothing(self):
        out = self.image(2, apply=0)
        self.assertIn('missing would: create the sparse image', out)
        self.assertIn('rc=0', out)
        self.assertFalse(self.img.exists())
        out = self.image(2)
        self.assertIn('rc=2', out)
        self.assertEqual(self.size(), 2)
        self.assertLess(self.img.stat().st_blocks, 64, 'the image takes no space until it is written')
        self.assertIn('ok', self.image(2, unit='GiB'))
        self.assertIn(f'{self.img} is 2 GiB', self.image(2, unit='GiB'))

    def test_a_smaller_image_grows_and_a_larger_one_is_never_shrunk(self):
        self.image(1)
        out = self.image(3)
        self.assertIn('rc=3', out)
        self.assertIn('resize2fs or xfs_growfs', out)
        self.assertEqual(self.size(), 3)
        out = self.image(2)
        self.assertIn('conflict', out)
        self.assertIn('never shrinks', out)
        self.assertEqual(self.size(), 3)

    def test_a_kind_that_never_resizes_only_says_so(self):
        self.image(1)
        for size in (3, 0):
            out = self.image(size, grow=0)
            self.assertIn('info', out)
            self.assertIn('never resizes', out)
            self.assertNotIn('conflict', out)
            self.assertEqual(self.size(), 1)

    def test_what_is_not_an_image_is_refused(self):
        self.assertIn('not a number', self.image('ten'))
        self.img.mkdir()
        out = self.image(1)
        self.assertIn('is not a file', out)
        self.assertIn('rc=1', out)


class Blank(unittest.TestCase):
    """blk_ready as a helper runs it at boot: only BOOT, no helper of the share script, and only stand-in tools on PATH."""

    def ready(self, blkid_rc, fmt='ext4'):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ('blkid', 'mkfs.ext4', 'mkfs.xfs', 'udevadm'):
            exit_ = blkid_rc if name == 'blkid' else 0
            (tmp / name).write_text(f'#!/bin/sh\necho {name} "$@" >>"$T/calls"\nexit {exit_}\n')
            (tmp / name).chmod(0o755)
        text = f'set -u\n{blockshares.BOOT}\nblk_ready /dev/x {fmt}\n'
        r = subprocess.run([shutil.which('bash'), '-s'], input=text, env={'PATH': str(tmp), 'T': str(tmp)}, capture_output=True, text=True, timeout=30)
        calls = (tmp / 'calls').read_text().splitlines() if (tmp / 'calls').exists() else []
        return r.returncode, r.stderr, calls

    def test_only_a_disk_blkid_finds_nothing_on_is_formatted(self):
        code, err, calls = self.ready(2, 'xfs')
        self.assertEqual((code, err), (0, ''))
        self.assertIn('mkfs.xfs -q /dev/x', calls)
        code, err, calls = self.ready(0)
        self.assertEqual((code, err), (0, ''))
        self.assertFalse([c for c in calls if c.startswith('mkfs')])
        for rc in (4, 8):
            code, err, calls = self.ready(rc)
            self.assertEqual(code, 1)
            self.assertIn(f'status {rc}', err)
            self.assertFalse([c for c in calls if c.startswith('mkfs')])

    def test_a_blank_disk_with_format_none_is_left_and_said(self):
        code, err, calls = self.ready(2, 'none')
        self.assertEqual(code, 1)
        self.assertIn('holds no filesystem', err)
        self.assertFalse([c for c in calls if c.startswith('mkfs')])

    def test_the_helpers_of_nbd_and_nvme_carry_it(self):
        netshares.load_all()
        self.assertIn('$(declare -f blk_blank blk_ready nbd_run)', netshares.DRIVERS['NBD'].bash)
        nvme = netshares.DRIVERS['NVME'].bash
        self.assertIn('  cat <<"EOF"\n' + blockshares.BOOT + 'dev_of()', nvme)
        for k in ('ISCSI', 'NBD', 'NVME'):
            self.assertTrue(netshares.DRIVERS[k].bash.startswith(blockshares.BASH), k)


class Rules(unittest.TestCase):
    def said(self, fn, *args):
        out = []
        r = fn(*args, lambda lv, t: out.append((lv, t)))
        return r, out

    def test_one_client(self):
        self.assertEqual(self.said(blockshares.one_client, {'mounts': [{}]}), (1, []))
        self.assertEqual(self.said(blockshares.one_client, {}), (0, []))
        n, out = self.said(blockshares.one_client, {'mounts': [{}, {}]})
        self.assertEqual((n, [lv for lv, _ in out]), (2, ['crit']))
        self.assertIn('2 clients mount this disk', out[0][1])

    def test_format_note(self):
        _, out = self.said(blockshares.format_note, 'pc:/m', 'xfs')
        self.assertEqual(out, [('note', 'pc:/m: a blank disk is formatted as xfs; a disk with any signature on it is never touched')])
        for fmt in ('none', ''):
            _, out = self.said(blockshares.format_note, 'pc:/m', fmt)
            self.assertIn('format is none', out[0][1])


if __name__ == '__main__':
    unittest.main()
