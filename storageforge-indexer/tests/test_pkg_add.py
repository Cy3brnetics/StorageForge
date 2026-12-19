"""The one install command of the generated scripts (scriptkit.PKG_ADD), run as Bash against a stand-in apt-get: it waits for the dpkg
lock, refreshes stale package lists once, and is what rc_install, fw_need_nft, rt_install and install_pkg install with. Each library
that uses it carries its text whole, so a script never needs a file another one installed."""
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

from storageforge_index import changes  # noqa: F401  (loads every step module, steps_infra among them, in its order)
from storageforge_index import rclone, scriptkit, steps_infra, steps_runtime

HARNESS = r'''
set -u
ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*"; }; doing() { echo "doing: $*"; }
act() { if ((APPLY)); then echo "doing: $*"; return 0; else echo "would: $*"; return 1; fi; }
'''
# apt-get that logs its command line, fails an install until "update" has run (stale lists), and puts each package's program on PATH
APT = r'''#!/bin/bash
echo "apt-get $*" >>"$LOG"
case " $* " in
  *" update "*) touch "$FAKE/updated"; exit 0 ;;
  *" install "*) [[ -e $FAKE/updated ]] || { echo "E: Unable to locate package"; exit 100; }
    for w; do case $w in rclone|nftables|podman) c=$w; [[ $w == nftables ]] && c=nft
      printf "#!/bin/bash\necho %s\n" "$w" >"$BIN/$c"; chmod +x "$BIN/$c" ;; fuse3) printf "#!/bin/bash\n" >"$BIN/fusermount3"; chmod +x "$BIN/fusermount3" ;; esac; done ;;
esac
'''
REAL = ('bash', 'head', 'tail', 'cut', 'tr', 'touch', 'chmod', 'cat', 'printf')


class PkgAdd(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin, self.real = self.d / 'bin', self.d / 'real'
        for p in (self.bin, self.real):
            p.mkdir()
        for name in REAL:
            if shutil.which(name):
                (self.real / name).symlink_to(shutil.which(name))
        (self.bin / 'apt-get').write_text(APT)
        (self.bin / 'apt-get').chmod(0o755)

    def run_bash(self, text: str) -> str:
        env = {'PATH': f'{self.bin}:{self.real}', 'LOG': str(self.d / 'log'), 'FAKE': str(self.d), 'BIN': str(self.bin), 'HOME': str(self.d)}
        r = subprocess.run([shutil.which('bash'), '-c', HARNESS + text], env=env, capture_output=True, text=True, timeout=60)
        return r.stdout + r.stderr

    def log(self) -> list[str]:
        p = self.d / 'log'
        return p.read_text().splitlines() if p.exists() else []

    def test_stale_lists_are_refreshed_once_and_every_call_waits_for_the_lock(self):
        out = self.run_bash(scriptkit.PKG_ADD + 'pkg_add apt-get rclone fuse3; echo "rc=$?"\n')
        self.assertIn('rc=0', out)
        self.assertEqual(self.log(), ['apt-get -o DPkg::Lock::Timeout=120 install -y -qq rclone fuse3',
                                      'apt-get -o DPkg::Lock::Timeout=120 update -qq',
                                      'apt-get -o DPkg::Lock::Timeout=120 install -y -qq rclone fuse3'])

    def test_a_manager_it_does_not_know_is_a_failure(self):
        self.assertIn('rc=1', self.run_bash(scriptkit.PKG_ADD + 'pkg_add none rclone; echo "rc=$?"\n'))

    def test_rclone_waits_for_the_lock(self):
        out = self.run_bash(rclone.LIB + 'APPLY=1; rc_install; echo "rc=$?"\n')
        self.assertIn('rc=0', out)
        self.assertIn('ok: installed rclone', out)
        self.assertEqual(self.log()[0], 'apt-get -o DPkg::Lock::Timeout=120 install -y -qq rclone fuse3')

    def test_the_firewall_refreshes_stale_lists(self):
        out = self.run_bash(steps_infra.BASH + 'APPLY=1; fw_need_nft; echo "rc=$?"\n')
        self.assertIn('rc=0', out)
        self.assertIn('apt-get -o DPkg::Lock::Timeout=120 update -qq', self.log())

    def test_the_runtime_install_refreshes_stale_lists(self):
        out = self.run_bash(steps_runtime.BASH + 'RT_PM=apt-get; rt_install podman; echo "rc=$?"\n')
        self.assertIn('rc=0', out)
        self.assertIn('apt-get -o DPkg::Lock::Timeout=120 update -qq', self.log())

    def test_install_pkg_uses_it(self):
        out = self.run_bash(scriptkit.PACKAGES + 'install_pkg apt-get rclone; echo "rc=$?"\n')
        self.assertIn('rc=0', out)
        self.assertEqual(len(self.log()), 3)

    def test_each_library_carries_it_whole(self):
        for name, text in (('scriptkit.PACKAGES', scriptkit.PACKAGES), ('rclone.LIB', rclone.LIB), ('steps_infra.BASH', steps_infra.BASH),
                           ('steps_runtime.BASH', steps_runtime.BASH)):
            self.assertIn(scriptkit.PKG_ADD, text, name)
        self.assertNotIn("'", scriptkit.PKG_ADD)     # change plans carry it, and their text may hold no apostrophe


if __name__ == '__main__':
    unittest.main()
