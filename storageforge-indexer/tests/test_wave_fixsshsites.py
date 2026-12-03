"""SSH that hosts run, under the post-quantum key exchange policy (the fixsshsites package of the post-quantum fix round, 2026-12-03).

What must hold: every ssh a script StorageForge writes starts on a host takes the policy's decision for its destination; an allowance of
classical key exchange a host-run artifact carries ends when its basis ends (the exception's expiry is carried to the host, which checks
its own clock, and what a host cannot learn by itself is recorded and shown); a conf written before the policy is strict, never classical,
and says so; the share drivers and rclone follow the policy too.

The scripts run in bash against stand-in ssh, scp, git, restic, borg and rclone that record their argv (test_wave_pqssh.stand_ins)."""
import os
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from storageforge_index import pkglist, pqpolicy, reinstall
from test_wave_pqssh import OPENSSH_10, PREFER, SHELLCHECK, STRICT, Db, calls, kex_of, stand_ins


def run_bash(path: Path, *args, env=None, timeout=60, cwd=None):
    return subprocess.run(['bash', str(path), *args], capture_output=True, text=True, timeout=timeout, cwd=cwd,
                          env={'PATH': os.environ['PATH'], 'HOME': os.environ.get('HOME', '/tmp'), **(env or {})})


class Sites(Db):
    """A generated script run in bash with the stand-ins first on PATH."""

    def write(self, name: str, text: str) -> Path:
        f = self.tmp / name
        f.write_text(text)
        f.chmod(0o755)
        self.assertEqual(subprocess.run(['bash', '-n', str(f)], capture_output=True).returncode, 0, name)
        return f


# ── bash-2, ssh-3: packages.sh --host and reinstall.sh --host ─────────────
class RemoteFlag(Sites):
    """Both scripts copy themselves to another machine with --host: the key exchange functions are there before that runs, and the
    policy's exceptions come with them."""

    def run_host(self, text: str, name: str, dest: str) -> list[list[str]]:
        log = self.use()
        f = self.write(name, text)
        r = run_bash(f, '--host', dest, cwd=self.tmp)
        self.assertNotIn('command not found', r.stderr)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return [c for c in calls(log) if '-O' not in c]       # less the shared connection's close, on the way out

    def check(self, make, name: str):
        got = self.run_host(make(), name, 'admin@old')
        self.assertEqual([c[0] for c in got], ['ssh', 'scp', 'ssh'], 'it made a folder there, copied itself over and ran there')
        self.assertIn(str(self.tmp / name), got[1], 'the script itself was copied')
        self.assertEqual({k for c in got for k in kex_of(c)}, {STRICT}, 'no exception: post-quantum only')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        got = self.run_host(make(), name, 'admin@old')
        self.assertEqual({k for c in got for k in kex_of(c)}, {PREFER}, 'old has an exception: the script carries it')
        got = self.run_host(make(), name, 'admin@nas')
        self.assertEqual({k for c in got for k in kex_of(c)}, {STRICT}, 'nas has none')

    def test_packages_sh_runs_on_another_host(self):
        self.check(lambda: pkglist.script({'packages': ['vim'], 'pm': 'apt'}, 'pc', conn=self.conn), 'packages.sh')

    def test_reinstall_sh_runs_on_another_host(self):
        v = {'host': 'pc', 'config_id': 1, 'captured_at': int(time.time()), 'body': {'mounts': [], 'files': {}}}
        self.check(lambda: reinstall.script(v, self.conn), 'reinstall.sh')

    def test_without_a_database_everything_is_strict(self):
        got = self.run_host(pkglist.script({'packages': ['vim'], 'pm': 'apt'}, 'pc'), 'packages.sh', 'admin@old')
        self.assertEqual({k for c in got for k in kex_of(c)}, {STRICT})


if __name__ == '__main__':
    unittest.main()
