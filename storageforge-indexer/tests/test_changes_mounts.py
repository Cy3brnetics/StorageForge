"""Mount points in a change plan's script (changes.py), read from the kernel's mount table and never from the path: a network mount whose
server is gone hangs every stat of it, and a report sat at its unmount task for good (the owner's cachyos-x8664 and /mnt/net/data01-tr01,
2026-12-15). Also a task the same as an earlier one, which that plan had: flagged, and done once."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_indexer import bash_fn
from test_tasks import Fleet

from storageforge_index import changes, scriptkit

SRC = Path(changes.__file__).read_text()
HELPERS = SRC[SRC.index('real_path() {'):SRC.index('# Unmount. A network mount')]
ONE_LINERS = ''.join(line + '\n' for line in SRC.splitlines() if line.startswith(('esc() {', 'fstab_line() {')))
FSTAB_FNS = SRC[SRC.index('fstab_backup() {'):SRC.index('fs_top() {')]
PRELUDE = r"""
ok() { echo "ok: $*"; }; info() { echo "info: $*"; }; conflict() { echo "conflict: $*"; }; later() { echo "later: $*"; }
try() { "$@" || { echo "conflict: failed: $*"; return 1; }; }; act() { ((APPLY)) || { echo "would: $*"; return 1; }; }
# what hangs on a dead network mount: none of it may be called
mountpoint() { echo "mountpoint called" >&2; sleep 30; }; stat() { echo "stat called" >&2; sleep 30; }
fstab_line() { :; }; findmnt() { :; }; fstab_backup() { :; }; fstab_verify() { :; }
"""
# mountinfo: an NFS mount, a local one and a path with a space (the kernel writes it as \040)
MOUNTINFO = ('22 1 0:21 / / rw - btrfs /dev/sda2 rw\n'
             '90 22 0:60 / /mnt/net/data01-tr01 rw,relatime shared:1 - nfs4 10.0.0.5:/data01 rw\n'
             '91 22 8:17 / /srv/local rw - ext4 /dev/sdb1 rw\n'
             '92 22 0:61 / /mnt/my\\040share rw - cifs //nas/share rw\n')
UMOUNT = r"""#!/bin/bash
echo "umount $*" >>"$LOG"
top() {   # the kernel takes off the mount on top: the last line for the path
  awk -v t="$1" '{ l[NR] = $0; if ($5 == t) n = NR } END { for (i = 1; i <= NR; i++) if (i != n) print l[i] }' "$SF_MOUNTINFO" >"$SF_MOUNTINFO.new"
  mv "$SF_MOUNTINFO.new" "$SF_MOUNTINFO"; }
again() { [[ -z ${REMOUNT:-} ]] || grep " $1 " "$SF_MOUNTINFO.orig" | tail -1 >>"$SF_MOUNTINFO"; }   # the automount mounts it again at once
case " $* " in
  *" -f -l "*) top "${@: -1}"; again "${@: -1}" ;;           # detached
  *" -c "*) [[ -n ${BUSY:-} ]] && { echo "umount: ${@: -1}: target is busy." >&2; exit 32; }
           exec sleep 5 ;;                                   # the server is gone: never answers
  *) top "${@: -1}"; again "${@: -1}" ;;
esac
"""
# systemd: an automount is active while $T/active-<unit> exists; stopping it takes its autofs line out of the table
SYSTEMCTL = r"""#!/bin/bash
echo "systemctl $*" >>"$LOG"
u=${@: -1}
case $1 in
  is-active) [[ -e $T/active-$u ]] ;;
  stop) rm -f "$T/active-$u"; grep -v " autofs " "$SF_MOUNTINFO" >"$SF_MOUNTINFO.new"; mv "$SF_MOUNTINFO.new" "$SF_MOUNTINFO" ;;
  show) echo "${WHERE:-/run/systemd/generator}/$u" ;;
  is-enabled) echo "${ENABLED:-generated}" ;;
  daemon-reload) : ;;
esac
"""
AUTO = 'mnt-net-data01\\x2dtr01.automount'
# stat -f asks the server: it answers at once, or (DEAD) never; killed as a process stuck on a gone server is, by SIGKILL
STAT = r"""#!/bin/bash
echo "stat $*" >>"$T/stat.log"
[[ -z ${DEAD:-} ]] || exec sleep 30
"""
# findmnt --verify stats every target in the tab file: it hangs while one of them is on a dead mount (HANG: a pattern of such lines; HANG=all:
# always). An error for a line marked sfbad, as findmnt gives it. Other uses (the inner mounts of t_unmount) find nothing
FINDMNT = r"""#!/bin/bash
[[ $1 == --verify ]] || exit 0
echo "findmnt $*" >>"$T/findmnt.log"
tab=${@: -1}
[[ ${HANG:-} == all ]] && exec sleep 30
[[ -n ${HANG:-} ]] && grep -v '^#' "$tab" | grep -q -- "$HANG" && exec sleep 30
grep -v '^#' "$tab" | grep -q sfbad && { printf '/mnt/c\n   [E] unreachable on boot required target\n'; exit 1; }
exit 0
"""


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class Script(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / 'mountinfo').write_text(MOUNTINFO)
        (self.t / 'umount').write_text(UMOUNT)
        (self.t / 'umount').chmod(0o755)
        (self.t / 'systemctl').write_text(SYSTEMCTL)
        (self.t / 'systemctl').chmod(0o755)
        (self.t / 'fstab').write_text('')
        for name, text in (('stat', STAT), ('findmnt', FINDMNT)):    # used once a test unsets the guard of its name
            (self.t / name).write_text(text)
            (self.t / name).chmod(0o755)
        self.log = self.t / 'log'

    def bash(self, code, apply=False, stderr='', real_fstab=False, **env):
        fn = bash_fn(SRC, 'unmount_now') + bash_fn(SRC, 't_unmount') + scriptkit.FSTAB_ERRORS
        if real_fstab:     # the fstab edit checked by the fake findmnt (on PATH), not stubbed
            fn += 'unset -f findmnt; reload_systemd() { :; }; STAMP=t\n' + FSTAB_FNS
        fn = fn.replace('/etc/fstab', str(self.t / 'fstab'))   # never this machine's
        body = PRELUDE.replace('fstab_line() { :; }; ', '') + HELPERS + ONE_LINERS.replace('/etc/fstab', str(self.t / 'fstab')) + fn + code
        r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=20, env={
            **os.environ, 'PATH': f'{self.t}:{os.environ["PATH"]}', 'LOG': str(self.log), 'SF_MOUNTINFO': str(self.t / 'mountinfo'),
            'SF_UMOUNT_WAIT': '1', 'APPLY': '1' if apply else '0', 'T': str(self.t), 'TODAY': '2026-12-15', **env})
        self.assertEqual(r.stderr, stderr)
        return r.stdout

    def calls(self):
        """What was run that changes something: systemctl's questions (is-active, is-enabled, show) left out."""
        text = self.log.read_text() if self.log.exists() else ''
        return ''.join(line for line in text.splitlines(True) if not line.startswith(('systemctl is-active', 'systemctl is-enabled', 'systemctl show')))

    def test_mount_points_come_from_the_table(self):
        out = self.bash('for p in / /mnt/net/data01-tr01 /mnt/net/data01-tr01/ "/mnt/my share" /mnt/net /nowhere; do '
                        'mounted "$p" && echo "$p: $(mount_fs "$p")" || echo "$p: no"; done')
        self.assertEqual(out.splitlines(), ['/: btrfs', '/mnt/net/data01-tr01: nfs4', '/mnt/net/data01-tr01/: nfs4', '/mnt/my share: cifs',
                                            '/mnt/net: no', '/nowhere: no'])

    def test_a_report_on_a_dead_network_mount_answers_without_touching_it(self):
        self.assertEqual(self.bash('t_unmount /mnt/net/data01-tr01'), 'would: umount /mnt/net/data01-tr01\n')
        self.assertEqual(self.bash('t_unmount /mnt/nothing'), 'ok: not mounted, no fstab line\n')

    def test_a_network_mount_that_does_not_let_go_is_detached(self):
        import time
        start = time.monotonic()
        out = self.bash('t_unmount /mnt/net/data01-tr01', apply=True)
        self.assertIn('info: /mnt/net/data01-tr01 (nfs4) did not answer in 1 s, its server gone: detaching it (umount -f -l)', out)
        self.assertIn('ok: unmounted', out)
        self.assertEqual(self.calls().splitlines(), ['umount -c -- /mnt/net/data01-tr01', 'umount -f -l -c -- /mnt/net/data01-tr01'])
        self.assertNotIn('data01-tr01', (self.t / 'mountinfo').read_text())
        self.assertLess(time.monotonic() - start, 4, 'the umount left hanging (5 s here) holds nothing of the script open')

    def proc(self, *procs):
        """A /proc of these processes: (pid, uid, state, wchan, cmdline, {link: target}, maps path or ''). Links are made, never followed."""
        root = self.t / 'proc'
        for pid, uid, state, wchan, cmd, links, mapped in procs:
            d = root / str(pid)
            (d / 'fd').mkdir(parents=True)
            (d / 'status').write_text(f'Name:\t{cmd.split()[0]}\nState:\t{state} (x)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n')
            (d / 'stat').write_text(f'{pid} ({cmd.split()[0]}) {state} 1 1 1\n')
            (d / 'cmdline').write_text(cmd.replace(' ', '\0') + '\0')
            (d / 'comm').write_text(cmd.split()[0] + '\n')
            (d / 'wchan').write_text(wchan)          # no newline, as the kernel writes it
            (d / 'maps').write_text('7f00-7f01 r--p 00000000 00:3c 12 ' + (mapped or '') + '\n' + '7f02-7f03 r-xp 00000000 00:00 0 \n')
            links = {'cwd': '/home/x', 'root': '/', 'exe': '/usr/bin/' + cmd.split()[0], **links}
            for name, target in links.items():
                os.symlink(target, d / name)
        return {'SF_PROC': str(root)}

    def holding(self):
        return self.proc(
            (4100, 0, 'S', 'do_select', 'vim /mnt/net/data01-tr01/notes.txt', {'fd/3': '/mnt/net/data01-tr01/.notes.txt.swp'}, ''),
            (4200, 4242, 'D', 'rpc_wait_bit_killable', 'bash', {'cwd': '/mnt/net/data01-tr01/sub dir'}, ''),
            (4300, 0, 'S', 'do_wait', 'clamscan -r /', {}, '/mnt/net/data01-tr01/lib/libx.so'),
            (4400, 0, 'D', 'rpc_wait_bit_killable', 'findmnt --verify --tab-file /etc/fstab', {}, ''),
            (4500, 0, 'S', 'ep_poll', 'sshd', {'fd/4': '/mnt/net/data01-tr01x/a'}, ''),          # another path that starts the same
            (4600, 0, 'D', 'io_schedule', 'dd', {}, ''))                                            # stuck on a local disk

    def test_a_busy_network_mount_whose_server_answers_is_never_forced_and_says_who_holds_it(self):
        out = self.bash('unset -f stat; t_unmount /mnt/net/data01-tr01', apply=True, BUSY='1', SF_PROBE_WAIT='5',
                        stderr='umount: /mnt/net/data01-tr01: target is busy.\n', **self.holding())  # why, as before
        self.assertIn('conflict: failed: umount -c -- /mnt/net/data01-tr01', out)
        self.assertNotIn('ok: unmounted', out)
        self.assertNotIn('-f -l', self.calls())
        self.assertIn('data01-tr01', (self.t / 'mountinfo').read_text())
        self.assertEqual((self.t / 'stat.log').read_text(), 'stat -f -- /mnt/net/data01-tr01\n')
        listed = [line for line in out.splitlines() if line.startswith('info:   ')]
        self.assertEqual(listed, ['info:   pid 4100 root: vim /mnt/net/data01-tr01/notes.txt',
                                  'info:   pid 4200 4242: bash, stuck (D state)',
                                  'info:   pid 4300 root: clamscan -r /',
                                  'info:   pid 4400 root: findmnt --verify --tab-file /etc/fstab, stuck (D state), waiting on a network server, maybe this one'])
        self.assertIn('info: something uses /mnt/net/data01-tr01: stop it, then rerun. What holds it:', out)

    def test_a_busy_network_mount_whose_server_is_gone_is_detached_and_its_holders_named(self):
        import time
        start = time.monotonic()
        out = self.bash('unset -f stat; t_unmount /mnt/net/data01-tr01', apply=True, BUSY='1', DEAD='1', SF_PROBE_WAIT='1', **self.holding())
        self.assertLess(time.monotonic() - start, 6, 'the probe waits SF_PROBE_WAIT, not for the server')
        self.assertIn('info: /mnt/net/data01-tr01 (nfs4) is in use and its server did not answer in 1 s: it is gone, nothing more can be written to it', out)
        self.assertIn('info:   pid 4200 4242: bash, stuck (D state)', out)
        self.assertIn('ok: unmounted', out)
        self.assertEqual(self.calls().splitlines(), ['umount -c -- /mnt/net/data01-tr01', 'umount -f -l -c -- /mnt/net/data01-tr01'])
        self.assertNotIn('data01-tr01', (self.t / 'mountinfo').read_text())

    def test_a_long_list_of_holders_is_cut(self):
        env = self.proc(*[(5000 + i, 0, 'S', 'x', f'cat{i}', {'cwd': '/mnt/net/data01-tr01'}, '') for i in range(13)])
        out = self.bash('show_holders /mnt/net/data01-tr01', **env)
        self.assertEqual(out.splitlines()[-2:], ['info:   pid 5009 root: cat9', 'info:   and 3 more'])
        self.assertEqual(len(out.splitlines()), 11)
        (self.t / 'none').mkdir()
        self.assertIn('no process has a file or folder open', self.bash('show_holders /mnt/net/data01-tr01', SF_PROC=str(self.t / 'none')))

    def test_the_probe_holds_no_lock_of_the_plan(self):
        lock = self.t / 'lock'
        self.bash(f'unset -f stat; exec 9>{lock}; flock -n 9; server_answers /mnt/net/data01-tr01 || echo gone', DEAD='1', SF_PROBE_WAIT='1')
        r = subprocess.run(['flock', '-n', str(lock), 'true'])
        self.assertEqual(r.returncode, 0, 'the stat left hanging held the lock')

    def dead_neighbour(self, fstab):
        """data01-tr01 to take out, and SuperShare01 still mounted from a server that is gone: findmnt --verify hangs on its line."""
        (self.t / 'fstab').write_text(fstab)
        (self.t / 'mountinfo').write_text(MOUNTINFO + '95 22 0:63 / /mnt/net/SuperShare01 rw - nfs4 10.0.0.9:/s rw\n')

    def test_an_fstab_edit_beside_a_dead_mount_checks_the_lines_that_answer(self):
        import time
        self.dead_neighbour('10.0.0.5:/data01 /mnt/net/data01-tr01 nfs4 _netdev 0 0\n10.0.0.9:/s /mnt/net/SuperShare01 nfs4 _netdev 0 0\n')
        start = time.monotonic()
        out = self.bash('t_unmount /mnt/net/data01-tr01', apply=True, real_fstab=True, HANG='SuperShare01', SF_VERIFY_WAIT='1')
        self.assertLess(time.monotonic() - start, 9)
        self.assertIn('info: findmnt --verify did not finish in 1 s, a mount in /etc/fstab does not answer: the lines of what is mounted from the network '
                      'were left out of the check', out.replace(str(self.t / 'fstab'), '/etc/fstab'))
        self.assertIn('ok: fstab line commented out', out)
        self.assertIn('# storageforge-disabled 2026-12-15: 10.0.0.5:/data01', (self.t / 'fstab').read_text())

    def test_an_fstab_that_cannot_be_checked_at_all_keeps_a_line_commented_out(self):
        self.dead_neighbour('10.0.0.5:/data01 /mnt/net/data01-tr01 nfs4 _netdev 0 0\n')
        out = self.bash('t_unmount /mnt/net/data01-tr01', apply=True, real_fstab=True, HANG='all', SF_VERIFY_WAIT='1')
        self.assertIn('findmnt --verify did not finish in 1 s, a mount in it does not answer. The edit only comments a line out, which adds no error: kept', out)
        self.assertIn('ok: fstab line commented out', out)
        self.assertIn('# storageforge-disabled', (self.t / 'fstab').read_text())

    def add_line(self, bad=''):
        code = (f'fstab_backup; echo "srv:/c {self.t}/c nfs4 nofail 0 0 {bad}" >>{self.t}/fstab\n'
                'if fstab_verify; then echo KEPT; else echo PUT-BACK; fi\n')
        return code

    def test_an_added_line_that_cannot_be_checked_is_put_back(self):
        self.dead_neighbour('10.0.0.9:/s /mnt/net/SuperShare01 nfs4 _netdev 0 0\n')
        out = self.bash(self.add_line(), apply=True, real_fstab=True, HANG='all', SF_VERIFY_WAIT='1')
        self.assertIn('PUT-BACK', out)
        self.assertIn('the edit could not be checked, so', out)
        self.assertNotIn('srv:/c', (self.t / 'fstab').read_text())

    def test_an_added_line_beside_a_dead_mount_is_still_checked(self):
        self.dead_neighbour('10.0.0.9:/s /mnt/net/SuperShare01 nfs4 _netdev 0 0\n')
        out = self.bash(self.add_line('# sfbad'), apply=True, real_fstab=True, HANG='SuperShare01', SF_VERIFY_WAIT='1')
        self.assertIn('PUT-BACK', out)
        self.assertIn('conflict: findmnt --verify rejected the edited', out)
        self.assertIn('info:   /mnt/c: [E] unreachable on boot required target', out)
        self.assertNotIn('srv:/c', (self.t / 'fstab').read_text())
        out = self.bash(self.add_line(), apply=True, real_fstab=True, HANG='SuperShare01', SF_VERIFY_WAIT='1')
        self.assertIn('KEPT', out)
        self.assertIn('srv:/c', (self.t / 'fstab').read_text())

    def test_in_time_kills_what_does_not_finish_and_keeps_its_output(self):
        out = self.bash('in_time 1 sh -c "echo partial; exec sleep 30"; echo "rc=$?"; in_time 5 sh -c "echo done; exit 3"; echo "rc=$?"', PATH='/usr/bin:/bin')
        self.assertEqual(out, 'partial\nrc=124\ndone\nrc=3\n')

    def test_the_umount_left_waiting_holds_no_lock_of_the_plan(self):
        lock = self.t / 'lock'
        self.bash(f'exec 9>{lock}; flock -n 9; t_unmount /mnt/net/data01-tr01 >/dev/null', apply=True)
        r = subprocess.run(['flock', '-n', str(lock), 'true'])                 # the hung umount (5 s here) is still running
        self.assertEqual(r.returncode, 0, 'the next run of the plan could not take its lock')

    def test_a_mount_reached_through_a_symlinked_parent(self):
        (self.t / 'var' / 'mnt').mkdir(parents=True)
        (self.t / 'mnt').symlink_to(self.t / 'var' / 'mnt')
        real = (self.t / 'var' / 'mnt').resolve()
        (self.t / 'mountinfo').write_text(MOUNTINFO + f'93 22 0:62 / {real}/nas rw - nfs4 10.0.0.5:/nas rw\n')
        out = self.bash(f'mounted {self.t}/mnt/nas && echo yes $(mount_fs {self.t}/mnt/nas); mounted {self.t}/mnt/other || echo no')
        self.assertEqual(out, 'yes nfs4\nno\n')

    def automounted(self):
        """/mnt/net/data01-tr01 as the owner's: an fstab line with x-systemd.automount, its autofs trap and the NFS mount on it."""
        (self.t / 'fstab').write_text('# keep\n10.42.0.3:/mnt/data01 /mnt/net/data01-tr01 nfs4 _netdev,x-systemd.automount 0 0\n')
        (self.t / 'mountinfo').write_text(MOUNTINFO.replace('90 22 0:60 / /mnt/net/data01-tr01', '89 22 0:59 / /mnt/net/data01-tr01 rw - autofs systemd-1 rw\n'
                                                                                                     '90 89 0:60 / /mnt/net/data01-tr01'))
        (self.t / f'active-{AUTO.replace(chr(92) * 2, chr(92))}').touch()

    def test_an_automount_is_stopped_so_it_does_not_mount_it_again(self):
        self.automounted()
        report = self.bash('t_unmount /mnt/net/data01-tr01')
        self.assertEqual(report.splitlines(), ['would: umount /mnt/net/data01-tr01',
                                               'would: stop mnt-net-data01\\x2dtr01.automount (it mounts /mnt/net/data01-tr01 again on its next use)',
                                               'would: comment out the fstab line for /mnt/net/data01-tr01, and reload systemd so no unit is made from it'])
        out = self.bash('t_unmount /mnt/net/data01-tr01', apply=True)
        self.assertIn('ok: automount stopped', out)
        self.assertIn('ok: systemd reloaded', out)
        self.assertNotIn('of its own', out)
        calls = self.calls().splitlines()
        self.assertEqual(calls,
                         ['umount -c -- /mnt/net/data01-tr01', 'umount -f -l -c -- /mnt/net/data01-tr01',       # the NFS on top, not the trap
                          'systemctl stop -- mnt-net-data01\\x2dtr01.automount', 'systemctl daemon-reload'])
        self.assertNotIn('data01-tr01', (self.t / 'mountinfo').read_text())
        self.assertIn('# storageforge-disabled 2026-12-15: 10.42.0.3:/mnt/data01', (self.t / 'fstab').read_text())
        self.assertEqual(self.bash('t_unmount /mnt/net/data01-tr01'), 'ok: not mounted, no fstab line\n')   # a rerun finds nothing to do

    def test_an_automount_with_nothing_mounted_yet_is_still_stopped(self):
        self.automounted()
        (self.t / 'mountinfo').write_text(MOUNTINFO.replace('90 22 0:60 / /mnt/net/data01-tr01 rw,relatime shared:1 - nfs4 10.0.0.5:/data01 rw',
                                                            '89 22 0:59 / /mnt/net/data01-tr01 rw - autofs systemd-1 rw'))
        self.assertEqual(self.bash('t_unmount /mnt/net/data01-tr01').splitlines()[0],
                         'would: stop mnt-net-data01\\x2dtr01.automount (it mounts /mnt/net/data01-tr01 again on its next use)')
        self.bash('t_unmount /mnt/net/data01-tr01', apply=True)
        self.assertNotIn('umount', self.calls())                      # the trap is systemd's to take away, not umount's

    def test_an_enabled_automount_unit_of_its_own_is_flagged_every_time(self):
        self.automounted()
        env = {'WHERE': '/etc/systemd/system', 'ENABLED': 'enabled'}
        hint = 'is an enabled unit of its own (/etc/systemd/system/mnt-net-data01\\x2dtr01.automount): it mounts /mnt/net/data01-tr01 again at boot'
        self.assertIn(hint, self.bash('t_unmount /mnt/net/data01-tr01', apply=True, **env))
        self.assertIn(hint, self.bash('t_unmount /mnt/net/data01-tr01', apply=True, **env))          # the rerun too, nothing else left to do
        self.assertNotIn('of its own', self.bash('t_unmount /mnt/net/data01-tr01', WHERE='/run/systemd/transient', ENABLED='enabled'))

    def test_mounted_again_before_the_automount_is_stopped_is_left_be(self):
        self.automounted()
        shutil.copy(self.t / 'mountinfo', self.t / 'mountinfo.orig')
        out = self.bash('t_unmount /mnt/net/data01-tr01', apply=True, REMOUNT='1', BUSY='')
        self.assertIn('conflict: /mnt/net/data01-tr01 was mounted again through mnt-net-data01\\x2dtr01.automount since it was unmounted', out)
        self.assertNotIn('systemctl stop', self.calls())
        self.assertIn('# keep\n10.42.0.3', (self.t / 'fstab').read_text())        # and the fstab line stays

    def test_the_automount_is_named_after_the_real_path(self):
        (self.t / 'var' / 'mnt').mkdir(parents=True)
        (self.t / 'mnt').symlink_to(self.t / 'var' / 'mnt')
        real = subprocess.run(['systemd-escape', '-p', '--suffix=automount', '--', f'{(self.t / "var" / "mnt").resolve()}/nas'], capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.bash(f'echo "$(automount_unit {self.t}/mnt/nas)"').strip(), real)

    def test_a_local_mount_is_unmounted_as_before(self):
        out = self.bash('t_unmount /srv/local', apply=True)
        self.assertEqual(out, 'ok: unmounted\n')
        self.assertEqual(self.calls(), 'umount -- /srv/local\n')

    def test_no_task_of_the_script_asks_mountpoint_any_more(self):
        body = SRC[SRC.index('CHANGE_BODY_3 = r"""'):SRC.index('CHANGE_TAIL = r"""')]
        self.assertNotIn('mountpoint -q', body)


class SameTask(Fleet):
    def plan(self):
        u = lambda target: {'type': 'unmount', 'host': 'nas', 'params': {'target': target}}   # noqa: E731
        return changes.normalize({'name': 'removeoldshares', 'tasks': [u('/mnt/a'), u('/mnt/b'), u('/mnt/b')]})

    def test_a_repeat_after_a_task_that_undoes_it_is_meant(self):
        # mount X, unmount X, mount X: only a repeat of the task just before it on its host is skipped
        t = lambda k, target, host='nas': {'type': k, 'host': host, 'params': {'target': target}}   # noqa: E731
        tasks = [t('unmount', '/mnt/a'), t('unmount', '/mnt/z'), t('unmount', '/mnt/a'), t('unmount', '/mnt/q', 'other'), t('unmount', '/mnt/a')]
        self.assertEqual([changes._twin(tasks, i) for i in range(1, 6)], [None, None, None, None, 3])   # another host's task between is no step between

    def test_only_that_task_asked_for_says_where_it_is_done(self):
        body = ('section() { echo "== $*"; }; info() { echo "info: $*"; }; skip() { echo "skip: $*"; }; conflict() { echo "conflict: $*"; }\n'
                + bash_fn(SRC, 'same') + "ME=nas\nfor ONLY in '' 3; do same 3 nas 'Unmount /mnt/b' 2; same 3 other 'Unmount /mnt/b' 2; done\n")
        out = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(out.splitlines(), ['== 3. Unmount /mnt/b', 'info: the same as task 2, which does it: skipped',
                                            '== 3. Unmount /mnt/b', 'skip: runs on other',
                                            '== 3. Unmount /mnt/b', 'conflict: the same as task 2, which does it: run --task 2',
                                            '== 3. Unmount /mnt/b', 'skip: runs on other'])

    def test_the_check_flags_it_and_the_script_does_it_once(self):
        tasks = changes.check(self.conn, self.plan())['tasks']
        self.assertEqual([i['text'] for i in tasks[2]['items'] if 'the same as' in i['text'] and i['level'] == 'warn'],
                         ['the same as task 2: the script does it there and skips this one. Drop one of them'])
        self.assertFalse(any('the same as' in i['text'] for i in tasks[1]['items']))
        text = changes.script(self.conn, self.plan())
        self.assertIn("\nsame 3 nas 'Unmount /mnt/b' 2\n", text)
        self.assertEqual(text.count("t_unmount") - SRC.count('t_unmount'), 0)
        self.assertEqual(sum(1 for line in text.splitlines() if line.startswith('run ') and '/mnt/b' in line), 1)
        self.assertIn('(the same as task 2: skipped)', text)
        check = subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True)
        self.assertEqual(check.returncode, 0, check.stderr)


if __name__ == '__main__':
    unittest.main()
