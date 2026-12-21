"""Bugs the KVM lab found: each script is run against stand-ins for the commands it calls."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_index import alerts, changes, deploy, graph, jobscript, payloads, reinstall, scriptkit, shares
from storageforge_index.remote import MountInfo, apply_mergerfs
from storageforge_index.scanner import ScanOptions, plan_mounts, skip_reason

from test_tasks import Fleet

KIT = r"""
APPLY=${APPLY:-1} CUR_DESTRUCTIVE=0 DESTRUCTIVE=0
ok() { echo "ok $*"; }; missing() { echo "missing $*"; }; conflict() { echo "conflict $*"; }; doing() { echo "doing $*"; }; later() { echo "later $*"; }
need() { :; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }
act() { if ((!APPLY)); then missing "would: $*"; return 1; fi; doing "$*"; }
pm() { echo "${STUB_PM:-apt-get}"; }; install_pkg() { echo "$2" >>"$STUB_DIR/installed"; }
"""


def functions(text, *names):
    return ''.join(re.search(rf'^{n}\(\) .*?^}}\n|^{n}\(\) .*\}}\n', text, re.M | re.S).group(0) for n in names)


class Scripted(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.bin = self.dir / 'bin'
        self.bin.mkdir()

    def stub(self, name, body):
        (self.bin / name).write_text(f'#!/bin/bash\n{body}\n')
        (self.bin / name).chmod(0o755)

    def run_bash(self, code, **env):
        return subprocess.run(['bash', '-c', 'set -euo pipefail\n' + KIT + code], capture_output=True, text=True, timeout=30,
                              env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'STUB_DIR': str(self.dir), **env})

    def log(self):
        p = self.dir / 'log'
        return p.read_text() if p.exists() else ''


class Convert(Scripted):
    GIB = 2**30

    def usage(self, *free):
        return ''.join(f'/dev/vd{i}, ID: {i}\n   Device size: {2 * self.GIB}\n   Device slack: 0\n   Unallocated: {f}\n' for i, f in enumerate(free))

    def btrfs(self, before, after=None):
        """before: device usage until a reclaim has run, then after."""
        (self.dir / 'before').write_text(before)
        (self.dir / 'after').write_text(after or before)
        self.stub('btrfs', r'''echo "$*" >>"$STUB_DIR/log"
case "$1 $2" in
  "filesystem df") echo 'Data, raid1c3: total=1G, used=1G'; echo 'Metadata, raid1c3: total=1G, used=1G' ;;
  "device usage") if grep -q dusage "$STUB_DIR/log"; then cat "$STUB_DIR/after"; else cat "$STUB_DIR/before"; fi ;;
  "balance status") echo 'No balance found' ;;
esac''')

    def convert(self, **env):
        body = functions(changes.CHANGE_BODY_3, 'btrfs_room', 'profile_devices', 't_btrfs_balance')
        return self.run_bash(body + 't_btrfs_balance /mnt/p raid1 raid1 || echo "rc=$?"\n', **env)

    def test_refuses_when_reclaiming_frees_too_little(self):
        self.btrfs(self.usage(1024, 1024, 1024))
        r = self.convert()
        self.assertIn('not converted', r.stdout)
        self.assertIn('rc=1', r.stdout)
        self.assertNotIn('dconvert', self.log())

    def test_reclaims_first_when_that_makes_room(self):
        self.btrfs(self.usage(1024, 1024, 1024), self.usage(self.GIB, self.GIB, 1024))
        r = self.convert()
        self.assertNotIn('not converted', r.stdout)
        log = self.log()
        self.assertLess(log.index('dusage'), log.index('dconvert=raid1'))

    def test_counts_only_devices_with_room(self):
        self.btrfs(self.usage(self.GIB, 1024, 1024))        # raid1 needs two
        self.assertIn('not converted', self.convert().stdout)

    def test_room_goes_straight_to_converting(self):
        self.btrfs(self.usage(self.GIB, self.GIB, self.GIB))
        self.convert()
        self.assertNotIn('dusage', self.log())
        self.assertIn('-dconvert=raid1 -mconvert=raid1 -- /mnt/p', self.log())

    def test_report_mode_changes_nothing(self):
        self.btrfs(self.usage(1024, 1024, 1024))
        r = self.convert(APPLY='0')
        self.assertIn('would: reclaim', r.stdout)
        self.assertNotIn('balance start', self.log())

    def test_an_old_btrfs_that_says_nothing_is_not_refused(self):
        self.btrfs('')
        self.convert()
        self.assertIn('dconvert', self.log())

    def test_the_ansible_step_refuses_with_the_same_count(self):
        self.assertIn(changes.BTRFS_ROOM_AWK, changes.CHANGE_BODY_3)
        step = changes._ansible_task({'type': 'btrfs-balance', 'title': 't', 'params': {'target': '/mnt/my pool', 'data': 'raid1', 'metadata': 'raid1'}}, None)
        cmd = step['ansible.builtin.shell']['cmd']
        self.btrfs(self.usage(1024, 1024, 1024))
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'STUB_DIR': str(self.dir)})
        self.assertEqual(r.returncode, 1)
        self.assertIn('not converted', r.stderr)
        self.assertNotIn('dconvert', self.log())
        self.btrfs(self.usage(self.GIB, self.GIB, self.GIB))
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'STUB_DIR': str(self.dir)})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('-dconvert=raid1 -mconvert=raid1 -- /mnt/my pool', self.log())


class ConvertCheck(unittest.TestCase):
    def test_unallocated_comes_from_the_scan(self):
        host = changes.Host.__new__(changes.Host)
        host.mounted = {'/mnt/p': {'source': '/dev/vdb'}}
        host.node = {'btrfs_fs': [{'name': 'p', 'members': ['vdb', 'vdc'], 'dev': 4 * 2**30, 'alloc': 4 * 2**30 - 1024, 'missing': 0}]}
        self.assertEqual(host.unallocated('/mnt/p'), 1024)
        host.mounted = {}
        self.assertIsNone(host.unallocated('/mnt/p'))


class ShareScript(Fleet):
    def test_a_share_script_defines_the_module_install(self):
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFS', 'path': '/mnt/pool/photos',
                                                       'rules': [{'clients': 'pc', 'options': 'rw'}]}, None, 'test')
        text = shares.script(self.conn, 'nas')
        self.assertEqual(text.count('cifs_kernel() {'), 1)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True).returncode, 0)

    def share(self):
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFS', 'path': '/mnt/pool/photos',
                                                       'rules': [{'clients': 'pc', 'options': 'rw'}]}, None, 'test')

    def test_a_scan_finding_a_share_is_no_change_to_the_design(self):
        """Once a scan finds a deployed share the topology marks it fromScan, and any later save stores that. It asked for
        the same deploy again, and made a dry run stale."""
        self.share()
        deployed = shares.design_hash(self.conn, 'nas')
        bp = graph.stored_blueprint(self.conn, 'nas')
        bp['exports'] = payloads.merge_shares([{'protocol': 'NFSv4.2', 'path': '/mnt/pool/photos', 'fromScan': True}], bp['exports'])
        self.assertTrue(bp['exports'][0]['fromScan'])
        graph.store_blueprint(self.conn, bp)
        self.assertEqual(shares.design_hash(self.conn, 'nas'), deployed)
        bp['exports'][0]['rules'][0]['options'] = 'ro'     # a real edit still counts
        graph.store_blueprint(self.conn, bp)
        self.assertNotEqual(shares.design_hash(self.conn, 'nas'), deployed)

    def test_a_deployed_design_is_in_sync_until_it_changes(self):
        self.assertFalse(shares.in_sync(self.conn, 'nas'))
        self.share()
        self.assertFalse(shares.in_sync(self.conn, 'nas'))
        deploy.mark_deployed(self.conn, 'nas', 'shares', 'nas', shares.design_hash(self.conn, 'nas'), {'clients': []}, 'test')
        self.assertTrue(shares.in_sync(self.conn, 'nas'))
        shares.save_export(self.db, self.conn, 'nas', {'protocol': 'NFS', 'path': '/mnt/backup',
                                                       'rules': [{'clients': 'pc', 'options': 'rw'}]}, None, 'test')
        self.assertFalse(shares.in_sync(self.conn, 'nas'))

    def test_the_deploy_tab_lists_designed_shares_without_the_topology(self):
        self.assertEqual(shares.designed_hosts(self.conn), [])
        self.share()
        self.assertEqual(shares.designed_hosts(self.conn), ['nas'])


class DiskAlerts(Fleet):
    def test_btrfs_raid_is_as_full_as_df_says(self):
        """df: 850 used, 8 available, 99%. Against the raw total of 1000 that reads 85%."""
        gib = 2**30
        self.conn.execute('UPDATE mounts SET used_bytes = :u, total_bytes = :t WHERE mount_point = :m', {'u': 850 * gib, 't': 1000 * gib, 'm': '/mnt/backup'})
        df = f'Filesystem 1-blocks Used Available Capacity Mounted on\n/dev/vdb {1000 * gib} {850 * gib} {8 * gib} 99% /mnt/backup\n'
        self.conn.execute("UPDATE hosts SET inventory_json = :i WHERE hostname = 'nas'", {'i': json.dumps({'df': df})})
        now = alerts.scan_problems(self.conn)
        self.assertIn('99%', now['disk-crit:nas:/mnt/backup'][2])
        self.assertIn('8.0 GiB free', now['disk-crit:nas:/mnt/backup'][3])


class ZfsSet(Scripted):
    def test_set_passes_no_double_dash(self):
        """Before OpenZFS 2.2, zfs set takes -- for the dataset: cannot open '--'."""
        self.stub('zfs', r'''echo "$*" >>"$STUB_DIR/log"
if [ "$1" = set ]; then [ "$3" != -- ] || { echo "cannot open '--'" >&2; exit 1; }; fi
if [ "$1" = list ]; then exit 0; fi
if [ "$1" = get ]; then echo old; fi''')
        body = functions(changes.CHANGE_BODY_3, 't_zfs_dataset')
        r = self.run_bash('zfs_exists() { return 0; }\n' + body + 't_zfs_dataset tank/a "" compression=zstd\n')
        self.assertNotIn('conflict', r.stdout, r.stderr)
        self.assertIn('set compression=zstd tank/a', self.log())
        r = self.run_bash('zfs_exists() { return 0; }\n' + body + 't_zfs_dataset -x "" compression=zstd || echo "rc=$?"\n')
        self.assertIn('not a dataset name', r.stdout)


class SmbKernel(Scripted):
    def run_it(self, **env):
        return self.run_bash(functions(scriptkit.CIFS_KERNEL, 'cifs_kernel') + 'cifs_kernel || echo "rc=$?"\n', **env)

    def modprobe(self):
        self.stub('modprobe', 'name=$2; [ -e "$STUB_DIR/installed" ] && exit 0; [ "$name" = cifs ]')
        self.stub('uname', 'echo 6.8.0-cloud')

    def test_a_kernel_with_both_needs_nothing(self):
        self.stub('modprobe', 'exit 0')
        r = self.run_it()
        self.assertIn('ok kernel has', r.stdout)
        self.assertFalse((self.dir / 'installed').exists())

    def test_installs_the_package_for_the_running_kernel(self):
        self.modprobe()
        for pm, pkg in (('apt-get', 'linux-modules-extra-6.8.0-cloud'), ('dnf', 'kernel-modules-6.8.0-cloud'), ('zypper', 'kernel-default-optional')):
            (self.dir / 'installed').unlink(missing_ok=True)
            r = self.run_it(STUB_PM=pm)
            self.assertIn('ok kernel has', r.stdout)
            self.assertEqual((self.dir / 'installed').read_text().strip(), pkg)

    def test_report_mode_installs_nothing(self):
        self.modprobe()
        r = self.run_it(APPLY='0')
        self.assertIn('would install linux-modules-extra', r.stdout)
        self.assertFalse((self.dir / 'installed').exists())

    def test_stops_when_the_package_does_not_help(self):
        self.stub('modprobe', 'exit 1')
        self.stub('uname', 'echo 6.8.0-cloud')
        r = self.run_it(STUB_PM='dnf')
        self.assertEqual((self.dir / 'installed').read_text().split(), ['kernel-modules-6.8.0-cloud', 'kernel-modules-extra-6.8.0-cloud'])
        self.assertIn('still has no cifs', r.stdout)
        self.assertIn('rc=1', r.stdout)

    def test_client_mount_asks_for_it(self):
        self.assertIn('cifs-utils || return 0\n    cifs_kernel || return 0\n', shares.SHARES_BODY_3)

    def reinstall_script(self, fstypes):
        return reinstall.script({'host': 'nas', 'config_id': 1, 'captured_at': 0, 'body': {'fstypes': fstypes, 'mounts': []}})

    def test_reinstalling_a_host_with_smb_mounts_gets_the_modules(self):
        text = self.reinstall_script(['cifs', 'smb3'])
        self.assertIn('cifs_kernel() {', text)
        tools = text[text.index('section "Tools"'):]
        self.assertEqual(tools.count('\n  cifs_kernel\n'), 1)
        self.assertLess(tools.index('need_cmd mount.cifs'), tools.index('\n  cifs_kernel\n'))
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True).returncode, 0)

    def test_reinstalling_a_host_without_them_asks_for_nothing(self):
        self.assertNotIn('\n  cifs_kernel\n', self.reinstall_script(['ext4']))


class SelinuxParents(Scripted):
    def ls(self):
        # /srv/btrfs has no label until restorecon or chcon gives it one
        self.stub('ls', r'''p=${@: -1}
if [ "$p" = /srv/btrfs ] && [ ! -e "$STUB_DIR/labelled" ]; then echo "system_u:object_r:unlabeled_t:s0 $p"; else echo "system_u:object_r:var_t:s0 $p"; fi''')

    def run_it(self, **env):
        return self.run_bash(functions(shares.SHARES_BODY_3, 'selinux_parents') + 'selinux_parents /srv/btrfs/home\n', **env)

    def test_restorecon_labels_only_the_folder_above(self):
        self.ls()
        self.stub('restorecon', 'echo "restorecon $*" >>"$STUB_DIR/log"; touch "$STUB_DIR/labelled"')
        self.stub('chcon', 'echo "chcon $*" >>"$STUB_DIR/log"')
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.log(), 'restorecon /srv/btrfs\n')       # not -R: what is below it isn't ours

    def test_a_subvolume_root_shows_no_label_as_a_question_mark(self):
        self.stub('ls', r'''p=${@: -1}
if [ "$p" = /srv/btrfs ] && [ ! -e "$STUB_DIR/labelled" ]; then echo "    ? $p"; else echo "system_u:object_r:var_t:s0 $p"; fi''')
        self.stub('restorecon', 'echo "restorecon $*" >>"$STUB_DIR/log"; touch "$STUB_DIR/labelled"')
        self.assertEqual(self.run_it().returncode, 0)
        self.assertEqual(self.log(), 'restorecon /srv/btrfs\n')

    def test_chcon_when_policy_leaves_it_unlabelled(self):
        self.ls()
        self.stub('restorecon', 'exit 0')
        self.stub('chcon', 'echo "chcon $*" >>"$STUB_DIR/log"; touch "$STUB_DIR/labelled"')
        self.run_it()
        self.assertEqual(self.log(), 'chcon -t samba_share_t /srv/btrfs\n')

    def test_report_mode_only_says_so(self):
        self.ls()
        self.stub('restorecon', 'echo "restorecon $*" >>"$STUB_DIR/log"')
        self.assertIn('missing SELinux would block Samba from walking through /srv/btrfs', self.run_it(APPLY='0').stdout)
        self.assertEqual(self.log(), '')

    def test_labelled_parents_are_left_alone(self):
        self.ls()
        (self.dir / 'labelled').touch()
        self.stub('restorecon', 'echo "restorecon $*" >>"$STUB_DIR/log"')
        self.assertEqual(self.run_it().returncode, 0)
        self.assertEqual(self.log(), '')

    def test_runs_even_when_the_share_itself_is_labelled(self):
        self.assertLess(shares.SHARES_BODY_3.index('selinux_parents "${E_PATH[$i]}"'), shares.SHARES_BODY_3.index('is samba_share_t"'))


class VerifyOutput(Scripted):
    """verify_job with rsync standing in: what counts as a differing file."""

    def verify(self, rsync):
        self.stub('rsync', rsync)
        code = functions(jobscript.JOB_SCRIPT, 'verify_job')
        return self.run_bash(r'''set +e
LOCKS=$STUB_DIR ID=j METHOD=copy SRC=/s DST=/d FLAGS= TRANSPORT=rsync
load() { :; }; dst_guard() { :; }; volume_lock() { :; }; resolve_route() { :; }; die() { echo "die $*"; exit 9; }
report() { echo "report $1 $2"; }
rsync_cmd() { RS=(rsync); }
''' + code + 'verify_job j; echo "rc=$?"\n')

    WARNING = 'echo "** WARNING: connection is not using a post-quantum key exchange algorithm." >&2; '

    def test_ssh_warnings_are_not_files(self):
        r = self.verify(self.WARNING + 'exit 0')
        self.assertIn('report 0 every file matches', r.stdout)

    def test_only_real_differences_count(self):
        r = self.verify(self.WARNING + "echo '>fcsT...... a.txt'; echo '.d..t...... dir/'; exit 0")
        self.assertIn('report 1 1 file(s) differ', r.stdout)
        self.assertIn('a.txt', r.stdout)

    def test_rsync_failing_is_never_a_match(self):
        r = self.verify(self.WARNING + "echo 'ssh: connect to host x port 22: Connection refused' >&2; exit 255")
        self.assertIn('report 1 could not compare with the source (rsync exit 255)', r.stdout)
        self.assertIn('Connection refused', r.stdout)
        self.assertNotIn('every file matches', r.stdout)


class ContainerLayers(unittest.TestCase):
    def test_podman_overlay_folder_is_skipped_not_failed(self):
        for target in ('/var/lib/containers/storage/overlay', '/home/a/.local/share/containers/storage/overlay'):
            self.assertIn('image layers', skip_reason(MountInfo(target, '/dev/vda1[x]', 'xfs'), ScanOptions()))
        self.assertIsNone(skip_reason(MountInfo('/srv/overlay', '/dev/vdb', 'xfs'), ScanOptions()))
        plans = plan_mounts([MountInfo('/', '/dev/vda1', 'xfs', majmin='8:1'),
                             MountInfo('/var/lib/containers/storage/overlay', '/dev/vda1[/var/lib/containers/storage/overlay]', 'xfs', majmin='8:1',
                                       fsroot='/var/lib/containers/storage/overlay')], ScanOptions())
        self.assertEqual({p.info.target: p.action for p in plans}, {'/': 'scan', '/var/lib/containers/storage/overlay': 'skip'})


class Mergerfs(unittest.TestCase):
    def test_source_is_the_branches_not_the_kernels_1_2(self):
        m = [MountInfo('/mnt/pool', '1:2', 'fuse.mergerfs'), MountInfo('/mnt/two', '1:2', 'fuse.mergerfs'), MountInfo('/mnt/my pool', '1:2', 'fuse.mergerfs'),
             MountInfo('/mnt/none', '1:2', 'fuse.mergerfs'), MountInfo('/mnt/pool2', '/dev/vdb', 'ext4')]
        apply_mergerfs(m, 'mergerfs -o cache.files=off /mnt/a:/mnt/b /mnt/two\n/mnt/disk1:/mnt/disk2 /mnt/pool\n/mnt/x /mnt/my\\040pool\n/mnt/old /mnt/two\n/mnt/z /mnt/pool2\n')
        self.assertEqual([x.source for x in m], ['/mnt/disk1:/mnt/disk2', '/mnt/a:/mnt/b', '/mnt/x', '1:2', '/dev/vdb'])


if __name__ == '__main__':
    unittest.main()


class FstabVerify(Scripted):
    """A share's first deploy on cachyos-x8664 (2026-11-10) failed: findmnt --verify already failed there over an unplugged USB
    disk's line, before the share's line went in, and the second run passed because a line already there skipped the check."""
    BAD = '0 parse errors, 1 error, 0 warnings\n/mnt/UsbSSD\n   [E] unreachable on boot required source: UUID=4419\n'

    def run_it(self, added_error=False):
        fstab = self.dir / 'fstab'
        fstab.write_text('UUID=4419 /mnt/UsbSSD ext4 defaults 0 0\n')
        # the old line always fails; the new one too when asked, for as long as it is in the file
        extra = f'grep -q sfnew "{fstab}" && printf "/mnt/new\\\\n   [E] unreachable on boot required target\\\\n"\n' if added_error else ''
        self.stub('findmnt', f"printf '%s' {shlex.quote(self.BAD)}\n" + extra + 'exit 1')
        code = (scriptkit.FSTAB_ERRORS + functions(shares.SHARES_BODY_3, 'fstab_before', 'fstab_after')).replace('/etc/fstab', str(fstab))
        r = self.run_bash(code + f'durable() {{ :; }}; info() {{ echo "  $*"; }}\nfstab_before; echo "srv:/x /mnt/new nfs nofail 0 0 # sfnew" >>{fstab}\n'
                                 'if fstab_after "the line for /mnt/new"; then echo KEPT; else echo PUT-BACK; fi\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout, fstab.read_text()

    def test_an_error_that_was_there_before_does_not_block_the_share(self):
        out, fstab = self.run_it()
        self.assertIn('KEPT', out)
        self.assertIn('already complained about other lines', out)
        self.assertIn('/mnt/UsbSSD: [E] unreachable on boot required source', out)
        self.assertIn('sfnew', fstab)

    def test_a_new_error_puts_fstab_back_and_says_why(self):
        out, fstab = self.run_it(added_error=True)
        self.assertIn('PUT-BACK', out)
        self.assertIn('/mnt/new: [E] unreachable on boot required target', out)
        self.assertNotIn('/mnt/UsbSSD: [E]', out.split('put back')[1])      # only what the edit brought
        self.assertNotIn('sfnew', fstab)

    def test_every_fstab_edit_uses_it(self):
        # new options, an updated source (6d15831) and a new line: each edit is checked after it is made
        edits = len(re.findall(r'backup "\$fstab"; fstab_before\b', shares.SHARES_BODY_3))
        self.assertEqual(edits, 3)
        self.assertEqual(shares.SHARES_BODY_3.count('fstab_after "'), edits)
        self.assertNotIn('findmnt --verify --tab-file /etc/fstab >/dev/null', shares.SHARES_BODY_3)


class TakeOver(Scripted):
    """Edit on a share the scan found takes it over (bug report 2026-11-10): its line in the host's own exports, or its
    [section] in smb.conf, is commented out, and StorageForge's file serves it."""

    def setUp(self):
        super().setUp()
        self.etc = self.dir / 'etc'
        (self.etc / 'exports.d').mkdir(parents=True)
        (self.etc / 'samba').mkdir()
        (self.etc / 'exports').write_text('# comment /mnt/storage\n/mnt/storage 10.42.0.0/24(rw,sync) \\\n   10.0.0.5(ro)\n'
                                          '"/srv/my share" *(ro)\n/mnt/storage/sub *(rw)\n')
        (self.etc / 'exports.d' / 'other.exports').write_text('/mnt/storage/ host(rw)\n')
        (self.etc / 'exports.d' / 'storageforge.exports').write_text('"/mnt/storage" x(rw)\n')
        (self.etc / 'samba' / 'smb.conf').write_text('[global]\n workgroup = W\n[Media]\n path = /m\n\n[keep]\n path = /k\n')

    def run_it(self, calls, apply='1'):
        code = functions(shares.SHARES_BODY_3, 'backup', 'take_file', 'take_nfs', 'take_smb').replace('/etc/', f'{self.etc}/')
        r = self.run_bash('set -f; STAMP=1; TOOK_NFS=0 TOOK_SMB=0; durable() { :; }\n' + code + calls + '\necho "took $TOOK_NFS$TOOK_SMB"\n', APPLY=apply)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_report_changes_nothing(self):
        before = (self.etc / 'exports').read_text()
        out = self.run_it('take_nfs /mnt/storage', apply='0')
        self.assertIn('missing would comment out in', out)
        self.assertEqual((self.etc / 'exports').read_text(), before)

    def test_nfs_lines_go_with_their_continuation_and_quoted_paths(self):
        out = self.run_it('take_nfs /mnt/storage; take_nfs "/srv/my share"')
        self.assertIn('took 10', out)
        self.assertEqual((self.etc / 'exports').read_text(),
                         '# comment /mnt/storage\n# taken over by StorageForge 1: /mnt/storage 10.42.0.0/24(rw,sync) \\\n'
                         '# taken over by StorageForge 1:    10.0.0.5(ro)\n# taken over by StorageForge 1: "/srv/my share" *(ro)\n/mnt/storage/sub *(rw)\n')
        self.assertEqual((self.etc / 'exports.d' / 'other.exports').read_text(), '# taken over by StorageForge 1: /mnt/storage/ host(rw)\n')
        self.assertEqual((self.etc / 'exports.d' / 'storageforge.exports').read_text(), '"/mnt/storage" x(rw)\n')    # its own file: never
        self.assertIn('/mnt/storage 10.42.0.0/24', (self.etc / 'exports.storageforge-1').read_text())    # the first backup of the run stays
        self.assertIn('"/srv/my share" *(ro)\n', (self.etc / 'exports.storageforge-1').read_text())
        self.assertIn('not in the host\'s own exports any more', self.run_it('take_nfs /mnt/storage'))     # a rerun: nothing left

    def test_an_smb_section_and_a_copy_in_a_file_it_does_not_edit(self):
        (self.etc / 'samba' / 'extra.conf').write_text('[media]\n path = /x\n')
        out = self.run_it('take_smb media')
        self.assertIn('took 01', out)
        self.assertEqual((self.etc / 'samba' / 'smb.conf').read_text(), '[global]\n workgroup = W\n# taken over by StorageForge 1: [Media]\n'
                         '# taken over by StorageForge 1:  path = /m\n# taken over by StorageForge 1: \n[keep]\n path = /k\n')
        self.assertIn('conflict [media] is also in', out)
        self.assertEqual((self.etc / 'samba' / 'extra.conf').read_text(), '[media]\n path = /x\n')

    def test_the_server_runs_it_first_and_reloads_after(self):
        body = shares.SHARES_BODY_3
        self.assertIn('then\n    remove_old; take_over; server_nfs; server_smb', body)     # the drivers' server_<k> follow (netshares.py)
        self.assertIn('|| ((TOOK_NFS)); then ((APPLY)) && reexport; fi', body)
        self.assertIn('local changed=$TOOK_SMB;', body)


class FstabVerifyPlan(Scripted):
    """The same fault in change plans (cachyos-x8664, 2026-11-26): an Unmount step's commented-out line was put back because
    findmnt --verify already failed over the unplugged USB disk's line. And a rejected edit put back the run's first backup,
    which would undo an earlier edit of the same run that had passed."""
    BAD = FstabVerify.BAD

    def run_it(self, second_adds_error=False):
        fstab = self.dir / 'fstab'
        fstab.write_text('UUID=4419 /mnt/UsbSSD ext4 defaults 0 0\nsrv:/a /mnt/a nfs4 nofail 0 0\nsrv:/b /mnt/b nfs4 nofail 0 0\n')
        extra = f'grep -q sfbad "{fstab}" && printf "/mnt/c\\\\n   [E] unreachable on boot required target\\\\n"\n'
        self.stub('findmnt', f"printf '%s' {shlex.quote(self.BAD)}\n" + extra + 'exit 1')
        code = (scriptkit.FSTAB_ERRORS + functions(changes.CHANGE_BODY_3, 'fstab_backup', 'fstab_verify')).replace('/etc/fstab', str(fstab))
        second = f'echo "srv:/c /mnt/c nfs4 nofail 0 0 # sfbad" >>{fstab}' if second_adds_error else f'sed -i "s|^srv:/b|# off srv:/b|" {fstab}'
        r = self.run_bash(code + 'STAMP=t; reload_systemd() { :; }; info() { echo "  $*"; }; conflict() { echo "CONFLICT $*"; }\n'
                                 f'fstab_backup; sed -i "s|^srv:/a|# off srv:/a|" {fstab}; fstab_verify && echo FIRST-KEPT\n'
                                 f'fstab_backup; {second}; if fstab_verify; then echo SECOND-KEPT; else echo SECOND-PUT-BACK; fi\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout, fstab.read_text()

    def test_commenting_out_a_line_passes_despite_an_old_error_elsewhere(self):
        out, fstab = self.run_it()
        self.assertIn('FIRST-KEPT', out)
        self.assertIn('SECOND-KEPT', out)
        self.assertIn('already complained about other lines', out)
        self.assertIn('# off srv:/a', fstab)
        self.assertIn('# off srv:/b', fstab)

    def test_a_rejected_edit_puts_back_only_itself_and_says_why(self):
        out, fstab = self.run_it(second_adds_error=True)
        self.assertIn('FIRST-KEPT', out)
        self.assertIn('SECOND-PUT-BACK', out)
        self.assertIn('/mnt/c: [E] unreachable on boot required target', out)
        self.assertNotIn('sfbad', fstab)
        self.assertIn('# off srv:/a', fstab, 'the first edit of the run, which passed, is kept')

    def test_the_plan_script_no_longer_judges_the_whole_file(self):
        self.assertNotIn('findmnt --verify --tab-file /etc/fstab >/dev/null', changes.CHANGE_BODY_3)
