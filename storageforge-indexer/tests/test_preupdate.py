"""Pre-update snapshots (preupdate.py, issue #22): a snapshot of a host's root before its packages change, on any root filesystem.

What must hold: the scan's root filesystem picks the backend (ZFS dataset, snapper or plain btrfs, thin or classic LVM, a file-level copy
for ext4 and xfs, which is said to be not atomic), and nothing is offered where it cannot work (a container's volume, an appliance, an
image-based system); every policy value is checked before it goes into a root-owned file; the deploy is a dry run or an apply of kind
preupdate like any other, and its apply takes deploy.destructive since retention removes snapshots; the host's records become rows, and
the Health line and the alerts come from them; restore steps exist for every backend and never run; and the host tool, run here under bash
with stand-in zfs, zpool and findmnt, takes one snapshot per update, skips (or stops the update, when told to) when there is no room,
refuses a root that changed, and removes only what retention says.
"""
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
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import alerts, backup, deploy, permissions, preupdate, remote, server, users

PW = 'correct horse battery staple 22'
LVS_THIN = json.dumps({'report': [{'lv': [{'vg_name': 'pve', 'lv_name': 'root', 'segtype': 'thin', 'lv_size': '21474836480'},
                                          {'vg_name': 'pve', 'lv_name': 'data', 'segtype': 'thin-pool', 'lv_size': '1'}]}]})
LVS_THICK = json.dumps({'report': [{'lv': [{'vg_name': 'my-vg', 'lv_name': 'root', 'segtype': 'linear', 'lv_size': '1000'}]}]})


def inv(fstype, source, *, options='', packages='pm apt-get', snapshots=None, lvs='', mode='normal', extra=()):
    mounts = [{'target': '/', 'source': source, 'fstype': fstype, 'options': options}, *extra]
    return {'mounts': mounts, 'packages': packages, 'snapshots': snapshots or {}, 'lvs': lvs, 'pkglist': {'mode': mode}}
# seconds a run gets where a test hangs one step: enough for a loaded CI machine to reach that step first, far less than the hang (30 s)
SLOW = 10


class Detect(unittest.TestCase):
    def test_zfs_root_is_a_snapshot_of_its_dataset(self):
        d = preupdate.detect(inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'))
        self.assertEqual((d['backend'], d['dataset'], d['pool'], d['atomic']), ('zfs', 'rpool/ROOT/pve-1', 'rpool', True))

    def test_a_containers_volume_is_refused(self):
        d = preupdate.detect(inv('zfs', 'rpool/data/subvol-101-disk-0'))
        self.assertIsNone(d['backend'])
        self.assertIn('container', d['why'])

    def test_a_container_is_refused_on_any_storage(self):
        """F8 of #34: an LXC on LVM-thin or a directory is not offered lvm or a copy."""
        for i in (inv('ext4', '/dev/mapper/pve-vm--101--disk--0', packages='pm apt-get\ncontainer lxc', lvs=LVS_THIN),
                  inv('ext4', '/var/lib/vz/images/101/rootfs', packages='pm apt-get\ncontainer lxc'),
                  inv('btrfs', '/dev/sda1[/@]', packages='pm pacman\ncontainer systemd-nspawn')):
            d = preupdate.detect(i)
            self.assertIsNone(d['backend'], i)
            self.assertIn('container', d['why'])
        self.assertIn('container $c', remote.INVENTORY_SCRIPT)
        self.assertIn('systemd-detect-virt -c', remote.INVENTORY_SCRIPT)

    def test_btrfs_uses_snapper_when_root_has_a_config_and_plain_snapshots_otherwise(self):
        snaps = {'snapper': ['root'], 'snapper_paths': {'root': '/'}}
        d = preupdate.detect(inv('btrfs', '/dev/nvme0n1p2[/@]', packages='pm pacman', snapshots=snaps))
        self.assertEqual((d['backend'], d['snapper_config'], d['subvol']), ('snapper', 'root', '/@'))
        d = preupdate.detect(inv('btrfs', '/dev/nvme0n1p2', options='rw,subvol=/@root', packages='pm pacman'))
        self.assertEqual((d['backend'], d['subvol'], d['device']), ('btrfs', '/@root', '/dev/nvme0n1p2'))

    def test_sizes_with_decimals_are_read_and_unreadable_ones_are_none(self):
        self.assertEqual([preupdate._bytes(v) for v in ('21474836480', '21474836480.00', ' 1024,00 ', '512B', '', None, '-1', 'unknown')],
                         [21474836480, 21474836480, 1024, 512, None, None, None, None])
        lvs = json.dumps({'report': [{'lv': [{'vg_name': 'pve', 'lv_name': 'root', 'segtype': 'linear', 'lv_size': '21474836480.00'}]}]})
        self.assertEqual(preupdate.detect(inv('ext4', '/dev/pve/root', lvs=lvs))['lv_size'], 21474836480)

    def test_lvm_thin_and_classic(self):
        d = preupdate.detect(inv('ext4', '/dev/mapper/pve-root', lvs=LVS_THIN))
        self.assertEqual((d['backend'], d['vg'], d['lv'], d['thin'], d['notes']), ('lvm', 'pve', 'root', True, []))
        d = preupdate.detect(inv('xfs', '/dev/mapper/my--vg-root', lvs=LVS_THICK))
        self.assertEqual((d['backend'], d['vg'], d['lv'], d['thin']), ('lvm', 'my-vg', 'root', False))
        self.assertIn('not thin', d['notes'][0])

    def test_plain_ext4_on_md_is_a_copy_that_is_not_atomic(self):
        d = preupdate.detect(inv('ext4', '/dev/md2', extra=[{'target': '/boot/efi', 'source': '/dev/sda1', 'fstype': 'vfat'}]))
        self.assertEqual((d['backend'], d['atomic'], d['esp']), ('rsync', False, '/boot/efi'))
        self.assertIn('not atomic', d['notes'][0])

    def test_nothing_where_it_cannot_work(self):
        for i, word in ((inv('ext4', '/dev/sda1', packages='platform truenas 24.10'), 'truenas'),
                        (inv('btrfs', '/dev/sda1', mode='image'), 'image'),
                        (inv('overlay', 'overlay'), 'overlay'),
                        ({'mounts': []}, 'no root')):
            d = preupdate.detect(i)
            self.assertIsNone(d['backend'])
            self.assertIn(word, d['why'])


class Policy(unittest.TestCase):
    def test_defaults_and_checks(self):
        p = preupdate.clean_policy({})
        self.assertEqual((p['backend'], p['keep_last'], p['hooks'], p['block']), ('auto', 3, ['apt', 'pacman', 'updater'], False))
        for bad in ({'backend': 'tar'}, {'keep_last': 0}, {'min_free_pct': 95}, {'hooks': ['dnf']}, {'copy_dest': 'relative'},
                    {'copy_dest': '/mnt/x;rm -rf /'}, {'copy_dest': '/'}, {'copy_dest': '/etc/x'}, {'copy_dest': '/mnt/../etc'},
                    {'quiesce': ['postgresql']}, {'quiesce': ['a.service; id']}, {'sudo_user': 'root'}, {'sudo_user': 'bad user'},
                    {'excludes': ['$(id)']}):
            with self.assertRaises(ValueError, msg=bad):
                preupdate.clean_policy(bad)
        for bad in ({'deadline_min': 0}, {'deadline_min': 601}, {'deadline_min': 'soon'}):
            with self.assertRaises(ValueError, msg=bad):
                preupdate.clean_policy(bad)
        self.assertEqual((p['deadline_min'], p['replace_hooks']), (30, False))
        ok = preupdate.clean_policy({'copy_dest': '/mnt/backup/sys/', 'quiesce': ['postgresql@16-main.service'], 'excludes': ['/srv/media', '/srv/media'],
                                     'sudo_user': 'storageforge', 'hooks': ['updater', 'apt']})
        self.assertEqual((ok['copy_dest'], ok['excludes'], ok['hooks']), ('/mnt/backup/sys', ['/srv/media'], ['apt', 'updater']))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def host(self, name, inventory):
        self.conn.execute('INSERT INTO hosts (hostname, ssh_host, inventory_json) VALUES (:n, :n, :i)', {'n': name, 'i': json.dumps(inventory)})


class Plans(Base):
    def test_a_zfs_host_gets_the_tool_the_config_and_the_apt_hook(self):
        self.host('pmx', inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'))
        p = preupdate.plan(self.conn, 'pmx')
        self.assertEqual((p['backend'], p['hooks'], p['problems']), ('zfs', ['apt', 'updater'], []))
        conf = preupdate.conf_text(p)
        self.assertIn("SF_ZFS_DATASET=rpool/ROOT/pve-1", conf)
        items = preupdate.deploy_items(self.conn, 'pmx', 'report')
        self.assertEqual((items[0]['kind'], items[0]['args'], items[0]['host']), ('preupdate', [], 'pmx'))
        s = items[0]['script']
        for path in (preupdate.TOOL_PATH, preupdate.CONF_PATH, preupdate.APT_HOOK):
            self.assertIn(path, s)
        self.assertNotIn(f'put {preupdate.PACMAN_PRE}', s)
        self.assertIn(f'gone {preupdate.SUDOERS}', s, 'no account named: no sudoers line')
        self.assertEqual(preupdate.deploy_items(self.conn, 'pmx', 'apply', {'run': True})[0]['args'], ['--apply', '--run'])
        self.assertEqual(preupdate.deploy_items(self.conn, 'pmx', 'report', {'remove': True})[0]['args'], ['--report', '--remove'])
        for bad in ({'run': True}, {'verify': True}):
            with self.assertRaises(ValueError):
                preupdate.deploy_items(self.conn, 'pmx', 'report', bad)
        with self.assertRaises(ValueError):
            preupdate.deploy_items(self.conn, 'pmx', 'apply', {'run': True, 'verify': True})

    def test_the_digest_follows_the_policy(self):
        self.host('pmx', inv('zfs', 'rpool/ROOT/pve-1'))
        before = preupdate.digest(self.conn, 'pmx')
        self.assertEqual(before, preupdate.digest(self.conn, 'pmx'))
        preupdate.save_policy(self.conn, 'pmx', {'keep_last': 5}, 'admin')
        self.assertNotEqual(before, preupdate.digest(self.conn, 'pmx'))

    def test_a_copy_needs_somewhere_to_go_and_its_values_are_quoted(self):
        self.host('pve101', inv('ext4', '/dev/md2'))
        p = preupdate.plan(self.conn, 'pve101')
        self.assertIn('copy_dest', p['problems'][0])
        s = preupdate.deploy_items(self.conn, 'pve101', 'apply')[0]['script']
        self.assertIn('exit 1', s)
        self.assertNotIn(preupdate.TOOL_PATH + ' 0755', s, 'nothing is written while a problem stands')
        preupdate.save_policy(self.conn, 'pve101', {'copy_dest': '/mnt/backup', 'excludes': ['/srv/big_dir'], 'quiesce': ['pveproxy.service'],
                                                    'sudo_user': 'storageforge'}, 'admin')
        p = preupdate.plan(self.conn, 'pve101')
        self.assertEqual(p['problems'], [])
        conf = preupdate.conf_text(p)
        self.assertIn('SF_COPY_DEST=/mnt/backup', conf)
        self.assertIn("SF_QUIESCE=(pveproxy.service)", conf)
        self.assertIn('/var/lib/vz/images', conf.split('SF_SKIP_DIRS=(')[1].split(')')[0], 'guest storage is never in a copy')
        self.assertIn('SF_EXCLUDES=(/srv/big_dir)', conf)
        s = preupdate.script(p)
        self.assertIn('storageforge ALL=(root) NOPASSWD: /usr/local/sbin/sf-preupdate pre storageforge --release *', __import__('base64').b64decode(
            re.search(r"printf '%s' (\S+) \| base64 -d >\"\$t\"", s).group(1)).decode())
        self.assertIn('not atomic', s)

    def test_the_conf_and_hooks_are_valid_shell_and_the_tool_parses(self):
        if not shutil.which('bash'):
            self.skipTest('needs bash')
        self.host('arch', inv('btrfs', '/dev/nvme0n1p2[/@]', packages='pm pacman', snapshots={'snapper_paths': {'root': '/'}}))
        p = preupdate.plan(self.conn, 'arch')
        for text in (preupdate.TOOL, preupdate.conf_text(p), preupdate.script(p), preupdate.script(p, remove=True)):
            got = subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True)
            self.assertEqual(got.returncode, 0, got.stderr)
        hook = preupdate._pacman_hook('PreTransaction', True)
        self.assertIn('NeedsTargets', hook)
        self.assertIn('AbortOnFail', hook)
        self.assertNotIn('AbortOnFail', preupdate._pacman_hook('PreTransaction', False))
        self.assertIn('DPkg::Pre-Invoke', preupdate.APT_TEXT)

    def test_a_hand_made_hook_is_warned_about_and_replaced_only_when_asked(self):
        self.host('pmx', inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'))
        lab = '/etc/apt/apt.conf.d/05pre-update-snapshot'
        preupdate.ingest(self.conn, 'pmx', f'OTHER {lab}\nOTHER /etc/x;rm -rf /\nHAVE {preupdate.TOOL_PATH}')
        p = preupdate.plan(self.conn, 'pmx')
        self.assertEqual((p['others'], p['problems']), ([lab], []))
        self.assertIn('both would run', p['warnings'][0])
        self.assertIn('Replace the other pre-update hooks', p['warnings'][0])
        s = preupdate.script(p)
        self.assertIn('REPLACE=0 ', s)
        self.assertIn('\nother_hooks\n', s)
        before = preupdate.digest(self.conn, 'pmx')
        preupdate.save_policy(self.conn, 'pmx', {'replace_hooks': True}, 'admin')
        p = preupdate.plan(self.conn, 'pmx')
        self.assertIn(lab + '.disabled', p['warnings'][0])
        self.assertIn('REPLACE=1 ', preupdate.script(p))
        self.assertNotEqual(before, preupdate.digest(self.conn, 'pmx'), 'a dry run of the other choice is stale')
        self.assertIn(f'PLANNED=({lab})', preupdate.script(p), 'the deploy disables only what the plan showed')
        shown = preupdate.digest(self.conn, 'pmx')
        preupdate.ingest(self.conn, 'pmx', f'OTHER {lab}\nOTHER /etc/pacman.d/hooks/05-timeshift.hook\nHAVE {preupdate.TOOL_PATH}')
        self.assertNotEqual(shown, preupdate.digest(self.conn, 'pmx'), 'F7 of #34: a hook the dry run did not show makes it stale')
        preupdate.ingest(self.conn, 'pmx', f'OTHER {lab}\nHAVE {preupdate.TOOL_PATH}')
        self.assertIn('restore_hooks', preupdate.script(p, remove=True))
        preupdate.ingest(self.conn, 'pmx', f'HAVE {preupdate.TOOL_PATH}')
        self.assertEqual(preupdate.plan(self.conn, 'pmx')['warnings'], [], 'gone at the next scan')

    def test_deadline_and_the_run_option(self):
        self.host('pmx', inv('zfs', 'rpool/ROOT/pve-1'))
        preupdate.save_policy(self.conn, 'pmx', {'deadline_min': 5}, 'admin')
        p = preupdate.plan(self.conn, 'pmx')
        self.assertIn('SF_DEADLINE=300', preupdate.conf_text(p))
        self.assertIn(f'pre manual --require --deadline {preupdate.TIMEOUT - 300}', preupdate.script(p),
                      'Snapshot now, the way to take a first large copy, gets the deploy run\'s time, not the hook\'s')

    def test_the_scan_reads_the_records(self):
        self.assertIn("echo '@@preupdate'", remote.INVENTORY_SCRIPT)
        self.assertIn('preupdate', remote.SECTIONS)
        for path in preupdate.SCANNED:
            self.assertIn(path, remote.INVENTORY_SCRIPT)
        self.assertIn(remote.OTHER_HOOKS_SH, remote.INVENTORY_SCRIPT)
        self.assertIn(remote.OTHER_HOOKS_SH, preupdate.BODY, 'the scan and the deploy find the same hooks')


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class OtherHooks(unittest.TestCase):
    """A pre-update snapshot hook StorageForge did not write, found, disabled and put back, on a throwaway copy of /etc/apt, /etc/pacman.d
    and /usr/share/libalpm: the paths in the scripts are moved there."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.apt, self.pac, self.lib = self.tmp / 'etc/apt/apt.conf.d', self.tmp / 'etc/pacman.d/hooks', self.tmp / 'usr/share/libalpm/hooks'
        for d in (self.apt, self.pac, self.lib):
            d.mkdir(parents=True)
        # the lab's hand-made hook (CHG-2026-12-19-01), StorageForge's own, an unrelated one, one already disabled, and snap-pac's
        (self.apt / '05pre-update-snapshot').write_text('DPkg::Pre-Invoke { "zfs snapshot rpool/ROOT/pve-1@apt-$(date +%s) || true"; };\n')
        (self.apt / '80storageforge-preupdate').write_text(preupdate.APT_TEXT)
        (self.apt / '20listchanges').write_text('DPkg::Pre-Install-Pkgs { "/usr/bin/apt-listchanges --apt"; };\n')
        (self.apt / '10old-snap.disabled').write_text('DPkg::Pre-Invoke { "snapper create"; };\n')
        (self.lib / '05-snap-pac-pre.hook').write_text('[Action]\nWhen = PreTransaction\nExec = /usr/share/libalpm/scripts/snap-pac pre\n')
        (self.lib / '60-depmod.hook').write_text('[Action]\nWhen = PostTransaction\nExec = /usr/bin/depmod\n')

    def moved(self, text):
        t = str(self.tmp)
        return text.replace('/etc/apt/', f'{t}/etc/apt/').replace('/etc/pacman.d/', f'{t}/etc/pacman.d/').replace('/usr/share/libalpm/', f'{t}/usr/share/libalpm/')

    def scan(self):
        got = subprocess.run(['sh', '-c', self.moved(remote.OTHER_HOOKS_SH)], capture_output=True, text=True, timeout=30).stdout
        return [l[6:] for l in got.splitlines() if l.startswith('OTHER ')]

    def run_body(self, *args, replace=1, call='other_hooks', planned=None):
        from storageforge_index.scriptkit import HELPERS
        planned = self.scan() if planned is None else planned       # what the dry run showed: by default, what a scan finds now
        text = (HELPERS + f'REPLACE={replace} REPLACED={self.tmp}/replaced PLANNED=({" ".join(shlex.quote(x) for x in planned)})\n'
                + self.moved(preupdate.BODY) + call + '\n')
        got = subprocess.run(['bash', '-s', '--', *args], input=text, capture_output=True, text=True, timeout=30)
        self.assertEqual(got.returncode, 0, got.stderr)
        return got.stdout

    def test_the_scan_finds_the_others_and_not_its_own(self):
        got = subprocess.run(['sh', '-c', self.moved(remote.OTHER_HOOKS_SH)], capture_output=True, text=True, timeout=30).stdout.splitlines()
        self.assertEqual(sorted(got), sorted([f'OTHER {self.apt}/05pre-update-snapshot', f'OTHER {self.lib}/05-snap-pac-pre.hook']))
        self.assertEqual(sorted(preupdate.parse_scan('\n'.join(got))['others']), sorted(l[6:] for l in got))

    def test_warned_by_default_disabled_when_asked_and_put_back_by_remove(self):
        out = self.run_body('--apply', replace=0)
        self.assertIn('both will run', out)
        self.assertTrue((self.apt / '05pre-update-snapshot').exists())
        out = self.run_body('--report')
        self.assertIn('would disable', out)
        self.assertTrue((self.apt / '05pre-update-snapshot').exists(), 'a dry run changes nothing')
        self.run_body('--apply')
        self.assertFalse((self.apt / '05pre-update-snapshot').exists())
        self.assertTrue((self.apt / '05pre-update-snapshot.disabled').exists())
        self.assertEqual(os.readlink(self.pac / '05-snap-pac-pre.hook'), '/dev/null', 'a hook a package owns is masked, not moved')
        self.assertTrue((self.lib / '05-snap-pac-pre.hook').exists())
        got = subprocess.run(['sh', '-c', self.moved(remote.OTHER_HOOKS_SH)], capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(got, '', 'nothing left for the next scan to warn about')
        self.run_body('--apply', call='restore_hooks')
        self.assertTrue((self.apt / '05pre-update-snapshot').exists())
        self.assertFalse((self.apt / '05pre-update-snapshot.disabled').exists())
        self.assertFalse((self.pac / '05-snap-pac-pre.hook').is_symlink())
        self.assertFalse((self.tmp / 'replaced').exists())

    def journal(self):
        return [l.split('\t') for l in (self.tmp / 'replaced').read_text().splitlines()]

    def test_a_local_pacman_hook_and_an_apt_hook_are_renamed_and_put_back(self):
        # review of 07f71697: a hook of the owner's own in /etc/pacman.d/hooks is renamed, not masked, and Remove has to rename it back
        local = self.pac / '10-my-snapshot.hook'
        local.write_text('[Trigger]\nOperation = Upgrade\n[Action]\nWhen = PreTransaction\nExec = /usr/bin/zfs snapshot rpool/ROOT@pac\n')
        self.run_body('--apply')
        self.assertEqual(sorted(self.journal()), sorted([
            ['rename', f'{self.apt}/05pre-update-snapshot', f'{self.apt}/05pre-update-snapshot.disabled'],
            ['rename', str(local), f'{local}.disabled'],
            ['mask', f'{self.lib}/05-snap-pac-pre.hook', f'{self.pac}/05-snap-pac-pre.hook']]))
        self.assertFalse(local.exists())
        out = self.run_body('--apply', call='restore_hooks')
        self.assertNotIn('conflict', out)
        self.assertIn('[Action]', local.read_text())
        self.assertFalse(Path(f'{local}.disabled').exists())
        self.assertTrue((self.apt / '05pre-update-snapshot').exists())
        self.assertFalse((self.apt / '05pre-update-snapshot.disabled').exists())
        self.assertFalse((self.pac / '05-snap-pac-pre.hook').is_symlink())
        self.assertFalse((self.tmp / 'replaced').exists())

    def test_only_the_hooks_the_plan_showed_are_disabled(self):
        """F7 of #34: a hook found at apply time that the dry run (the last scan) did not show is reported, never disabled."""
        out = self.run_body('--apply', planned=[f'{self.apt}/05pre-update-snapshot'])
        self.assertTrue((self.apt / '05pre-update-snapshot.disabled').exists())
        self.assertFalse((self.pac / '05-snap-pac-pre.hook').is_symlink(), 'not in the plan: left alone')
        self.assertIn('the last scan did not show it', out)
        self.assertEqual(self.journal(), [['rename', f'{self.apt}/05pre-update-snapshot', f'{self.apt}/05pre-update-snapshot.disabled']])

    def test_an_existing_disabled_file_is_not_overwritten(self):
        older = self.apt / '05pre-update-snapshot.disabled'
        older.write_text('an older copy the owner kept\n')
        out = self.run_body('--apply')
        self.assertRegex(out, rf'conflict\s+{re.escape(str(self.apt))}/05pre-update-snapshot was not disabled: {re.escape(str(older))} already exists')
        self.assertEqual(older.read_text(), 'an older copy the owner kept\n')
        self.assertIn('zfs snapshot', (self.apt / '05pre-update-snapshot').read_text(), 'the hook stays as it was')
        self.assertEqual([l[1] for l in self.journal()], [f'{self.lib}/05-snap-pac-pre.hook'], 'only what was done is noted')

    def test_what_remove_cannot_undo_stays_in_the_journal(self):
        self.run_body('--apply')
        (self.apt / '05pre-update-snapshot').write_text('a new hook written since\n')
        out = self.run_body('--apply', call='restore_hooks')
        self.assertIn('both', out)
        self.assertIn('conflict', out)
        self.assertEqual(self.journal(), [['rename', f'{self.apt}/05pre-update-snapshot', f'{self.apt}/05pre-update-snapshot.disabled']])
        self.assertTrue((self.apt / '05pre-update-snapshot.disabled').exists(), 'neither file is touched')
        self.assertFalse((self.pac / '05-snap-pac-pre.hook').is_symlink(), 'the rest is put back')

    def test_a_journal_of_the_first_format_is_read(self):
        local = self.pac / '10-my-snapshot.hook'
        Path(f'{local}.disabled').write_text('[Action]\nWhen = PreTransaction\n')
        (self.pac / '05-snap-pac-pre.hook').symlink_to('/dev/null')
        (self.tmp / 'replaced').write_text(f'{local}\t{local}.disabled\n{self.lib}/05-snap-pac-pre.hook\t{self.pac}/05-snap-pac-pre.hook\n')
        out = self.run_body('--report', call='restore_hooks')
        self.assertIn('would put back', out)
        self.assertIn('would unmask', out)
        self.assertFalse(local.exists(), 'a dry run changes nothing')
        self.run_body('--apply', call='restore_hooks')
        self.assertTrue(local.exists())
        self.assertFalse((self.pac / '05-snap-pac-pre.hook').is_symlink())
        self.assertFalse((self.tmp / 'replaced').exists())


def rec(sid, status, at, **more):
    return json.dumps({'v': 1, 'id': sid, 'at': at, 'backend': 'zfs', 'status': status, 'reason': more.pop('reason', ''), **more})


class Records(Base):
    def test_records_become_rows_and_the_health_line(self):
        self.host('pmx', inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'))
        now = int(time.time())
        a, b = 'sf-preupdate-20261218-100000', 'sf-preupdate-20261218-110000'
        text = '\n'.join([rec(a, 'ok', now - 7200, name=f'rpool/ROOT/pve-1@{a}', trigger='apt', packages=['pve-manager', 'proxmox-kernel-6.8'],
                              command='apt-get dist-upgrade', kernel='6.8.12-4-pve', atomic=True, pre=''),
                          rec(a, 'post', now - 7000, trigger='apt'),
                          rec(b, 'ok', now - 3600, name=f'rpool/ROOT/pve-1@{b}', trigger='storageforge', release='v0.6.16', atomic=True),
                          rec(b, 'verified', now - 3500, reason='compared 60 unchanged files'),
                          rec('not-an-id', 'ok', now), '{broken', f'HAVE {preupdate.TOOL_PATH}', f'HAVE {preupdate.APT_HOOK}', 'HAVE /etc/shadow'])
        self.assertEqual(preupdate.ingest(self.conn, 'pmx', text), 4)
        self.assertEqual(preupdate.ingest(self.conn, 'pmx', text), 0, 'a second scan of the same records changes nothing')
        rows = preupdate.records(self.conn, 'pmx')
        self.assertEqual([r['id'] for r in rows], [b, a])
        self.assertEqual((rows[1]['packages'], rows[1]['trigger'], rows[1]['kernel']), (['pve-manager', 'proxmox-kernel-6.8'], 'apt', '6.8.12-4-pve'))
        self.assertTrue(rows[1]['post_at'])
        self.assertEqual((rows[0]['release'], rows[0]['verify_status']), ('v0.6.16', 'ok'))
        h = preupdate.health(self.conn, 'pmx')
        self.assertEqual((h['installed'], h['hooks'], h['newest']['id'], h['verified'], h['tested_at'], h['kept']), (True, ['apt'], b, True, None, 2))
        self.assertEqual(preupdate.problems(self.conn), {})
        # retention takes a off the host; then an attempt is skipped: an alert
        later = '\n'.join([rec(a, 'removed', now - 60, reason='retention'),
                           rec('sf-preupdate-20261218-120000', 'skipped', now - 30, trigger='apt', reason='only 4% free')])
        preupdate.ingest(self.conn, 'pmx', later)
        self.assertEqual(preupdate.health(self.conn, 'pmx')['kept'], 1)
        got = preupdate.problems(self.conn)
        self.assertEqual(got['preupdate:pmx'][2], 'No pre-update snapshot on pmx')
        self.assertIn('only 4% free', got['preupdate:pmx'][3])
        self.assertIn('preupdate:pmx', alerts.problems(self.conn))
        preupdate.save_policy(self.conn, 'pmx', {'enabled': False}, 'admin')
        self.assertEqual(preupdate.problems(self.conn), {}, 'switched off: no alert')
        tested = preupdate.mark_tested(self.conn, 'pmx', b, 'rolled back a clone, booted', 'admin')
        self.assertEqual((tested['restore_tested_by'], tested['restore_note']), ('admin', 'rolled back a clone, booted'))
        self.assertTrue(preupdate.health(self.conn, 'pmx')['tested_at'])
        with self.assertRaises(LookupError):
            preupdate.mark_tested(self.conn, 'pmx', 'sf-preupdate-20990101-000000', '', 'admin')

    def test_a_name_that_no_backend_makes_is_never_made_into_steps(self):
        """F5 of #34: a record's name goes into the restore commands. One no backend makes for that id is kept as a failed attempt,
        and a row from before that check gets no steps; every value in the steps is quoted."""
        now = int(time.time())
        sid = 'sf-preupdate-20261218-100000'
        self.host('pmx', inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'))
        evil = f"rpool/ROOT/x'$(touch /tmp/pwned)'@{sid}"
        self.assertEqual(preupdate.ingest(self.conn, 'pmx', rec(sid, 'ok', now, name=evil)), 1)
        [r] = preupdate.records(self.conn, 'pmx')
        self.assertEqual((r['status'], r['name']), ('failed', ''))
        self.assertIn('not one zfs makes', r['reason'])
        for backend, name, ok in (('zfs', f'rpool/ROOT/pve-1@{sid}', True), ('zfs', 'rpool/ROOT/pve-1@nightly', False),
                                  ('snapper', 'root#41', True), ('snapper', 'root#41; id', False), ('btrfs', f'/.sf-preupdate/{sid}', True),
                                  ('btrfs', '/home', False), ('lvm', f'pve/{sid}', True), ('lvm', 'pve/root', False),
                                  ('rsync', f'/mnt/backup/{sid}', True), ('rsync', f'/mnt/b ack/{sid}', False), ('rsync', f'/../{sid}', False),
                                  ('tar', f'/x/{sid}', False)):
            self.assertEqual(preupdate.name_ok(backend, name, sid), ok, (backend, name))
        # a row ingested before the check
        self.conn.execute("""INSERT INTO preupdate_snapshots (host, snap_id, backend, name, trigger_by, created_at, status, reason, packages_json, command,
                                                             before_release, kernel, size_bytes, atomic, detail_json, seen_at)
                             VALUES ('pmx', 'sf-preupdate-20261218-110000', 'zfs', :n, 'apt', :t, 'ok', '', '[]', '', '', '', NULL, 1, '{}', :t)""",
                          {'n': evil.replace(sid, 'sf-preupdate-20261218-110000'), 't': now})
        with self.assertRaises(ValueError):
            preupdate.restore_steps(self.conn, 'pmx', 'sf-preupdate-20261218-110000')
        # a subvolume from the scan with a quote in it stays one word
        self.host('arch', inv('btrfs', "/dev/sda2[/@x'$(id)]"))
        preupdate.ingest(self.conn, 'arch', json.dumps({'id': sid, 'at': now, 'backend': 'btrfs', 'status': 'ok', 'name': f'/.sf-preupdate/{sid}'}))
        for st in preupdate.restore_steps(self.conn, 'arch', sid)['steps']:
            for c in st['commands']:
                if c.startswith(('mv ', 'btrfs ')):
                    self.assertTrue(all("$(id)" not in w or w.startswith("/mnt/@x'$(id)") for w in shlex.split(c)[1:]), c)
                    self.assertEqual(len(shlex.split(c)), 3 if c.startswith('mv ') else 5, c)

    def test_restore_steps_for_every_backend(self):
        now = int(time.time())
        cases = {
            'zfs': (inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'), 'rpool/ROOT/pve-1@{}', ['zfs clone', 'proxmox-boot-tool refresh', 'zfs rollback -r']),
            'snapper': (inv('btrfs', '/dev/nvme0n1p2[/@]', packages='pm pacman', snapshots={'snapper_paths': {'root': '/'}},
                            extra=[{'target': '/boot', 'source': '/dev/nvme0n1p1', 'fstype': 'vfat'}]), 'root#41', ['undochange 41..42', 'rollback 41', 'EFI partition']),
            'btrfs': (inv('btrfs', '/dev/sda2[/@]'), '/.sf-preupdate/{}', ['subvolid=5', 'btrfs subvolume snapshot']),
            'lvm': (inv('ext4', '/dev/mapper/pve-root', lvs=LVS_THIN), 'pve/{}', ['lvconvert --merge pve/']),
            'rsync': (inv('ext4', '/dev/md2', extra=[{'target': '/boot', 'source': '/dev/md0', 'fstype': 'ext4'}]), '/mnt/backup/{}', ['rescue', 'without --delete']),
        }
        for i, (backend, (inventory, name, want)) in enumerate(cases.items()):
            host, sid = f'h{i}', f'sf-preupdate-20261218-10000{i}'
            self.host(host, inventory)
            lines = [json.dumps({'id': sid, 'at': now, 'backend': backend, 'status': 'ok', 'name': name.format(sid), 'kernel': '6.8.12-4-pve',
                                 'atomic': backend != 'rsync', 'pre': '41' if backend == 'snapper' else ''})]
            if backend == 'snapper':
                lines.append(json.dumps({'id': sid, 'at': now + 5, 'status': 'post', 'post': '42'}))
            preupdate.ingest(self.conn, host, '\n'.join(lines))
            got = preupdate.restore_steps(self.conn, host, sid)
            text = json.dumps(got['steps'])
            self.assertEqual((got['backend'], got['atomic']), (backend, backend != 'rsync'))
            for w in want:
                self.assertIn(w, text, backend)
        self.host('hx', inv('zfs', 'rpool/ROOT/x'))
        preupdate.ingest(self.conn, 'hx', rec('sf-preupdate-20261218-100009', 'skipped', now))
        with self.assertRaises(ValueError):
            preupdate.restore_steps(self.conn, 'hx', 'sf-preupdate-20261218-100009')


class Api(Base):
    def setUp(self):
        super().setUp()
        from signin import sign_in
        users.create(self.conn, 'admin', PW, 'admin')
        users.create(self.conn, 'viewer', PW, 'viewer')
        self.app = server.create_app(server.App(self.db), 's' * 48)
        self.sign_in = sign_in
        self.host('pmx', inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'))

    def test_read_save_and_deploy(self):
        viewer = self.app.test_client()
        self.assertEqual(self.sign_in(viewer, 'viewer').status_code, 200)
        got = viewer.get('/api/hosts/pmx/preupdate')
        self.assertEqual((got.status_code, got.get_json()['backend']), (200, 'zfs'))
        self.assertEqual(viewer.put('/api/hosts/pmx/preupdate', json={'keep_last': 5}).status_code, 403)
        self.assertEqual(viewer.get('/api/hosts/nope/preupdate').status_code, 404)
        admin = self.app.test_client()
        self.assertEqual(self.sign_in(admin, 'admin').status_code, 200)
        got = admin.put('/api/hosts/pmx/preupdate', json={'keep_last': 5, 'block': True})
        self.assertEqual((got.status_code, got.get_json()['policy']['keep_last']), (200, 5), got.get_json())
        self.assertEqual(admin.put('/api/hosts/pmx/preupdate', json={'keep_last': 'x'}).status_code, 400)
        started = []
        with mock.patch.object(deploy, 'ready', return_value=True), \
             mock.patch.object(deploy, 'start_group', side_effect=lambda db, items, who, **kw: started.append((items, kw)) or 'a' * 32):
            got = admin.post('/api/deploy/start', json={'kind': 'preupdate', 'ref': 'pmx', 'mode': 'report'})
            self.assertEqual(got.status_code, 200, got.get_json())
            got = admin.post('/api/deploy/start', json={'kind': 'preupdate', 'ref': 'pmx', 'mode': 'apply', 'verify': True})
            self.assertEqual(got.status_code, 200, got.get_json())
            self.assertEqual(admin.post('/api/deploy/start', json={'kind': 'updates', 'ref': 'pmx', 'mode': 'apply', 'verify': True}).status_code, 400)
        self.assertEqual([s[0][0]['args'] for s in started], [[], ['--apply', '--verify']])
        self.assertEqual(started[0][1]['kind'], 'preupdate')
        self.assertTrue(started[0][1]['digest'])
        sid = 'sf-preupdate-20261218-100000'
        preupdate.ingest(self.conn, 'pmx', rec(sid, 'ok', int(time.time()), name=f'rpool/ROOT/pve-1@{sid}'))
        got = viewer.get(f'/api/hosts/pmx/preupdate/{sid}/restore')
        self.assertEqual(got.status_code, 200)
        self.assertEqual(viewer.post(f'/api/hosts/pmx/preupdate/{sid}/tested', json={'note': 'x'}).status_code, 403)
        got = admin.post(f'/api/hosts/pmx/preupdate/{sid}/tested', json={'note': 'drill on a clone'})
        self.assertEqual((got.status_code, got.get_json()['restore_note']), (200, 'drill on a clone'))

    def test_permissions_and_backup_lists(self):
        self.assertEqual(permissions.required('GET', '/api/hosts/pmx/preupdate'), 'hosts.view')
        self.assertEqual(permissions.required('GET', '/api/hosts/pmx/preupdate/sf-preupdate-20261218-100000/restore'), 'hosts.view')
        self.assertEqual(permissions.required('PUT', '/api/hosts/pmx/preupdate'), 'plans.edit')
        self.assertEqual(permissions.required('POST', '/api/hosts/pmx/preupdate/x/tested'), 'deploy.destructive')
        self.assertIn('preupdate_policies', backup.ESSENTIAL)
        self.assertIn('preupdate_snapshots', backup.ESSENTIAL)


def key(cmdline: str) -> str:
    """The file name a stand-in looks its answer up under: the command line with anything but letters, digits and ._- as _."""
    return re.sub(r'[^A-Za-z0-9._-]', '_', cmdline)[:200]


# A stand-in for a command: it logs its arguments (for the commands that change something), answers from out/KEY with the exit code in
# rc/KEY or rc/NAME, and with NAME.sleep it hangs (exec, so a timeout kills it and not only its shell).
STUB = r'''#!/bin/bash
n=${0##*/}; D=@D@
case " @LOGGED@ " in *" $n "*) printf '%s %s\n' "$n" "$*" >>"$D/calls" ;; esac
k=$(printf '%s' "$n $*" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-200)
if [[ -e $D/$n.sleep && ( ! -e $D/$n.sleep.match || $k == "$(cat "$D/$n.sleep.match")"* ) ]]; then     # hangs once
  s=$(cat "$D/$n.sleep"); rm -f "$D/$n.sleep" "$D/$n.sleep.match"; exec sleep "$s"
fi
rc=0; [[ -e $D/rc/$n ]] && rc=$(cat "$D/rc/$n")
for f in "$D"/pre/*; do [[ -f $f && $k == "$(head -n 1 "$f")"* ]] && { tail -n +3 "$f"; rc=$(sed -n 2p "$f"); }; done
[[ -e $D/out/$k ]] && cat "$D/out/$k"
[[ -e $D/rc/$k ]] && rc=$(cat "$D/rc/$k")
exit "$rc"
'''
# btrfs: a snapshot is a copy of the folder (or an empty one when it would hold itself), a delete removes it
BTRFS = r'''#!/bin/bash
printf 'btrfs %s\n' "$*" >>"@D@/calls"
[[ -e @D@/btrfs.sleep ]] && exec sleep "$(cat @D@/btrfs.sleep)"
case "$1 $2" in
  "subvolume snapshot") shift 2; [[ $1 == -r ]] && shift; src=${1%/} dst=$2
    if [[ $dst == "$src"/* ]]; then mkdir -p -- "$dst"; else cp -a -- "$src" "$dst"; fi ;;
  "subvolume delete") rm -rf -- "${@: -1}" ;;
esac
'''
LOGGED = ('zfs', 'lvcreate', 'lvremove', 'lvconvert', 'snapper', 'systemctl', 'mount', 'umount', 'chroot', 'reboot', 'sed', 'zpool', 'update-grub',
          'grub-mkconfig', 'proxmox-boot-tool', 'mdadm')
STUBS = ('findmnt', 'mountpoint', 'zfs', 'zpool', 'lvs', 'vgs', 'lvcreate', 'lvremove', 'lvchange', 'snapper', 'systemctl')


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock') and shutil.which('timeout'), 'needs bash, flock and timeout')
class Stand(unittest.TestCase):
    """sf-preupdate itself, with its paths moved into a temporary folder (its root too: ROOT) and stand-ins for every command that would
    touch a filesystem, a volume or a service. Nothing here runs against this machine's own filesystems."""
    BACKEND, DETECTED = 'zfs', {'fstype': 'zfs', 'dataset': 'rpool/ROOT/pve-1'}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin, self.state, self.d, self.root = self.tmp / 'bin', self.tmp / 'state', self.tmp / 'd', self.tmp / 'root'
        for p in (self.bin, self.d / 'out', self.d / 'rc', self.root):
            p.mkdir(parents=True)
        for name in STUBS:
            self.stub(name, STUB)
        self.stub('btrfs', BTRFS)
        self.conf = self.tmp / 'preupdate.conf'
        self.write_conf()
        # no snapshot of a run's name is there before the run (F1 of #34 checks), and an LV this tool made carries its tag
        self.answer_start('zfs list -H -o name -t snapshot -- ', rc=1)
        self.answer_start('lvs --noheadings -o lv_name -- ', rc=1)
        self.answer_start('lvs --noheadings -o lv_tags -- ', 'storageforge-preupdate\n')
        tool = (preupdate.TOOL.replace('PATH=/usr/local/sbin:', f'PATH={self.bin}:/usr/local/sbin:', 1)
                .replace(f'CONF={preupdate.CONF_PATH}', f'CONF={self.conf}').replace(f'STATE={preupdate.STATE}', f'STATE={self.state}')
                .replace('\nROOT= ', f'\nROOT={self.root} ', 1).replace('/run/sf-preupdate', str(self.tmp / 'run'))
                .replace('if [[ $(stat -c %u -- "$CONF") != 0 ]]', 'if false'))     # the test's files are not root's
        self.assertNotIn('/run/sf-preupdate', tool)
        self.assertIn(f'ROOT={self.root} ', tool)
        self.tool = self.tmp / 'sf-preupdate'
        self.tool.write_text(tool)
        self.tool.chmod(0o755)

    def stub(self, name, text):
        (self.bin / name).write_text(text.replace('@D@', str(self.d)).replace('@LOGGED@', ' '.join(LOGGED)))
        (self.bin / name).chmod(0o755)

    def answer(self, cmdline, out=None, rc=None):
        if out is not None:
            (self.d / 'out' / key(cmdline)).write_text(out)
        if rc is not None:
            (self.d / 'rc' / key(cmdline)).write_text(str(rc))

    def hang(self, name, seconds=30, match=None):
        """name hangs once: at its next call, or with match at its next call whose command line starts so."""
        (self.d / f'{name}.sleep').write_text(str(seconds))
        if match:
            (self.d / f'{name}.sleep.match').write_text(key(match))

    def answer_start(self, start, out='', rc=0):
        """Every command line that starts with start answers out, with exit code rc (an exact answer() still wins)."""
        (self.d / 'pre').mkdir(exist_ok=True)
        (self.d / 'pre' / key(start)).write_text(f'{key(start)}\n{rc}\n{out}')

    def write_conf(self, detected=None, backend=None, extra='', **more):
        self.conf.write_text(preupdate.conf_text({'backend': backend or self.BACKEND, 'detected': detected or self.DETECTED,
                                                  'policy': {**preupdate.DEFAULTS, **more}}) + extra)

    def run_it(self, *args, stdin='', env=None):
        return subprocess.run([str(self.tool), *args], input=stdin, capture_output=True, text=True, timeout=120,
                              env={'PATH': os.environ['PATH'], 'HOME': str(self.tmp), **(env or {})})

    def records(self):
        f = self.state / 'records.jsonl'
        return [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []

    def calls(self, *names):
        f = self.d / 'calls'
        got = f.read_text().splitlines() if f.exists() else []
        return [c for c in got if not names or c.split()[0] in names]


class Tool(Stand):
    """The ZFS backend, and what every backend shares: one snapshot per update, the size guard, a root that changed, retention, the deadline."""

    def setUp(self):
        super().setUp()
        self.set_root('zfs', 'rpool/ROOT/pve-1')
        self.answer('zpool list -Hp -o size,free rpool', '1000 500\n')

    def set_root(self, fs, src):
        self.answer('findmnt -no FSTYPE /', fs + '\n')
        self.answer('findmnt -no SOURCE /', src + '\n')

    def test_one_snapshot_per_update_with_what_it_came_before(self):
        got = self.run_it('pre', 'pacman', stdin='linux\nlinux-firmware\n$(id)\n')
        self.assertEqual(got.returncode, 0, got.stderr)
        [r] = self.records()
        self.assertEqual((r['status'], r['trigger'], r['packages'], r['atomic'], r['backend']), ('ok', 'pacman', ['linux', 'linux-firmware', 'id'], True, 'zfs'))
        self.assertRegex(r['name'], r'^rpool/ROOT/pve-1@sf-preupdate-\d{8}-\d{6}$')
        self.assertEqual(self.calls('zfs'), [f'zfs list -H -o name -t snapshot -- {r["name"]}', f'zfs snapshot -- {r["name"]}'],
                         'is the name free (F1 of #34), then the snapshot')
        self.assertTrue((self.state / 'snaps' / r['id']).exists())
        again = self.run_it('pre', 'storageforge', '--release', 'v0.6.16')
        self.assertEqual((again.returncode, len(self.records())), (0, 1), 'one moments old covers the next')
        self.assertIn('covers this update', again.stderr)
        self.run_it('post', 'pacman')
        self.assertEqual([x['status'] for x in self.records()], ['ok', 'post'])

    def test_no_room_skips_and_stops_the_update_only_when_told(self):
        self.answer('zpool list -Hp -o size,free rpool', '1000 50\n')
        got = self.run_it('pre', 'apt')
        self.assertEqual((got.returncode, [r['status'] for r in self.records()], self.calls('zfs')), (0, ['skipped'], []))
        self.assertIn('15% free', self.records()[0]['reason'])
        self.assertEqual(self.run_it('pre', 'manual', '--require').returncode, 1)
        self.write_conf(block=True)
        self.assertEqual(self.run_it('pre', 'manual').returncode, 1)

    def test_a_changed_root_or_a_failed_snapshot_is_recorded(self):
        self.set_root('zfs', 'rpool/ROOT/pve-2')
        got = self.run_it('pre', 'manual')
        self.assertEqual((got.returncode, self.records()[-1]['status'], self.calls('zfs')), (0, 'failed', []))
        self.assertIn('deploy the pre-update snapshots again', self.records()[-1]['reason'])
        self.set_root('zfs', 'rpool/ROOT/pve-1')
        (self.d / 'rc' / 'zfs').write_text('1')
        got = self.run_it('pre', 'manual')
        self.assertEqual((got.returncode, self.records()[-1]['status']), (0, 'failed'))
        self.assertEqual(list((self.state / 'snaps').iterdir()), [])

    def test_bad_arguments_are_refused(self):
        for args in (('pre', 'yum'), ('pre', 'storageforge', '--release', 'v1; reboot'), ('pre', 'manual', '--now'), ('verify', '../x'), ('rollback',),
                     ('pre', 'manual', '--deadline', '0'), ('pre', 'manual', '--deadline', '1h')):
            self.assertEqual(self.run_it(*args).returncode, 2, args)
        self.assertEqual(self.records(), [])

    def test_retention_keeps_the_newest_and_removes_only_its_own(self):
        snaps = self.state / 'snaps'
        snaps.mkdir(parents=True)
        now = int(time.time())
        ids = [f'sf-preupdate-2026121{d}-100000' for d in range(1, 6)]
        for i, sid in enumerate(ids):
            (snaps / sid).write_text(f'zfs\trpool/ROOT/pve-1@{sid}\t{now - (5 - i) * 3600}\t\t\n')
        (snaps / 'not-ours').write_text('zfs\trpool/ROOT/pve-1@manual\t1\t\t\n')
        (snaps / ids[3]).write_text(f'zfs\trpool/ROOT/pve-1@{ids[3]}\t{now - 40 * 86400}\t\t\n')     # too old, though fourth newest
        self.assertEqual(self.run_it('prune').returncode, 0)
        self.assertEqual(self.calls('zfs'), [f'zfs destroy -- rpool/ROOT/pve-1@{ids[3]}', f'zfs destroy -- rpool/ROOT/pve-1@{ids[1]}',
                                             f'zfs destroy -- rpool/ROOT/pve-1@{ids[0]}'])
        self.assertEqual(sorted(p.name for p in snaps.iterdir()), sorted([ids[2], ids[4], 'not-ours']))
        self.assertEqual([r['status'] for r in self.records()], ['removed'] * 3)

    def test_a_name_that_is_there_already_is_never_taken_or_removed(self):
        """F1 of #34: the clock stepped back onto an earlier second, or a lost state file. zfs snapshot would fail with "dataset already
        exists", and the cleanup after a failure used to destroy the existing snapshot."""
        self.answer_start('zfs list -H -o name -t snapshot -- rpool/ROOT/pve-1@sf-preupdate-', 'rpool/ROOT/pve-1@sf-preupdate-x\n', rc=0)
        self.answer_start('zfs snapshot', 'cannot create snapshot: dataset already exists\n', rc=1)
        got = self.run_it('pre', 'manual')
        self.assertEqual(got.returncode, 0, got.stderr)
        [r] = self.records()
        self.assertEqual(r['status'], 'failed')
        self.assertIn('already there', r['reason'])
        self.assertEqual([c for c in self.calls('zfs') if not c.startswith('zfs list')], [], 'no snapshot, and above all no destroy')
        self.assertEqual(self.run_it('pre', 'manual', '--require').returncode, 1)

    def test_a_failed_snapshot_removes_only_what_this_run_made(self):
        """F1 of #34: the name was not there before the run, the snapshot failed half way: what it left is removed."""
        self.answer_start('zfs snapshot', 'cannot create snapshot: out of space\n', rc=1)
        self.run_it('pre', 'manual')
        r = self.records()[-1]
        self.assertEqual(r['status'], 'failed')
        self.assertEqual([c for c in self.calls('zfs') if not c.startswith('zfs list')], [f'zfs snapshot -- rpool/ROOT/pve-1@{r["id"]}'],
                         'zfs list says it is not there: nothing to destroy')

    def test_the_service_account_cannot_rotate_snapshots_out(self):
        """F2 of #34: through sudo, only "pre storageforge --release R" runs; one snapshot per release; never any retention."""
        snaps = self.state / 'snaps'
        snaps.mkdir(parents=True)
        now = int(time.time())
        ids = [f'sf-preupdate-2026121{d}-100000' for d in range(1, 4)]
        for i, sid in enumerate(ids):           # three snapshots, the newest an hour old: keep 3 means the next one rotates the oldest out
            (snaps / sid).write_text(f'zfs\trpool/ROOT/pve-1@{sid}\t{now - (4 - i) * 3600}\t\t\n')
        sudo = {'SUDO_USER': 'storageforge', 'SUDO_UID': '999'}
        for args in (('pre', 'manual'), ('pre', 'apt'), ('pre', 'storageforge'), ('pre', 'updates', '--release', 'v9.1'),
                     ('pre', 'storageforge', '--release', 'v9.1', '--deadline', '999999')):
            self.assertEqual(self.run_it(*args, env=sudo).returncode, 2, args)
        self.assertEqual(self.records(), [])
        got = self.run_it('pre', 'storageforge', '--release', 'v9.1', env=sudo)
        self.assertEqual(got.returncode, 0, got.stderr)
        [r] = self.records()
        self.assertEqual((r['status'], r['release']), ('ok', 'v9.1'))
        self.assertIn('retention runs at the next update root starts', got.stderr)
        self.assertEqual([c for c in self.calls('zfs') if 'destroy' in c], [], 'no retention from storageforge-update')
        f = snaps / r['id']                                    # an hour ago: past the dedupe, so only the one-per-release rule stops the next
        parts = f.read_text().split('	')
        f.write_text('	'.join(parts[:2] + [str(now - 3600)] + parts[3:]))
        again = self.run_it('pre', 'storageforge', '--release', 'v9.1', env=sudo)
        self.assertEqual(again.returncode, 0)
        self.assertIn('before v9.1 already', again.stderr)
        self.assertEqual(sum(1 for r in self.records() if r['status'] == 'ok'), 1, 'one snapshot per release')
        self.assertEqual(sorted(p.name for p in snaps.iterdir()), sorted(ids + [r['id']]), 'every snapshot is still there')
        self.assertEqual(self.run_it('pre', 'storageforge', '--release', 'v9.1').returncode, 0, 'root running storageforge-update: the same rule')
        self.assertEqual(len(self.records()), 1)

    def test_dedupe_counts_from_when_the_snapshot_was_taken(self):
        """F6 of #34: post rewrites the state file when the update ends; a later update must not be covered by a snapshot taken long before."""
        self.assertEqual(self.run_it('pre', 'manual').returncode, 0)
        [r] = self.records()
        f = self.state / 'snaps' / r['id']
        backend, name, at, pre, post = f.read_text().rstrip('\n').split('\t')
        f.write_text('\t'.join([backend, name, str(int(at) - 1200), pre, post]) + '\n')     # taken 20 minutes ago
        self.run_it('post', 'manual')                                                     # the update ended just now
        self.assertLess(time.time() - f.stat().st_mtime, 60, 'post touched the file')
        time.sleep(1.1)                                                                   # a new second, so a new id
        got = self.run_it('pre', 'apt')
        self.assertNotIn('covers this update', got.stderr)
        self.assertEqual([x['status'] for x in self.records()], ['ok', 'post', 'ok'])

    def test_a_state_file_never_points_retention_at_someone_elses_snapshot(self):
        """T2 of #34: a state file with this tool's name whose recorded snapshot is not the one of that id: never destroyed, whatever backend."""
        snaps = self.state / 'snaps'
        snaps.mkdir(parents=True)
        now = int(time.time())
        ids = [f'sf-preupdate-2026121{d}-100000' for d in range(1, 8)]
        bad = {ids[0]: 'zfs\trpool/ROOT/pve-1@nightly', ids[1]: 'zfs\trpool/data/vm-100-disk-0@' + ids[0], ids[2]: 'lvm\tpve/root',
               ids[3]: 'btrfs\t/home', ids[4]: 'rsync\t' + str(self.root)}
        for i, sid in enumerate(ids):
            (snaps / sid).write_text(f'{bad.get(sid, "zfs" + chr(9) + "rpool/ROOT/pve-1@" + sid)}\t{now - (8 - i) * 3600}\t\t\n')
        self.assertEqual(self.run_it('prune').returncode, 0)
        self.assertEqual(self.calls('zfs', 'lvremove', 'btrfs'), [], 'the oldest five are past keep 3, and none of them names its own snapshot')
        self.assertTrue(self.root.exists())
        self.assertEqual(sorted(p.name for p in snaps.iterdir()), sorted(ids), 'kept, for a person to look at')

    def test_a_config_others_can_write_is_not_read(self):
        """T3 of #34: preupdate.conf is sourced as root, so one a group or everyone can write is refused."""
        for mode in (0o664, 0o646):
            self.conf.chmod(mode)
            got = self.run_it('pre', 'manual')
            self.assertEqual(got.returncode, 0)
            self.assertIn('not reading it', got.stderr)
        self.assertEqual((self.records(), self.calls('zfs')), ([], []))
        self.conf.chmod(0o644)
        self.assertEqual(self.run_it('pre', 'manual').returncode, 0)
        self.assertEqual(self.records()[-1]['status'], 'ok')

    def test_a_hung_snapshot_is_stopped_at_the_deadline_and_the_update_goes_on(self):
        self.write_conf(extra=f'SF_DEADLINE={SLOW}\n')
        self.hang('zfs', match='zfs snapshot')
        started = time.monotonic()
        got = self.run_it('pre', 'apt')
        self.assertLess(time.monotonic() - started, 20, 'the hook gave the package manager back')
        self.assertEqual(got.returncode, 0, got.stderr)
        [r] = self.records()
        self.assertEqual(r['status'], 'failed')
        self.assertIn('timed out', r['reason'])
        self.assertEqual(list((self.state / 'snaps').iterdir()), [])

    def test_a_hung_snapshot_stops_the_update_when_one_is_required(self):
        self.write_conf(extra=f'SF_DEADLINE={SLOW}\n', block=True)
        self.hang('zfs', match='zfs snapshot')
        started = time.monotonic()
        got = self.run_it('pre', 'apt')
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(got.returncode, 1)
        self.assertIn('timed out', self.records()[0]['reason'])
        self.write_conf(extra='SF_DEADLINE=600\n')
        self.hang('zfs', match='zfs snapshot')
        got = self.run_it('pre', 'manual', '--require', '--deadline', str(SLOW))
        self.assertEqual((got.returncode, self.records()[-1]['status']), (1, 'failed'), '--deadline overrides the policy')

    def test_a_held_lock_ends_at_the_deadline(self):
        self.write_conf(extra='SF_DEADLINE=2\n')
        (self.tmp / 'run').mkdir(exist_ok=True)
        holder = subprocess.Popen(['flock', str(self.tmp / 'run' / 'lock'), 'sleep', '30'])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        started = time.monotonic()
        got = self.run_it('pre', 'manual')
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(got.returncode, 0)
        self.assertIn('deadline', got.stderr)
        self.assertEqual(self.run_it('pre', 'manual', '--require').returncode, 1)


class ToolLvm(Stand):
    """The LVM backend against stand-in lvs, vgs, lvcreate and findmnt: the LV must be the device mounted at /, and sizes are read as
    lvs prints them, decimals included."""
    BACKEND, DETECTED = 'lvm', {'fstype': 'ext4', 'vg': 'pve', 'lv': 'root', 'thin': False}

    def setUp(self):
        super().setUp()
        self.answer('findmnt -no FSTYPE /', 'ext4\n')
        self.answer('findmnt -no MAJ:MIN /', '253:1\n')
        self.answer('lvs --noheadings -o lv_kernel_major,lv_kernel_minor -- pve/root', '   253   1\n')
        # 20 GiB LV, 100 GiB VG with 30 GiB free, as lvm2 2.03 prints them: with decimals
        self.answer('vgs --noheadings --units b --nosuffix -o vg_free,vg_size -- pve', '  32212254720.00 107374182400.00\n')
        self.answer('lvs --noheadings --units b --nosuffix -o lv_size -- pve/root', '  21474836480.00\n')

    def test_classic_with_decimal_sizes(self):
        got = self.run_it('pre', 'apt')
        self.assertEqual(got.returncode, 0, got.stderr)
        [r] = self.records()
        self.assertEqual(r['status'], 'ok', r)
        self.assertEqual(self.calls('lvcreate'), [f'lvcreate -q -s -l 20%ORIGIN -n {r["id"]} --addtag storageforge-preupdate pve/root'])
        self.assertEqual(r['name'], f'pve/{r["id"]}')

    def test_the_space_left_after_the_snapshot_counts(self):
        # 6 GiB free: a 4 GiB snapshot fits, but leaves 2% of the VG free, under the 15% kept
        self.answer('vgs --noheadings --units b --nosuffix -o vg_free,vg_size -- pve', '  6442450944.00 107374182400.00\n')
        self.run_it('pre', 'apt')
        self.assertEqual((self.records()[0]['status'], self.calls('lvcreate')), ('skipped', []))
        self.assertIn('only 2% would be free', self.records()[0]['reason'])
        self.answer('vgs --noheadings --units b --nosuffix -o vg_free,vg_size -- pve', '  1073741824.00 107374182400.00\n')
        self.run_it('pre', 'manual')
        self.assertIn('takes 4294967296', self.records()[-1]['reason'])

    def test_an_unreadable_size_is_a_failure_not_zero(self):
        for out in ('', '  unknown\n', '  -1\n'):
            self.answer('lvs --noheadings --units b --nosuffix -o lv_size -- pve/root', out)
            self.assertEqual(self.run_it('pre', 'manual', '--require').returncode, 1, out)
            self.assertIn('could not read the size', self.records()[-1]['reason'])
        self.assertEqual(self.calls('lvcreate'), [])

    def test_an_lv_of_that_name_that_is_not_the_mounted_root_is_refused(self):
        self.answer('findmnt -no MAJ:MIN /', '253:4\n')      # / is another device now (booted from another LV, or a rescue system)
        self.run_it('pre', 'manual')
        r = self.records()[-1]
        self.assertEqual((r['status'], self.calls('lvcreate')), ('failed', []))
        self.assertIn('253:4, not pve/root (253:1)', r['reason'])
        self.answer('lvs --noheadings -o lv_kernel_major,lv_kernel_minor -- pve/root', '  -1  -1\n')    # not active
        self.run_it('pre', 'manual')
        self.assertIn('no active LV pve/root', self.records()[-1]['reason'])

    def test_thin(self):
        self.write_conf(detected={**self.DETECTED, 'thin': True})
        self.answer('lvs --noheadings -o pool_lv -- pve/root', '  data\n')
        self.answer('lvs --noheadings -o data_percent,metadata_percent -- pve/data', '  41.27   3.10\n')
        self.assertEqual(self.run_it('pre', 'apt').returncode, 0)
        r = self.records()[0]
        self.assertEqual((r['status'], self.calls('lvcreate')), ('ok', [f'lvcreate -q -s -n {r["id"]} --addtag storageforge-preupdate pve/root']))
        self.answer('lvs --noheadings -o data_percent,metadata_percent -- pve/data', '  91.50   3.10\n')
        (self.state / 'snaps' / r['id']).unlink()
        self.run_it('pre', 'manual')        # apt's run is the same here (this test), and one apt run gets one snapshot
        self.assertEqual(self.records()[-1]['status'], 'skipped')
        self.answer('lvs --noheadings -o data_percent,metadata_percent -- pve/data', '')
        self.run_it('pre', 'manual')
        self.assertIn('could not read how full', self.records()[-1]['reason'])

    def test_a_hung_lvcreate_is_stopped_and_what_it_made_removed(self):
        self.write_conf(extra=f'SF_DEADLINE={SLOW}\n')
        self.hang('lvcreate')
        got = self.run_it('pre', 'apt')
        self.assertEqual(got.returncode, 0)
        r = self.records()[0]
        self.assertEqual(r['status'], 'failed')
        self.assertIn('timed out', r['reason'])
        self.assertEqual(self.calls('lvremove'), [f'lvremove -q -y -- pve/{r["id"]}'], 'lvs said it was there, with the tag: removed')

    def test_an_lv_that_is_there_already_or_without_the_tag_is_never_removed(self):
        """F1 of #34: lvcreate fails with "already exists": the existing LV is left alone. And an LV without the tag is never removed."""
        self.answer_start('lvs --noheadings -o lv_name -- pve/sf-preupdate-', '  sf-preupdate-x\n', rc=0)
        (self.d / 'rc' / 'lvcreate').write_text('5')
        self.run_it('pre', 'manual')
        self.assertIn('already there', self.records()[-1]['reason'])
        self.assertEqual((self.calls('lvcreate'), self.calls('lvremove')), ([], []))
        self.answer_start('lvs --noheadings -o lv_name -- pve/sf-preupdate-', rc=5)
        self.answer_start('lvs --noheadings -o lv_tags -- ', '  other-tag\n')
        self.run_it('pre', 'manual')
        self.assertEqual(self.records()[-1]['status'], 'failed')
        self.assertEqual(len(self.calls('lvcreate')), 1)
        self.assertEqual(self.calls('lvremove'), [], 'no storageforge-preupdate tag: not ours to remove')


class ToolBtrfs(Stand):
    """btrfs and snapper against stand-ins."""
    BACKEND, DETECTED = 'btrfs', {'fstype': 'btrfs'}

    def setUp(self):
        super().setUp()
        self.answer('findmnt -no FSTYPE /', 'btrfs\n')
        (self.root / 'etc').mkdir()
        (self.root / 'etc' / 'os-release').write_text('ID=arch\n')

    def free(self, pct):
        self.stub('df', f'#!/bin/bash\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted on\\n/dev/x 100 1 99 {100 - pct}%% /\\n"\n')

    def test_a_read_only_snapshot_in_the_root_and_its_removal(self):
        self.free(60)
        self.assertEqual(self.run_it('pre', 'pacman').returncode, 0)
        r = self.records()[0]
        self.assertEqual((r['status'], r['name']), ('ok', f'/.sf-preupdate/{r["id"]}'))
        self.assertEqual(self.calls('btrfs'), [f'btrfs subvolume snapshot -r {self.root}/ {self.root}/.sf-preupdate/{r["id"]}'])
        self.assertTrue((self.root / '.sf-preupdate' / r['id']).is_dir())
        self.write_conf(keep_last=1)
        old = self.state / 'snaps' / r['id']
        os.utime(old, (time.time() - 3600, time.time() - 3600))
        new = 'sf-preupdate-29991231-000000'
        (self.state / 'snaps' / new).write_text(f'btrfs\t/.sf-preupdate/{new}\t{int(time.time())}\t\t\n')
        self.run_it('prune')
        self.assertIn(f'btrfs subvolume delete -- {self.root}/.sf-preupdate/{r["id"]}', self.calls('btrfs'))
        self.assertFalse((self.root / '.sf-preupdate' / r['id']).exists())

    def test_no_room(self):
        self.free(5)
        self.run_it('pre', 'pacman')
        self.assertEqual((self.records()[0]['status'], self.calls('btrfs')), ('skipped', []))

    def test_snapper_pre_and_post(self):
        self.free(60)
        self.write_conf(backend='snapper', detected={'fstype': 'btrfs', 'snapper_config': 'root'})
        self.stub('snapper', f'#!/bin/bash\nprintf "snapper %s\\n" "$*" >>{self.d}/calls\ncase " $* " in *" --type pre "*) echo 41 ;; *" --type post "*) echo 42 ;; esac\n')
        self.assertEqual(self.run_it('pre', 'pacman').returncode, 0)
        r = self.records()[0]
        self.assertEqual((r['status'], r['name'], r['pre']), ('ok', 'root#41', '41'))
        self.run_it('post', 'pacman')
        self.assertEqual(self.records()[-1]['post'], '42')
        self.assertIn('--pre-number 41', self.calls('snapper')[-1])


class ToolRsync(Stand):
    """The file-level copy, for real, from a throwaway tree that stands in for / to a folder, and its restore, run on throwaway trees: the
    restore puts back what the update changed and deletes nothing the copy left out."""
    BACKEND, DETECTED = 'rsync', {'fstype': 'ext4'}

    def setUp(self):
        if not shutil.which('rsync'):
            # CI installs rsync (.forgejo and .github workflows, "Tools the tests call"): there a missing one fails instead of hiding these
            if os.environ.get('CI'):
                self.fail('rsync is missing: CI has to install it, or the restore tests on throwaway trees do not run')
            self.skipTest('needs rsync')
        super().setUp()
        self.answer('findmnt -no FSTYPE /', 'ext4\n')
        self.answer('findmnt -no SOURCE /', '/dev/md2\n')
        self.answer('findmnt -no UUID /', 'root-uuid\n')
        self.answer('findmnt -rn -o TARGET', '/\n/proc\n/run/user/1000\n/home\n')
        r = self.root
        for path, text in {'etc/os-release': 'ID=debian\n', 'etc/fstab': '/dev/md2 / ext4\n', 'etc/app.conf': 'v1\n', 'usr/bin/tool': 'tool v1\n',
                           'srv/media/film.mkv': 'film\n', 'var/lib/vz/images/100/vm-100-disk-0.raw': 'disk\n', 'home/gabe/notes.txt': 'notes\n',
                           'proc/cpuinfo': 'cpu\n', 'swapfile': 'swap\n', 'var/cache/apt/archives/x.deb': 'deb\n'}.items():
            (r / path).parent.mkdir(parents=True, exist_ok=True)
            (r / path).write_text(text)

    def snapshot(self, dest, *, dest_mount=None, boot=False, **policy):
        self.write_conf(copy_dest=str(dest), excludes=['/srv/media'], **policy)
        self.answer(f'findmnt -no TARGET --target {dest}', f'{dest_mount or self.root}\n')
        self.answer(f'findmnt -no SOURCE --target {dest}', '/dev/sdb1\n' if dest_mount else '/dev/md2\n')
        self.answer(f'findmnt -no UUID --target {dest}', 'copy-uuid\n' if dest_mount else 'root-uuid\n')
        self.answer(f'findmnt -no FSTYPE --target {dest}', 'ext4\n')
        if boot:
            self.answer('findmnt -rn -o TARGET', '/\n/proc\n/home\n/boot\n/boot/efi\n')
            self.answer(f'mountpoint -q {self.root}/boot', rc=0)
            self.answer('findmnt -no UUID /boot', 'boot-uuid\n')
        else:
            self.answer(f'mountpoint -q {self.root}/boot', rc=1)
        self.stub('df', '#!/bin/bash\nprintf "Filesystem 1-blocks Used Available Capacity Mounted on\\n/dev/x 1000000 1000 999000 1%% /\\n"\n')
        got = self.run_it('pre', 'apt')
        self.assertEqual(got.returncode, 0, got.stderr)
        [r] = [x for x in self.records() if x['status'] == 'ok']
        self.assertFalse(r['atomic'])
        return r

    def update(self):
        """What an update (and the host's life) does after the copy: changes system files, adds one, and writes data the copy left out."""
        r = self.root
        (r / 'etc/app.conf').write_text('v2 broken\n')
        (r / 'usr/bin/new-tool').write_text('added by the update\n')
        (r / 'usr/bin/tool').unlink()
        (r / 'srv/media/new-film.mkv').write_text('recorded after the snapshot\n')
        (r / 'var/lib/vz/images/100/vm-100-disk-0.raw').write_text('the guest kept writing\n')
        (r / 'home/gabe/new.txt').write_text('new\n')

    def restore(self, rec, *, copy_mount=None):
        """Runs the rsync commands of the restore steps, with the rescue system's /mnt standing for this tree's root and /copy for the copy
        disk. Every command is checked to touch only the temporary folder first."""
        host_rec = {'id': rec['id'], 'detail': preupdate._layout(rec.get('layout'))}
        steps = preupdate.rsync_restore(host_rec, {}, target=str(self.root), copy_mount=str(copy_mount or self.tmp / 'copy'))
        cmds = [c for _, _, cs in steps for c in cs if c.startswith('rsync ') and '--dry-run' not in c]
        self.assertTrue(cmds)
        for c in cmds:
            for word in shlex.split(c):
                if word.startswith('/'):
                    self.assertTrue(word.startswith(str(self.tmp)), f'{word} is outside the test folder: {c}')
            got = subprocess.run(['bash', '-c', c], capture_output=True, text=True, timeout=60)
            self.assertEqual(got.returncode, 0, (c, got.stderr))
        return steps

    def assert_restored_and_nothing_lost(self, dest):
        r = self.root
        self.assertEqual((r / 'etc/app.conf').read_text(), 'v1\n', 'a changed file is put back')
        self.assertEqual((r / 'usr/bin/tool').read_text(), 'tool v1\n', 'a removed file is put back')
        self.assertFalse((r / 'usr/bin/new-tool').exists(), 'what the update added is taken off')
        for path, text in (('srv/media/film.mkv', 'film\n'), ('srv/media/new-film.mkv', 'recorded after the snapshot\n'),
                           ('var/lib/vz/images/100/vm-100-disk-0.raw', 'the guest kept writing\n'), ('home/gabe/new.txt', 'new\n'),
                           ('home/gabe/notes.txt', 'notes\n'), ('swapfile', 'swap\n'), ('var/cache/apt/archives/x.deb', 'deb\n')):
            self.assertEqual((r / path).read_text(), text, f'{path}: the copy left it out, so the restore leaves it alone')
        self.assertTrue(any(p.name.startswith('sf-preupdate-') for p in Path(dest).iterdir()), 'the copies themselves are kept')

    def test_a_copy_on_the_root_disk_is_put_back_without_deleting_what_it_left_out(self):
        dest = self.root / 'srv/sysbackup'
        rec = self.snapshot(dest)
        copy = dest / rec['id']
        self.assertEqual((copy / 'etc/app.conf').read_text(), 'v1\n')
        for left_out in ('srv/media/film.mkv', 'var/lib/vz/images/100/vm-100-disk-0.raw', 'home/gabe/notes.txt', 'proc/cpuinfo', 'swapfile', 'srv/sysbackup'):
            self.assertFalse((copy / left_out).exists(), left_out)
        lay = rec['layout']
        self.assertEqual((lay['dest'], lay['dest_mount'], lay['root_uuid'], lay['boot']), ('/srv/sysbackup', '/', 'root-uuid', False))
        for e in ('/srv/media', '/var/lib/vz/images/*', '/swapfile', '/srv/sysbackup', '/home/*'):
            self.assertIn(e, lay['excludes'])
        self.assertNotIn('/run/user/1000/*', lay['excludes'], 'already under /run')
        self.assertEqual(json.loads((dest / f'{rec["id"]}.layout.json').read_text()), lay, 'the layout is kept beside the copy too')
        self.update()
        steps = self.restore(rec)
        text = json.dumps(steps)
        self.assertIn('/dev/disk/by-uuid/root-uuid', text)
        self.assertIn('mdadm --assemble', text)
        self.assertIn(f'{self.root}/srv/sysbackup/{rec["id"]}/', text, 'read from where the rescue system mounted the root')
        self.assert_restored_and_nothing_lost(dest)

    def test_a_copy_on_another_disk_is_read_from_where_the_rescue_system_mounts_it(self):
        disk = self.tmp / 'copydisk'                          # mounted at /srv/backup on the host; in the rescue system at /copy
        dest = disk / 'system'
        dest.mkdir(parents=True)
        rec = self.snapshot(dest, dest_mount=str(disk))
        self.assertEqual((rec['layout']['dest_mount'], rec['layout']['dest_uuid']), (str(disk), 'copy-uuid'))
        self.update()
        steps = self.restore(rec, copy_mount=disk)
        text = json.dumps(steps)
        self.assertIn(f'mount -o ro /dev/disk/by-uuid/copy-uuid {disk}', text)
        self.assertIn(f'{disk}/system/{rec["id"]}/', text)
        self.assert_restored_and_nothing_lost(dest)

    def test_a_boot_of_its_own_is_copied_and_put_back_without_touching_the_esp(self):
        r = self.root
        for path, text in {'boot/vmlinuz-6.8': 'kernel 6.8\n', 'boot/efi/EFI/debian/grubx64.efi': 'esp\n'}.items():
            (r / path).parent.mkdir(parents=True, exist_ok=True)
            (r / path).write_text(text)
        dest = self.root / 'srv/sysbackup'
        rec = self.snapshot(dest, boot=True)
        copy = dest / rec['id']
        self.assertEqual((copy / 'boot/vmlinuz-6.8').read_text(), 'kernel 6.8\n')
        self.assertFalse((copy / 'boot/efi/EFI').exists(), 'the ESP is another filesystem')
        self.assertEqual((rec['layout']['boot'], rec['layout']['boot_excludes']), (True, ['/efi/*']))
        (r / 'boot/vmlinuz-6.8').unlink()
        (r / 'boot/vmlinuz-6.9').write_text('kernel 6.9\n')
        (r / 'boot/efi/EFI/debian/grubx64.efi').write_text('esp, updated\n')
        self.update()
        steps = self.restore(rec)
        self.assertEqual(sorted(p.name for p in (r / 'boot').iterdir()), ['efi', 'vmlinuz-6.8'])
        self.assertEqual((r / 'boot/efi/EFI/debian/grubx64.efi').read_text(), 'esp, updated\n', 'the ESP is left alone')
        self.assertIn('/dev/disk/by-uuid/boot-uuid', json.dumps(steps))
        self.assert_restored_and_nothing_lost(dest)

    def test_the_old_restore_would_have_deleted_what_the_copy_left_out(self):
        """The finding this guards against: with only the fixed skip list, --delete takes the policy's excludes and the copies away."""
        dest = self.root / 'srv/sysbackup'
        rec = self.snapshot(dest)
        self.update()
        ex = [f'--exclude={d}/*' for d in preupdate.COPY_SKIP_DIRS]
        got = subprocess.run(['rsync', '-aHAX', '--numeric-ids', '--delete', '--dry-run', '--itemize-changes', *ex, f'{dest}/{rec["id"]}/', f'{self.root}/'],
                             check=True, capture_output=True, text=True).stdout
        self.assertIn('*deleting   srv/media/film.mkv', got)
        self.assertIn('*deleting   srv/sysbackup/', got)

    def test_a_copy_without_a_layout_is_never_put_back_with_delete(self):
        steps = preupdate.rsync_restore({'id': 'sf-preupdate-20261218-100000', 'detail': {}}, {})
        self.assertNotIn('--delete', json.dumps([c for _, _, cs in steps for c in cs]))
        self.assertIn('without --delete', json.dumps(steps))

    def df(self, size, used, avail):
        self.stub('df', f'#!/bin/bash\nprintf "Filesystem 1-blocks Used Available Capacity Mounted on\\n/dev/x {size} {used} {avail} %s%%%% /\\n" '
                        f'{(used * 100 + size - 1) // size}\n')

    def test_a_first_copy_that_does_not_fit_is_refused(self):
        """T1 of #34: the first copy is the whole root, and it has to fit where it goes."""
        dest = self.tmp / 'small'
        dest.mkdir()
        self.write_conf(copy_dest=str(dest), min_free_pct=0)
        self.answer(f'mountpoint -q {self.root}/boot', rc=1)
        self.df(1000, 900, 100)                     # the root uses 900, the destination has 100 free
        got = self.run_it('pre', 'apt')
        self.assertEqual(got.returncode, 0, got.stderr)
        r = self.records()[-1]
        self.assertEqual(r['status'], 'skipped')
        self.assertIn('a first copy of / takes about 900', r['reason'])
        self.assertEqual(list(dest.iterdir()), [])

    def test_a_later_copy_that_does_not_fit_is_refused_before_it_starts(self):
        """F3 and T1 of #34: a later copy is estimated with rsync's dry run (hard links to the copy before cost nothing), and refused
        when what it adds would leave less than the policy keeps free: it never fills the disk."""
        dest = self.root / 'srv/sysbackup'
        self.write_conf(copy_dest=str(dest), excludes=['/srv/media'], quiesce=['postgresql.service'], min_free_pct=10)
        self.answer(f'mountpoint -q {self.root}/boot', rc=1)
        self.answer(f'findmnt -no TARGET --target {dest}', f'{self.root}\n')
        self.df(10_000_000, 1000, 9_999_000)
        first = self.run_it('pre', 'apt')
        self.assertEqual(self.records()[-1]['status'], 'ok', first.stderr)
        for f in (self.state / 'snaps').iterdir():     # an hour ago: no dedupe
            parts = f.read_text().split('\t')
            f.write_text('\t'.join(parts[:2] + [str(int(parts[2]) - 3600)] + parts[3:]))
        (self.root / 'usr/bin/big').write_bytes(b'x' * 300_000)      # the update to come adds 300 kB
        time.sleep(1.1)
        self.df(1_000_000, 750_000, 250_000)            # 25% free: enough by percentage, not for what the copy adds
        (self.d / 'calls').unlink(missing_ok=True)
        got = self.run_it('pre', 'manual', '--require')
        self.assertEqual(got.returncode, 1, got.stderr)
        r = self.records()[-1]
        self.assertEqual(r['status'], 'skipped')
        self.assertIn('this copy adds about', r['reason'])
        self.assertEqual(self.calls('systemctl'), [], 'refused before any service was stopped')
        self.assertEqual(sorted(p.name for p in dest.iterdir() if p.name.endswith(('.part', '.cut'))), [], 'nothing was started')
        self.df(10_000_000, 1000, 9_999_000)
        self.assertEqual(self.run_it('pre', 'manual').returncode, 0)
        self.assertEqual(self.records()[-1]['status'], 'ok', 'with room, the same copy goes')

    def test_a_partial_copy_on_the_root_filesystem_is_gone_before_the_update_goes_on(self):
        """F3 of #34: on the root filesystem, what a failed copy left is removed before the hook returns, not in the background."""
        dest = self.root / 'srv/sysbackup'
        self.write_conf(copy_dest=str(dest))
        self.answer(f'mountpoint -q {self.root}/boot', rc=1)
        self.answer(f'findmnt -no TARGET --target {dest}', f'{self.root}\n')
        self.df(10_000_000, 1000, 9_999_000)
        self.stub('rsync', '#!/bin/bash\n[[ " $* " == *" --dry-run "* ]] && { echo "Total transferred file size: 10 bytes"; exit 0; }\n'
                           'mkdir -p -- "${@: -1}"; head -c 100000 /dev/zero >"${@: -1}/big"; exit 11\n')
        got = self.run_it('pre', 'apt')
        self.assertEqual(got.returncode, 0)
        self.assertIn('rsync failed (exit 11)', self.records()[-1]['reason'])
        self.assertEqual([p.name for p in dest.iterdir()], [], 'removed at once: no sleep needed')

    def test_quiesced_services_start_again_when_the_copy_runs_out_of_time(self):
        self.write_conf(copy_dest=str(self.root / 'srv/sysbackup'), quiesce=['postgresql.service'], extra=f'SF_DEADLINE={SLOW}\n')
        self.answer(f'mountpoint -q {self.root}/boot', rc=1)
        self.stub('df', '#!/bin/bash\nprintf "Filesystem 1-blocks Used Available Capacity Mounted on\\n/dev/x 1000000 1000 999000 1%% /\\n"\n')
        self.stub('rsync', '#!/bin/bash\n[[ " $* " == *" --dry-run "* ]] && { echo "Number of files: 3"; echo "Total transferred file size: 10 bytes"; exit 0; }\n'
                           'mkdir -p -- "${@: -1}"\nexec sleep 30\n')
        for require, rc in ((False, 0), (True, 1)):
            for f in (self.state / 'snaps').glob('*'):
                f.unlink()
            (self.d / 'calls').unlink(missing_ok=True)
            started = time.monotonic()
            got = self.run_it('pre', 'apt', *(['--require'] if require else []))
            self.assertLess(time.monotonic() - started, 30)
            self.assertEqual(got.returncode, rc, got.stderr)
            self.assertEqual(self.calls('systemctl'), ['systemctl is-active --quiet -- postgresql.service', 'systemctl stop -- postgresql.service',
                                                       'systemctl start -- postgresql.service'])
            self.assertIn('timed out', self.records()[-1]['reason'])
            time.sleep(0.5)
            self.assertEqual([p.name for p in (self.root / 'srv/sysbackup').iterdir() if p.name.endswith(('.part', '.cut'))], [], 'the partial copy is gone')

    def test_a_service_that_will_not_stop_in_time_is_started_again_and_no_copy_is_taken(self):
        self.write_conf(copy_dest=str(self.root / 'srv/sysbackup'), quiesce=['postgresql.service'], extra=f'SF_DEADLINE={SLOW}\n')
        self.stub('df', '#!/bin/bash\nprintf "Filesystem 1-blocks Used Available Capacity Mounted on\\n/dev/x 1000000 1000 999000 1%% /\\n"\n')
        self.stub('systemctl', f'#!/bin/bash\nprintf "systemctl %s\\n" "$*" >>{self.d}/calls\n[[ $1 == stop ]] && exec sleep 30\nexit 0\n')
        got = self.run_it('pre', 'apt')
        self.assertEqual(got.returncode, 0)
        self.assertEqual(self.calls('systemctl')[-1], 'systemctl start -- postgresql.service')
        self.assertEqual(self.records()[-1]['status'], 'failed')


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class RestoreRuns(Base):
    """The restore steps of the atomic backends, run with stand-ins for every command that would change a disk or boot anything: the
    commands are well formed, name the snapshot, and for btrfs the swap works on a throwaway tree."""

    def setUp(self):
        super().setUp()
        self.bin, self.d = self.tmp / 'bin', self.tmp / 'd'
        for p in (self.bin, self.d / 'out', self.d / 'rc'):
            p.mkdir(parents=True)
        for name in LOGGED + ('lvs', 'less'):
            (self.bin / name).write_text(STUB.replace('@D@', str(self.d)).replace('@LOGGED@', ' '.join(LOGGED + ('lvs',))))
            (self.bin / name).chmod(0o755)
        (self.bin / 'btrfs').write_text(BTRFS.replace('@D@', str(self.d)))
        (self.bin / 'btrfs').chmod(0o755)
        for real in ('mv', 'mkdir', 'cp', 'rm', 'sh', 'grep', 'cat', 'tr', 'cut'):      # the only real commands the steps may reach
            os.symlink(shutil.which(real), self.bin / real)

    def run_steps(self, host, sid, inventory, line, target=None):
        self.host(host, inventory)
        preupdate.ingest(self.conn, host, line)
        got = preupdate.restore_steps(self.conn, host, sid, target=str(target or self.tmp / 'mnt'))
        for step in got['steps']:
            for c in step['commands']:
                if c.startswith('#'):
                    continue
                head = shlex.split(c)[0]
                if head not in ('for',):
                    self.assertTrue((self.bin / head).exists(), f'{head} has no stand-in: {c}')
                if (self.bin / head).is_symlink():
                    for word in shlex.split(c)[1:]:
                        if word.startswith('/'):
                            self.assertTrue(word.startswith(str(self.tmp)), f'{word} is outside the test folder: {c}')
                ran = subprocess.run([shutil.which('bash'), '-c', c], capture_output=True, text=True, timeout=30, env={'PATH': str(self.bin)})
                self.assertEqual(ran.returncode, 0, (c, ran.stderr))
        f = self.d / 'calls'
        return f.read_text().splitlines() if f.exists() else []

    def test_zfs(self):
        sid = 'sf-preupdate-20261218-100000'
        calls = self.run_steps('pmx', sid, inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'),
                               rec(sid, 'ok', int(time.time()), name=f'rpool/ROOT/pve-1@{sid}', kernel='6.8.12-4-pve'))
        self.assertIn(f'zfs clone -o mountpoint=/ -o canmount=noauto rpool/ROOT/pve-1@{sid} rpool/ROOT/pve-1-restore-20261218', calls)
        self.assertIn('zpool set bootfs=rpool/ROOT/pve-1-restore-20261218 rpool', calls)
        self.assertIn('proxmox-boot-tool kernel pin 6.8.12-4-pve', calls)
        self.assertIn(f'zfs rollback -r rpool/ROOT/pve-1@{sid}', calls)
        # the rename route: the clone takes the root's own name, so no boot setting has to change (F4 of #34)
        self.assertIn('zfs rename rpool/ROOT/pve-1 rpool/ROOT/pve-1-broken-20261218', calls)
        self.assertIn(f'zfs clone -o mountpoint=/ -o canmount=noauto rpool/ROOT/pve-1-broken-20261218@{sid} rpool/ROOT/pve-1', calls)
        self.assertIn('zfs promote rpool/ROOT/pve-1', calls)

    def test_zfs_clone_names_itself_on_the_command_line_inside_the_clone(self):
        """F4 of #34: the kernel command line has to name the clone in the clone too, or its first proxmox-boot-tool refresh (or
        update-grub) points the boot entries back at the broken root. The edits run here with the real sed, on throwaway trees: the
        clone mounted at the target, and a stand-in for the running root."""
        sid = 'sf-preupdate-20261218-100000'
        live, clone = self.tmp / 'live', self.tmp / 'mnt'
        for root in (live, clone):
            (root / 'etc/kernel').mkdir(parents=True)
            (root / 'etc/default').mkdir(parents=True)
            (root / 'etc/kernel/cmdline').write_text('root=ZFS=rpool/ROOT/pve-1 boot=zfs quiet\n')
            (root / 'etc/default/grub').write_text('GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX="root=ZFS=rpool/ROOT/pve-1 boot=zfs"\nGRUB_CMDLINE_LINUX_DEFAULT="quiet"\n')
        for platform, edited in (('pm apt-get\nplatform proxmox 8.4', ('etc/kernel/cmdline', 'etc/default/grub')), ('pm apt-get', ('etc/default/grub',))):
            host = f'h{len(platform)}'
            self.host(host, inv('zfs', 'rpool/ROOT/pve-1', packages=platform))
            preupdate.ingest(self.conn, host, rec(sid, 'ok', int(time.time()), name=f'rpool/ROOT/pve-1@{sid}', kernel='6.8.12-4-pve'))
            got = preupdate.restore_steps(self.conn, host, sid, target=str(clone))
            [step] = [st for st in got['steps'] if st['title'].startswith('Or roll back by a clone')]
            seds = [c for c in step['commands'] if c.startswith('sed ')]
            self.assertEqual(len(seds), len(edited), seds)
            for c in seds:
                c = c.replace(' /etc/', f' {live}/etc/')
                for word in shlex.split(c)[3:]:
                    self.assertTrue(word.startswith(str(self.tmp)), f'{word} is outside the test folder: {c}')
                subprocess.run(['sed', *shlex.split(c)[1:]], check=True, timeout=30)
            for root in (live, clone):
                for f in edited:
                    text = (root / f).read_text()
                    self.assertIn('root=ZFS=rpool/ROOT/pve-1-restore-20261218', text, (root, f))
                    self.assertNotIn('root=ZFS=rpool/ROOT/pve-1 ', text, (root, f))
            self.assertIn('GRUB_CMDLINE_LINUX="root=ZFS=rpool/ROOT/pve-1-restore-20261218 boot=zfs"', (clone / 'etc/default/grub').read_text(),
                          'a second edit replaces the first, it does not add another root=')
            text = json.dumps(got['steps'])
            self.assertNotIn('update-grub reads bootfs', text)
            self.assertIn('mount -t zfs -o zfsutil rpool/ROOT/pve-1-restore-20261218', text)

    def test_lvm_and_snapper(self):
        sid = 'sf-preupdate-20261218-100000'
        calls = self.run_steps('h1', sid, inv('ext4', '/dev/mapper/pve-root', lvs=LVS_THIN),
                               json.dumps({'id': sid, 'at': int(time.time()), 'backend': 'lvm', 'status': 'ok', 'name': f'pve/{sid}'}))
        self.assertIn(f'lvconvert --merge pve/{sid}', calls)
        (self.d / 'calls').unlink()
        calls = self.run_steps('h2', sid, inv('btrfs', '/dev/nvme0n1p2[/@]', packages='pm pacman', snapshots={'snapper_paths': {'root': '/'}}),
                               json.dumps({'id': sid, 'at': int(time.time()), 'backend': 'snapper', 'status': 'ok', 'name': 'root#41', 'pre': '41'}))
        self.assertIn('snapper -c root undochange 41..0', calls)
        self.assertIn('snapper -c root --ambit classic rollback 41', calls)

    def test_btrfs_swaps_the_subvolume_on_a_throwaway_tree(self):
        sid = 'sf-preupdate-20261218-100000'
        top = self.tmp / 'mnt'                     # the btrfs top level (subvolid=5), as the rescue system mounts it
        (top / '@/etc').mkdir(parents=True)
        (top / '@/etc/app.conf').write_text('v2 broken\n')
        (top / f'@/.sf-preupdate/{sid}/etc').mkdir(parents=True)
        (top / f'@/.sf-preupdate/{sid}/etc/app.conf').write_text('v1\n')
        calls = self.run_steps('arch', sid, inv('btrfs', '/dev/sda2[/@]'),
                               json.dumps({'id': sid, 'at': int(time.time()), 'backend': 'btrfs', 'status': 'ok', 'name': f'/.sf-preupdate/{sid}'}), target=top)
        self.assertEqual((top / '@/etc/app.conf').read_text(), 'v1\n')
        self.assertEqual((top / '@.broken-20261218/etc/app.conf').read_text(), 'v2 broken\n', 'the broken root is kept to look at')
        self.assertIn(f'mount -o subvolid=5 /dev/sda2 {top}', calls)


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class Updates(unittest.TestCase):
    def test_the_system_updates_deploy_takes_one_first(self):
        from storageforge_index import updates
        body = updates.SCRIPT
        self.assertLess(body.index('sf-preupdate pre updates'), body.index('  upgrade_command\n  if ! upgrade'))
