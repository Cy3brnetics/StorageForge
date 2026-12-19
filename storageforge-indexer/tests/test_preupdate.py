"""Pre-update snapshots (preupdate.py, issue #22): a snapshot of a host's root before its packages change, on any root filesystem.

What must hold: the scan's root filesystem picks the backend (ZFS dataset, snapper or plain btrfs, thin or classic LVM, a file-level copy
for ext4 and xfs, which is said to be not atomic), and nothing is offered where it cannot work (a container's volume, an appliance, an
image-based system); every policy value is checked before it goes into a root-owned file; the deploy is a dry run or an apply of kind
preupdate like any other, and its apply takes deploy.destructive since retention removes snapshots; the host's records become rows, and
the Health line and the alerts come from them; restore steps exist for every backend and never run; and the host tool, run here under bash
with stand-in zfs, zpool and findmnt, takes one snapshot per update, skips (or stops the update, when told to) when there is no room,
refuses a root that changed, and removes only what retention says.
"""
import json
import os
import re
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


class Detect(unittest.TestCase):
    def test_zfs_root_is_a_snapshot_of_its_dataset(self):
        d = preupdate.detect(inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'))
        self.assertEqual((d['backend'], d['dataset'], d['pool'], d['atomic']), ('zfs', 'rpool/ROOT/pve-1', 'rpool', True))

    def test_a_containers_volume_is_refused(self):
        d = preupdate.detect(inv('zfs', 'rpool/data/subvol-101-disk-0'))
        self.assertIsNone(d['backend'])
        self.assertIn('container', d['why'])

    def test_btrfs_uses_snapper_when_root_has_a_config_and_plain_snapshots_otherwise(self):
        snaps = {'snapper': ['root'], 'snapper_paths': {'root': '/'}}
        d = preupdate.detect(inv('btrfs', '/dev/nvme0n1p2[/@]', packages='pm pacman', snapshots=snaps))
        self.assertEqual((d['backend'], d['snapper_config'], d['subvol']), ('snapper', 'root', '/@'))
        d = preupdate.detect(inv('btrfs', '/dev/nvme0n1p2', options='rw,subvol=/@root', packages='pm pacman'))
        self.assertEqual((d['backend'], d['subvol'], d['device']), ('btrfs', '/@root', '/dev/nvme0n1p2'))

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
        self.assertIn('storageforge ALL=(root) NOPASSWD: /usr/local/sbin/sf-preupdate pre storageforge *', __import__('base64').b64decode(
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

    def test_the_scan_reads_the_records(self):
        self.assertIn("echo '@@preupdate'", remote.INVENTORY_SCRIPT)
        self.assertIn('preupdate', remote.SECTIONS)
        for path in preupdate.SCANNED:
            self.assertIn(path, remote.INVENTORY_SCRIPT)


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

    def test_restore_steps_for_every_backend(self):
        now = int(time.time())
        cases = {
            'zfs': (inv('zfs', 'rpool/ROOT/pve-1', packages='pm apt-get\nplatform proxmox 8.4'), 'rpool/ROOT/pve-1@{}', ['zfs clone', 'proxmox-boot-tool refresh', 'zfs rollback -r']),
            'snapper': (inv('btrfs', '/dev/nvme0n1p2[/@]', packages='pm pacman', snapshots={'snapper_paths': {'root': '/'}},
                            extra=[{'target': '/boot', 'source': '/dev/nvme0n1p1', 'fstype': 'vfat'}]), 'root#41', ['undochange 41..42', 'rollback 41', 'EFI partition']),
            'btrfs': (inv('btrfs', '/dev/sda2[/@]'), '/.sf-preupdate/{}', ['subvolid=5', 'btrfs subvolume snapshot']),
            'lvm': (inv('ext4', '/dev/mapper/pve-root', lvs=LVS_THIN), 'pve/{}', ['lvconvert --merge pve/']),
            'rsync': (inv('ext4', '/dev/md2', extra=[{'target': '/boot', 'source': '/dev/md0', 'fstype': 'ext4'}]), '/mnt/backup/{}', ['rescue', "--exclude='/var/lib/vz/images/*'", '/mnt/boot']),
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


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock'), 'needs bash and flock')
class Tool(unittest.TestCase):
    """sf-preupdate itself, with its paths moved into a temporary folder and stand-in zfs, zpool and findmnt that log what they are asked."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin, self.state = self.tmp / 'bin', self.tmp / 'state'
        self.bin.mkdir()
        (self.tmp / 'free').write_text('50\n')
        (self.tmp / 'root').write_text('zfs rpool/ROOT/pve-1\n')
        fake = {
            'findmnt': f'''#!/bin/bash
read -r fs src < {self.tmp}/root
case "$*" in *"FSTYPE /"*) echo "$fs" ;; *"SOURCE /"*) echo "$src" ;; *) echo "$fs" ;; esac''',
            'zpool': f'#!/bin/bash\necho "1000 $(cat {self.tmp}/free)0"',
            'zfs': f'#!/bin/bash\necho "zfs $*" >> {self.tmp}/calls\n[[ -e {self.tmp}/zfs-fails ]] && {{ echo "cannot create snapshot: out of space" >&2; exit 1; }}\nexit 0',
        }
        for name, text in fake.items():
            (self.bin / name).write_text(text + '\n')
            (self.bin / name).chmod(0o755)
        self.conf = self.tmp / 'preupdate.conf'
        self.write_conf()
        tool = (preupdate.TOOL.replace('PATH=/usr/local/sbin:', f'PATH={self.bin}:/usr/local/sbin:', 1)
                .replace(f'CONF={preupdate.CONF_PATH}', f'CONF={self.conf}').replace(f'STATE={preupdate.STATE}', f'STATE={self.state}')
                .replace('/run/sf-preupdate', str(self.tmp / 'run'))
                .replace('if [[ $(stat -c %u -- "$CONF") != 0 ]]', 'if false'))     # the test's files are not root's
        self.assertNotIn('/run/sf-preupdate', tool)
        self.tool = self.tmp / 'sf-preupdate'
        self.tool.write_text(tool)
        self.tool.chmod(0o755)

    def write_conf(self, **more):
        self.conf.write_text(preupdate.conf_text({'backend': 'zfs', 'detected': {'fstype': 'zfs', 'dataset': 'rpool/ROOT/pve-1'},
                                                  'policy': {**preupdate.DEFAULTS, **more}}))

    def run_it(self, *args, stdin=''):
        return subprocess.run([str(self.tool), *args], input=stdin, capture_output=True, text=True, env={'PATH': os.environ['PATH'], 'HOME': str(self.tmp)})

    def records(self):
        f = self.state / 'records.jsonl'
        return [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []

    def calls(self):
        f = self.tmp / 'calls'
        return f.read_text().splitlines() if f.exists() else []

    def test_one_snapshot_per_update_with_what_it_came_before(self):
        got = self.run_it('pre', 'pacman', stdin='linux\nlinux-firmware\n$(id)\n')
        self.assertEqual(got.returncode, 0, got.stderr)
        [r] = self.records()
        self.assertEqual((r['status'], r['trigger'], r['packages'], r['atomic'], r['backend']), ('ok', 'pacman', ['linux', 'linux-firmware', 'id'], True, 'zfs'))
        self.assertRegex(r['name'], r'^rpool/ROOT/pve-1@sf-preupdate-\d{8}-\d{6}$')
        self.assertEqual(self.calls(), [f'zfs snapshot -- {r["name"]}'])
        self.assertTrue((self.state / 'snaps' / r['id']).exists())
        again = self.run_it('pre', 'storageforge', '--release', 'v0.6.16')
        self.assertEqual((again.returncode, len(self.records())), (0, 1), 'one moments old covers the next')
        self.assertIn('covers this update', again.stderr)
        self.run_it('post', 'pacman')
        self.assertEqual([x['status'] for x in self.records()], ['ok', 'post'])

    def test_no_room_skips_and_stops_the_update_only_when_told(self):
        (self.tmp / 'free').write_text('5\n')
        got = self.run_it('pre', 'apt')
        self.assertEqual((got.returncode, [r['status'] for r in self.records()], self.calls()), (0, ['skipped'], []))
        self.assertIn('15% free', self.records()[0]['reason'])
        self.assertEqual(self.run_it('pre', 'manual', '--require').returncode, 1)
        self.write_conf(block=True)
        self.assertEqual(self.run_it('pre', 'manual').returncode, 1)

    def test_a_changed_root_or_a_failed_snapshot_is_recorded(self):
        (self.tmp / 'root').write_text('zfs rpool/ROOT/pve-2\n')
        got = self.run_it('pre', 'manual')
        self.assertEqual((got.returncode, self.records()[-1]['status'], self.calls()), (0, 'failed', []))
        self.assertIn('deploy the pre-update snapshots again', self.records()[-1]['reason'])
        (self.tmp / 'root').write_text('zfs rpool/ROOT/pve-1\n')
        (self.tmp / 'zfs-fails').write_text('')
        got = self.run_it('pre', 'manual')
        self.assertEqual((got.returncode, self.records()[-1]['status']), (0, 'failed'))
        self.assertIn('out of space', self.records()[-1]['reason'])
        self.assertEqual(list((self.state / 'snaps').iterdir()), [])

    def test_bad_arguments_are_refused(self):
        for args in (('pre', 'yum'), ('pre', 'storageforge', '--release', 'v1; reboot'), ('pre', 'manual', '--now'), ('verify', '../x'), ('rollback',)):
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
        self.assertEqual(self.calls(), [f'zfs destroy -- rpool/ROOT/pve-1@{ids[3]}', f'zfs destroy -- rpool/ROOT/pve-1@{ids[1]}',
                                        f'zfs destroy -- rpool/ROOT/pve-1@{ids[0]}'])
        self.assertEqual(sorted(p.name for p in snaps.iterdir()), sorted([ids[2], ids[4], 'not-ours']))
        self.assertEqual([r['status'] for r in self.records()], ['removed'] * 3)


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class Updates(unittest.TestCase):
    def test_the_system_updates_deploy_takes_one_first(self):
        from storageforge_index import updates
        body = updates.SCRIPT
        self.assertLess(body.index('sf-preupdate pre updates'), body.index('  upgrade_command\n  if ! upgrade'))
