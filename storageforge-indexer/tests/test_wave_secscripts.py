"""The clean room, compliance per profile, btrfs retention and the blast radius, as they behave. The clean-room script runs against
stand-ins for mount, zfs, podman, docker, virsh and qemu-img that keep their state in files, so a test can see what was started,
under which name, and that --remove takes it down before it unmounts. Routes go through Flask's test client."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from test_security import Base
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_security import Base
from storageforge_index import security
from storageforge_index import secscripts as sx
from storageforge_index.db import Database

REAL_TOUCH = shutil.which('touch')

# A mount table in $FAKE/mounted, one mount point a line. The write test of a read-only mount fails, as it would on the host.
STANDINS = {
    'mountpoint': '[[ -e $FAKE/mounted ]] && grep -qxF -- "${@: -1}" "$FAKE/mounted"',
    'mount': 'echo "mount $*" >>"$LOG"; a=("$@"); echo "${a[-1]}" >>"$FAKE/mounted"',
    'umount': 'echo "umount $*" >>"$LOG"; grep -vxF -- "${@: -1}" "$FAKE/mounted" >"$FAKE/m.x"; mv "$FAKE/m.x" "$FAKE/mounted"',
    'touch': f'case "$*" in *.sf-write-test*) exit 1 ;; esac; exec {REAL_TOUCH} "$@"',
    'zfs': 'echo "zfs $*" >>"$LOG"; case $1 in list) echo "${@: -1}" ;; get) echo "$ZFS_MP" ;; esac; exit 0',
    # containers in $FAKE/podman: id name label running
    'podman': r'''echo "podman $*" >>"$LOG"
st=$FAKE/podman; touch "$st"
case $1 in
  ps) k=${4#label=storageforge.cleanroom=}; awk -v k="$k" '$3 == k {print $1}' "$st" ;;
  run) name= label=; while (($#)); do case $1 in --name) name=$2; shift ;; --label) label=${2#storageforge.cleanroom=}; shift ;; esac; shift; done
       echo "c$(wc -l <"$st") $name $label ${PODMAN_RUNNING:-true}" >>"$st" ;;
  inspect) awk -v n="${@: -1}" '$2 == n {print $4}' "$st" ;;
  rm) t=${@: -1}; awk -v t="$t" '$1 != t && $2 != t' "$st" >"$st.x"; mv "$st.x" "$st" ;;
  logs) echo "nginx: no configuration file" ;;
esac
exit 0''',
    'docker': 'echo "docker $*" >>"$LOG"; exit 0',
    # one VM, $VIRSH_VM, defined by $FAKE/vm.xml; the transient domain that runs is named in $FAKE/running
    'virsh': r'''echo "virsh $*" >>"$LOG"
args=(); for a in "$@"; do [[ $a == -- ]] || args+=("$a"); done; set -- "${args[@]}"
case $1 in
  dominfo) [[ $2 == "${VIRSH_VM:-}" ]] ;;
  dumpxml) cat "$FAKE/vm.xml" ;;
  create) cp "$2" "$FAKE/created.xml"; sed -n 's:.*<name>\(.*\)</name>.*:\1:p' "$2" | head -n 1 >"$FAKE/running" ;;
  domstate) [[ -s $FAKE/running && $(cat "$FAKE/running") == "$2" ]] && printf 'running\n\n' ;;
  destroy) rm -f "$FAKE/running" ;;
esac''',
    'qemu-img': 'echo "qemu-img $*" >>"$LOG"; touch "${@: -1}"',
}

VM_XML = """<domain type='kvm'>
  <name>web</name>
  <uuid>6f1c1f0e-0000-4000-8000-000000000001</uuid>
  <metadata><app:info xmlns:app="http://example.invalid/app">x</app:info></metadata>
  <memory unit='KiB'>1048576</memory>
  <devices>
    <disk type='file' device='disk'><driver name='qemu' type='raw'/><source file='@LIVE@/web/root.img'/><target dev='vda' bus='virtio'/></disk>
    <disk type='file' device='cdrom'><source file='/iso/install.iso'/><target dev='sda' bus='sata'/><readonly/></disk>
    <interface type='bridge'><source bridge='br0'/><model type='virtio'/></interface>
    <hostdev mode='subsystem' type='usb'><source><vendor id='0x1234'/></source></hostdev>
    <graphics type='vnc' port='5901' autoport='no' listen='127.0.0.1'/>
  </devices>
</domain>
"""


def key_of(mount: str) -> str:
    return hashlib.sha256(mount.encode()).hexdigest()[:12]


class StandIns:
    """A bin of stand-ins on PATH, a root for $STATE, and a mount point that is a plain folder."""

    def make_standins(self, tmp: Path):
        self.fake, self.bin, self.root = tmp / 'fake', tmp / 'bin', tmp / 'root'
        for d in (self.fake, self.bin, self.root):
            d.mkdir(parents=True, exist_ok=True)
        self.log = tmp / 'log'
        self.log.write_text('')
        for name, body in STANDINS.items():
            (self.bin / name).write_text('#!/bin/bash\n' + body + '\n')
            (self.bin / name).chmod(0o755)
        self.mnt = str(tmp / 'mnt' / 'cr')
        self.live = tmp / 'live' / 'vms'
        self.live.mkdir(parents=True)
        self.crdir = self.root / 'var/lib/storageforge/security/cleanroom' / key_of(self.mnt)
        return {'PATH': f'{self.bin}:{os.environ["PATH"]}', 'FAKE': str(self.fake), 'LOG': str(self.log), 'SF_SEC_ROOT': str(self.root),
                'ZFS_MP': str(self.live), 'VIRSH_VM': 'web', 'SF_CLEANROOM_SETTLE': '0'}

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def first(self, prefix: str) -> int:
        return next(i for i, line in enumerate(self.calls()) if line.startswith(prefix))

    def containers(self) -> list[list[str]]:
        p = self.fake / 'podman'
        return [line.split() for line in p.read_text().splitlines()] if p.exists() else []


class CleanRoomScript(StandIns, unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=os.environ.get('SF_TEST_TMP')))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.env = {**os.environ, **self.make_standins(self.tmp)}

    def run_room(self, *args, kind='', target='', snap='tank/vms@clean', env=None):
        script = sx.cleanroom_script(snap, self.mnt, kind, target)
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True).returncode, 0)
        r = subprocess.run(['bash', '-c', script, 'cleanroom', *args], capture_output=True, text=True, timeout=60, env={**self.env, **(env or {})})
        return r.returncode, r.stdout + r.stderr

    # ── a container ──
    def test_a_container_is_named_after_the_mount_and_removed_before_the_unmount(self):
        name = f'sf-cleanroom-{key_of(self.mnt)}'
        rc, out = self.run_room('--apply', kind='container', target='nginx:1.27')
        self.assertEqual(rc, 0, out)
        self.assertIn(f'CLEANROOM_WORKLOAD container nginx:1.27 {name}', out)
        run = self.calls()[self.first('podman run')]
        for part in (f'--name {name}', f'--label storageforge.cleanroom={key_of(self.mnt)}', '--network none', '--read-only', f'-v {self.mnt}:/cleanroom:ro', '-- nginx:1.27'):
            self.assertIn(part, run)
        self.assertNotIn('--rm', run, 'it stays until --remove, not until a timer runs out')
        self.assertEqual([c[1] for c in self.containers()], [name])
        self.assertLess(self.first('mount '), self.first('podman run'), 'the snapshot is mounted before anything boots against it')

        rc, out = self.run_room('--remove')
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.containers(), [], 'the clean-room container is gone')
        self.assertLess(self.first('podman rm -f'), self.first('umount'), 'the container lets go of the mount before it is unmounted')
        self.assertNotIn(self.mnt, (self.fake / 'mounted').read_text())

    def test_a_second_boot_replaces_the_first_instead_of_adding_one(self):
        self.assertEqual(self.run_room('--apply', kind='container', target='nginx:1.27')[0], 0)
        rc, out = self.run_room('--apply', kind='container', target='nginx:1.27')
        self.assertEqual(rc, 0, out)
        self.assertIn('already mounted', out)
        self.assertEqual(len(self.containers()), 1)

    def test_a_container_that_stops_on_its_own_is_a_failure_with_its_last_lines(self):
        rc, out = self.run_room('--apply', kind='container', target='nginx:1.27', env={'PODMAN_RUNNING': 'false'})
        self.assertEqual(rc, 1, out)
        self.assertIn('stopped on its own', out)
        self.assertIn('nginx: no configuration file', out)
        self.assertNotIn('CLEANROOM_WORKLOAD', out)
        self.assertEqual(self.containers(), [])

    def test_a_report_boots_nothing(self):
        rc, out = self.run_room(kind='container', target='nginx:1.27')
        self.assertEqual(rc, 0, out)
        self.assertIn('boot the container nginx:1.27', out)
        self.assertFalse(any(c.startswith(('podman run', 'mount ')) for c in self.calls()))

    # ── a VM ──
    def vm(self, disk_under_live=True):
        (self.fake / 'vm.xml').write_text(VM_XML.replace('@LIVE@', str(self.live) if disk_under_live else '/elsewhere'))
        Path(self.mnt, 'web').mkdir(parents=True)
        Path(self.mnt, 'web', 'root.img').write_text('the disk as the snapshot has it')

    def test_a_vm_boots_from_overlays_over_the_snapshot_with_no_network_and_goes_away_on_remove(self):
        self.vm()
        name = f'sf-cleanroom-{key_of(self.mnt)}'
        rc, out = self.run_room('--apply', kind='vm', target='web')
        self.assertEqual(rc, 0, out)
        self.assertIn(f'CLEANROOM_WORKLOAD vm web {name}', out)
        self.assertNotIn('verified', out)
        dom = ET.parse(self.fake / 'created.xml').getroot()
        self.assertEqual(dom.findtext('name'), name)
        self.assertIsNone(dom.find('uuid'), 'a uuid of its own: the real VM keeps its own')
        self.assertEqual(dom.findall('devices/interface'), [], 'no network interface')
        self.assertEqual(dom.findall('devices/hostdev'), [])
        disk = next(d for d in dom.findall('devices/disk') if d.get('device') == 'disk')
        overlay = str(self.crdir / 'vda.qcow2')
        self.assertEqual((disk.find('source').get('file'), disk.find('driver').get('type')), (overlay, 'qcow2'))
        self.assertTrue(Path(overlay).exists())
        self.assertIn(f'qemu-img create -q -f qcow2 -F raw -b {self.mnt}/web/root.img {overlay}', self.calls())
        cdrom = next(d for d in dom.findall('devices/disk') if d.get('device') == 'cdrom')
        self.assertEqual(cdrom.find('source').get('file'), '/iso/install.iso', 'read-only media stay as they are')
        fs = dom.find('devices/filesystem')
        self.assertEqual((fs.find('driver').get('type'), fs.find('source').get('dir'), fs.find('target').get('dir')), ('virtiofs', self.mnt, 'cleanroom'))
        self.assertEqual(dom.find('memoryBacking/access').get('mode'), 'shared', 'virtiofs needs shared memory')
        self.assertIsNone(dom.find('devices/graphics').get('port'), 'the console port is not the real VM\'s')
        self.assertEqual((self.fake / 'running').read_text().strip(), name)

        rc, out = self.run_room('--remove')
        self.assertEqual(rc, 0, out)
        self.assertFalse((self.fake / 'running').exists(), 'the transient VM is destroyed')
        self.assertFalse(self.crdir.exists(), 'its overlays are deleted')
        self.assertLess(self.first(f'virsh destroy -- {name}'), self.first('umount'))

    def test_a_vm_disk_the_snapshot_does_not_hold_stops_the_boot(self):
        self.vm(disk_under_live=False)
        rc, out = self.run_room('--apply', kind='vm', target='web')
        self.assertEqual(rc, 1, out)
        self.assertIn('the clean room boots only from the snapshot', out)
        self.assertFalse(any(c.startswith(('virsh create', 'qemu-img')) for c in self.calls()))
        self.assertFalse(self.crdir.exists())

    def test_a_vm_needs_a_zfs_snapshot_and_a_vm_that_exists(self):
        self.vm()
        snapdir = self.tmp / 'btrfs-snap'
        snapdir.mkdir()
        rc, out = self.run_room('--apply', kind='vm', target='web', snap=str(snapdir))
        self.assertEqual(rc, 1, out)
        self.assertIn('only from a ZFS snapshot', out)
        rc, out = self.run_room(kind='vm', target='nope')
        self.assertEqual(rc, 1, out)
        self.assertIn('VM nope not found', out)
        self.assertFalse(any(c.startswith('mount ') for c in self.calls()), 'checked before anything is mounted')


class CleanRoomRoute(StandIns, Base):
    """The route the Clean room card posts to, with the run going through the stand-ins."""

    def setUp(self):
        super().setUp()
        self.env.update(self.make_standins(self.tmp / 'cr'))
        self.env['PATH'] = f'{self.tmp / "cr" / "bin"}:{self.env["PATH"]}'

    def test_the_card_boots_a_container_and_takes_it_down(self):
        body = {'host': 'nas', 'snapshot': 'tank/shares@s1', 'mount': self.mnt, 'boot_kind': 'container', 'boot_target': 'nginx:1.27'}
        pre = self.post('/api/security/incident/clean-room', **body, mode='preview').get_json()
        self.assertIn("BOOT_KIND=container BOOT_TARGET=nginx:1.27", pre['script'])
        r = self.post('/api/security/incident/clean-room', **body, mode='apply')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        got = r.get_json()
        self.assertTrue(got['ok'], got.get('output'))
        self.assertEqual(got['booted'], {'kind': 'container', 'target': 'nginx:1.27', 'name': f'sf-cleanroom-{key_of(self.mnt)}'})
        self.assertEqual(len(self.containers()), 1)
        r = self.post('/api/security/incident/clean-room', host='nas', snapshot='tank/shares@s1', mount=self.mnt, mode='apply', remove=True)
        self.assertTrue(r.get_json()['ok'], r.get_json().get('output'))
        self.assertEqual(self.containers(), [])

    def test_a_target_that_is_not_an_image_or_vm_name_is_refused(self):
        r = self.post('/api/security/incident/clean-room', host='nas', snapshot='tank/shares@s1', mount=self.mnt, boot_kind='container', boot_target='x; rm -rf /', mode='preview')
        self.assertEqual(r.status_code, 400)
        r = self.post('/api/security/incident/clean-room', host='nas', snapshot='tank/shares@s1', mount=self.mnt, boot_kind='container', boot_target='nginx@sha256:' + 'a' * 64, mode='preview')
        self.assertEqual(r.status_code, 200, 'an image pinned by digest is an image')


class BlastRadiusWorkloads(unittest.TestCase):
    """What the incident view's table shows, and what its Boot in clean room button needs."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = Database(f'sqlite:///{self.tmp}/br.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, inventory_json) VALUES ('nas', '10.0.0.5', 22, '{}')")
        self.hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas'")
        self.conn.execute("INSERT INTO mounts (host_id, mount_point, filesystem_type, scan_state) VALUES (:h, '/tank/data', 'zfs', 'indexed')", {'h': self.hid})
        self.conn.execute("INSERT INTO security_events (uuid, host, kind, severity, occurred_at, received_at, via, summary) VALUES ('u1', 'nas', 'canary_tripped', 'crit', 1000, 1000, 'sentinel', 'decoy touched')")

    def test_entries_carry_kind_paths_and_what_the_clean_room_boots(self):
        from storageforge_index import inframeasure
        self.conn.execute("""INSERT INTO docker_hosts (host_id, engine, access, root_dir, containers_json, volumes_json, compose_json, updated_at)
                             VALUES (:h, 'docker', 'direct', '/var/lib/docker', :c, '[]', '[]', 1000)""",
                          {'h': self.hid, 'c': json.dumps([{'name': 'worker', 'image': 'nginx:1.27', 'state': 'running', 'labels': {},
                                                             'mounts': [{'type': 'bind', 'source': '/tank/data/uploads', 'dest': '/data', 'rw': True}]}])})
        reading = {'libvirt': [{'name': 'web', 'state': 'running', 'disks': [{'device': 'disk', 'source': '/tank/data/vms/web.qcow2', 'target': 'vda', 'format': 'qcow2'}]}]}
        orig = inframeasure.reading
        inframeasure.reading = lambda conn, host, *a, **k: reading if host == 'nas' else None
        self.addCleanup(setattr, inframeasure, 'reading', orig)
        got = {w['name']: w for w in security.blast_radius(self.conn, 'nas', at=1000)['affected_workloads']}
        self.assertEqual(set(got), {'worker', 'web'})
        for w in got.values():
            self.assertTrue({'name', 'kind', 'paths', 'runtime', 'image'} <= set(w), w)
        self.assertEqual((got['worker']['kind'], got['worker']['image'], got['worker']['paths']), ('container', 'nginx:1.27', ['/tank/data/uploads']))
        self.assertEqual((got['web']['kind'], got['web']['runtime'], got['web']['paths']), ('vm', 'libvirt', ['/tank/data/vms/web.qcow2']), 'a VM\'s disk files, not the text of a dict')


class ComplianceProfiles(Base):
    """A preset or custom profile changes the script that is downloaded and the one Set the baseline runs, not only the score."""

    def section(self, out: str, title: str) -> str:
        part = out.split(f'== {title} ==', 1)[1]
        return part.split('\n== ', 1)[0]

    def run_script(self, text: str) -> str:
        r = self.sh(text)
        return (r.stdout + r.stderr).decode()

    def test_a_preset_waives_what_it_drops_in_the_downloaded_script(self):
        r = self.client.get('/api/security/compliance/script?host=nas&profile=preset:tier-3-lab')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        preset = r.get_data(as_text=True)
        base = self.client.get('/api/security/compliance/script?host=nas&profile=cis-l1').get_data(as_text=True)
        self.assertNotEqual(preset, base)
        out = self.run_script(preset)
        self.assertIn('waived for profile', self.section(out, 'File integrity baseline'), 'tier-3-lab drops aide')
        self.assertNotIn('waived', self.section(out, 'Kernel settings'), 'and keeps the rest of cis-l1')
        self.assertNotIn('waived', self.section(self.run_script(base), 'File integrity baseline'), 'cis-l1 itself checks aide')

    def test_a_custom_profile_waives_its_dropped_control_and_runs_what_it_adds(self):
        r = self.post('/api/security/profiles', name='nas-room', base='cis-l2', overrides={'drop': ['mac']})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        out = self.run_script(self.client.get('/api/security/compliance/script?host=nas&profile=custom:nas-room').get_data(as_text=True))
        self.assertIn('waived for profile', self.section(out, 'Mandatory access control'))
        self.assertNotIn('waived', self.section(out, 'Quarantine table'))
        self.post('/api/security/profiles', name='lab-plus', base='cis-l1', overrides={'add': ['fence']})
        out = self.run_script(self.client.get('/api/security/compliance/script?host=nas&profile=custom:lab-plus').get_data(as_text=True))
        self.assertNotIn('waived', self.section(out, 'Quarantine table'), 'cis-l1 has no fence, the profile adds it')
        self.assertIn('waived for profile', self.section(out, 'Mandatory access control'))

    def test_set_the_baseline_runs_the_profiles_script(self):
        r = self.post('/api/security/compliance/init', host='nas', profile='preset:tier-3-lab', mode='report')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertIn('waived for profile', self.section(r.get_json()['output'], 'File integrity baseline'))
        self.assertEqual(self.post('/api/security/compliance/init', host='nas', profile='custom:nobody', mode='report').status_code, 400)


# Two btrfs filesystems: U1 has @ at / and @home at /home, U2 is mounted whole at /data (and at a folder with a space in its name).
FINDMNT = r"""printf '%s\n' '/ /@ U1' '/home /@home U1' '/data / U2' '/srv/with\x20space / U2'"""
BTRFS = r"""args=(); for a in "$@"; do [[ $a == -- ]] || args+=("$a"); done; set -- "${args[@]}"
echo "btrfs $*" >>"$STUB_LOG"
ro=$STUB_LOG.ro; touch "$ro"
case "$*" in
  "subvolume list -u /") printf '%s\n' 'ID 256 gen 9 top level 5 uuid A path @' 'ID 257 gen 9 top level 5 uuid B path @home' \
      'ID 300 gen 12 top level 5 uuid S1 path @/.snapshots/1/snapshot' 'ID 301 gen 13 top level 5 uuid S2 path @home/.snaps/h1' ;;
  "subvolume list -s -q -u /") printf '%s\n' 'ID 300 gen 12 cgen 12 top level 5 otime 2026-11-30 10:00:00 parent_uuid A uuid S1 path @/.snapshots/1/snapshot' \
      'ID 301 gen 13 cgen 13 top level 5 otime 2026-11-30 11:00:00 parent_uuid B uuid S2 path @home/.snaps/h1' ;;
  "subvolume list -u /data") printf '%s\n' 'ID 256 gen 5 top level 5 uuid L path live' 'ID 260 gen 6 top level 5 uuid X1 path snaps/live-1' \
      'ID 261 gen 7 top level 5 uuid X2 path snaps/live-2' 'ID 262 gen 8 top level 5 uuid X3 path snaps/.sf-incident-20261130' ;;
  "subvolume list -s -q -u /data") printf '%s\n' 'ID 260 gen 6 cgen 6 top level 5 otime 2026-11-01 01:00:00 parent_uuid L uuid X1 path snaps/live-1' \
      'ID 261 gen 7 cgen 7 top level 5 otime 2026-11-02 01:00:00 parent_uuid L uuid X2 path snaps/live-2' \
      'ID 262 gen 8 cgen 8 top level 5 otime 2026-11-03 01:00:00 parent_uuid - uuid X3 path snaps/.sf-incident-20261130' ;;
  "subvolume show "*) exit 0 ;;
  "property get -ts "*" ro") if grep -qxF -- "$4" "$ro"; then echo ro=true; else echo ro=false; fi ;;
  "property set -ts "*" ro true") echo "$4" >>"$ro" ;;
esac
exit 0"""


class BtrfsRetention(Base):
    """A /path retention policy holds btrfs snapshots: the measurement lists them with what each was taken of, and the hold makes the newest read-only."""

    def setUp(self):
        super().setUp()
        for name, body in (('findmnt', FINDMNT), ('btrfs', BTRFS)):
            (self.bin / name).write_text('#!/bin/bash\n' + body + '\n')
            (self.bin / name).chmod(0o755)

    def test_the_measurement_lists_btrfs_snapshots_with_absolute_paths_and_parents(self):
        self.measure()
        got = {b['path']: b for b in security.measurement(self.conn, 'nas')['btrfs_snapshots']}
        self.assertEqual(got['/.snapshots/1/snapshot']['parent'], '/', '@ is mounted at /')
        self.assertEqual(got['/home/.snaps/h1']['parent'], '/home')
        self.assertEqual(got['/data/snaps/live-2']['parent'], '/data/live')
        self.assertLess(got['/data/snaps/live-1']['created'], got['/data/snaps/live-2']['created'])
        self.assertIsNone(got['/data/snaps/.sf-incident-20261130']['parent'])
        self.assertEqual(sum(1 for c in self.log.read_text().splitlines() if c == 'btrfs subvolume list -u /data'), 1, 'a filesystem mounted twice is listed once')

    def test_a_path_policy_holds_the_newest_btrfs_snapshot_by_making_it_read_only(self):
        self.measure()
        r = self.post('/api/security/worm/policies', host='nas', pattern='/data/*', days=30)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        got = self.post('/api/security/worm/policies/apply', host='nas', mode='preview').get_json()
        self.assertEqual([(t['snapshot'], t['dataset']) for t in got['targets']], [('/data/snaps/live-2', '/data/live')])
        r = self.post('/api/security/worm/policies/apply', host='nas', mode='apply')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(r.get_json()['ok'], r.get_json())
        self.assertEqual(self.conn.all('SELECT snapshot, filesystem FROM security_retention_holds'), [('/data/snaps/live-2', 'btrfs')])
        self.assertIn('/data/snaps/live-2', Path(str(self.log) + '.ro').read_text().splitlines(), 'made read-only on the host')
        self.assertEqual(self.post('/api/security/worm/policies/apply', host='nas', mode='preview').get_json()['targets'], [], 'held once')

    def test_a_zfs_pattern_does_not_reach_btrfs_and_a_path_pattern_matches_only_what_it_names(self):
        self.measure()
        self.post('/api/security/worm/policies', host='nas', pattern='tank/*', days=30)
        self.post('/api/security/worm/policies', host='nas', pattern='/home', days=7)
        got = self.post('/api/security/worm/policies/apply', host='nas', mode='preview').get_json()
        self.assertEqual([t['snapshot'] for t in got['targets']], ['/home/.snaps/h1'])


# securityview.js's incident view, run by node against a DOM just large enough for el(), text() and button(). The page posts through
# secPost, which is replaced here so the test sees each body the Clean room card would send.
INCIDENT_JS = r"""
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
class Node {}
class El extends Node {
  constructor(tag, attrs = {}) { super(); this.tag = tag; this.attrs = attrs; this.children = []; this.value = ''; this._text = ''; }
  append(...k) { for (const c of k) if (c !== null && c !== undefined && c !== '') this.children.push(typeof c === 'string' ? Object.assign(new El('#text'), { _text: c }) : c); }
  prepend(...k) { this.children.unshift(...k); }
  replaceChildren(...k) { this.children = []; this.append(...k); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  get childElementCount() { return this.children.length; }
  scrollIntoView() {} focus() {} addEventListener() {}
}
const el = (tag, attrs, ...kids) => { const e = new El(tag, attrs || {}); e.append(...kids); if (tag === 'select' && kids[0]) e.value = kids[0].value; return e; };
const text = (tag, s, cls) => Object.assign(el(tag, cls ? { class: cls } : {}), { _text: String(s) });
const button = (label, fn, cls) => Object.assign(text('button', label, cls), { click: fn });
class Option extends El { constructor(label, value) { super('option'); this._text = label; this.value = value; } }
const posts = [];
const ctx = { Node, el, text, button, Option, console, encodeURIComponent, can: () => true, fmtTime: String, fmtAgo: String,
              getJSON: async () => JSON.parse(process.argv[3]), S: { host: 'nas' } };
vm.createContext(ctx);
vm.runInContext(readFileSync(process.argv[2], 'utf8'), ctx);
ctx.secPost = async (path, body) => { posts.push({ path, body }); return null; };
const all = (n, f, acc = []) => { if (f(n)) acc.push(n); for (const c of n.children || []) all(c, f, acc); return acc; };
const page = await ctx.secIncident('nas');
const rows = all(page, (n) => n.attrs?.class === 'sec-row').filter((r) => r.textContent.includes('/tank/data') || r.textContent.includes('lxc'));
const out = { rows: rows.map((r) => ({ text: r.textContent, boot: all(r, (n) => n.tag === 'button' && n._text === 'Boot in clean room').length })) };
const press = async (root, label) => { const b = all(root, (n) => n.tag === 'button' && n._text === label)[0]; await b.click(); };
const room = all(page, (n) => n.tag === 'section' && n.children[0]?._text === 'Clean room')[0];
await press(rows.find((r) => r.textContent.startsWith('worker')), 'Boot in clean room');
await press(room, 'Mount it, and boot what is chosen');
await press(rows.find((r) => r.textContent.startsWith('web')), 'Boot in clean room');
await press(room, 'Show script');
await press(room, 'Take it down');
out.posts = posts;
console.log(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which('node'), 'needs node')
class IncidentViewInNode(unittest.TestCase):
    def test_the_table_shows_kind_and_paths_and_its_boot_button_fills_the_clean_room(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / 'incident.mjs').write_text(INCIDENT_JS)
        blast = {'incident_at': 1000, 'scan_at': None, 'rpo_seconds': None, 'newest_hold': {'snapshot': 'tank/data@hourly'}, 'affected_workloads': [
            {'name': 'worker', 'kind': 'container', 'runtime': 'docker', 'image': 'nginx:1.27', 'paths': ['/tank/data/uploads', '/tank/data/cache']},
            {'name': 'web', 'kind': 'vm', 'runtime': 'libvirt', 'image': None, 'paths': ['/tank/data/vms/web.qcow2']},
            {'name': 'ct', 'kind': 'instance', 'runtime': 'lxc', 'image': None, 'paths': []}]}
        js = Path(security.__file__).parent / 'static' / 'securityview.js'
        r = subprocess.run(['node', str(tmp / 'incident.mjs'), str(js), json.dumps(blast)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        rows = {row['text'].split('Kind')[0]: row for row in got['rows']}
        self.assertIn('container, docker', rows['worker']['text'])
        self.assertIn('/tank/data/uploads, /tank/data/cache', rows['worker']['text'])
        self.assertIn('vm, libvirt', rows['web']['text'])
        self.assertEqual({k: v['boot'] for k, v in rows.items()}, {'worker': 1, 'web': 1, 'ct': 0}, 'an LXC instance cannot boot in the clean room')
        posts = [p['body'] for p in got['posts'] if p['path'] == '/api/security/incident/clean-room']
        self.assertEqual(posts[0], {'host': 'nas', 'snapshot': 'tank/data@hourly', 'mount': '/mnt/sf-cleanroom', 'boot_kind': 'container', 'boot_target': 'nginx:1.27', 'mode': 'apply'})
        self.assertEqual((posts[1]['boot_kind'], posts[1]['boot_target'], posts[1]['mode']), ('vm', 'web', 'preview'))
        self.assertEqual(posts[2], {'host': 'nas', 'snapshot': 'tank/data@hourly', 'mount': '/mnt/sf-cleanroom', 'mode': 'apply', 'remove': True}, 'taking it down finds what runs by the mount')


if __name__ == '__main__':
    unittest.main()
