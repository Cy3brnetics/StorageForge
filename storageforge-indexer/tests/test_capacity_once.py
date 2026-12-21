"""Each filesystem counts once (capacity.usage, used by capacity.trends, the Datacenter page, the capacity check and the alerts).

Reported on a Datacenter page: one disk of rpi01, exported twice over NFS and mounted three times on rpi02-docker, was in the fleet's used,
total and free three times, and three times in the Largest list. A network mount now counts on the host that holds it; one from a server
that is not scanned counts once fleet-wide, however many exports, binds and clients show it. Btrfs subvolumes and other mounts of one device
count once, a ZFS pool's datasets share its free space, and a mergerfs view over a host's own disks adds nothing."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import time
import unittest

from storageforge_index import capacity, datacenter
from storageforge_index.graph import _remote_host, server_host
from storageforge_index.remote import MountInfo
from storageforge_index.scanner import ScanOptions, plan_mounts
from test_datacenter import Db

G = 1 << 30
DAY = 86400


def fleet(db, conn, rpi01: bool, server: str = 'rpi01', now=None):
    """rpi02 with its own two disks, two NFS mounts of one rpi01 disk (two exports of it) and a bind of one of them, and an SMB share
    of data01, which nobody scans. rpi01 is a scanned host, or not there at all."""
    now = int(now or time.time())
    hosts = [('rpi02', '10.0.0.2')] + ([('rpi01', '10.0.0.1')] if rpi01 else [])
    for name, ip in hosts:
        conn.execute(f"INSERT INTO hosts (hostname, ip_address, ssh_host, ssh_user, inventory_json, last_scanned_at) VALUES (:h, :ip, :h, 'scan', '{{}}', {db.ts(':t')})",
                     {'h': name, 'ip': ip, 't': now - 60})
    hid = dict(conn.all('SELECT hostname, host_id FROM hosts'))
    mounts = [
        ('rpi02', '/', '/dev/mmcblk0p2', 'ext4', '179:2', '/', 64 * G, 20 * G, 'indexed'),
        ('rpi02', '/mnt/storage', '/dev/sda1', 'ext4', '8:1', '/', 2000 * G, 500 * G, 'indexed'),
        ('rpi02', '/mnt/net/rpi01-Backups', f'{server}:/srv/backups', 'nfs4', '0:60', '/', 915 * G, 429 * G, 'skipped'),
        ('rpi02', '/mnt/net/rpi01-storage', f'{server}:/srv/storage', 'nfs4', '0:61', '/', 915 * G, 429 * G + 10 * (1 << 20), 'skipped'),
        ('rpi02', '/mnt/ssd-shared', f'{server}:/srv/storage[/shared]', 'nfs4', '0:61', '/shared', 915 * G, 429 * G + 10 * (1 << 20), 'skipped'),
        ('rpi02', '/mnt/net/data01-tr01', '//data01/tr01', 'cifs', '0:70', '/', 657 * G, 115 * G, 'skipped'),
    ]
    if rpi01:
        mounts += [('rpi01', '/', '/dev/mmcblk0p2', 'ext4', '179:2', '/', 64 * G, 10 * G, 'indexed'),
                   ('rpi01', '/srv', '/dev/sda1', 'ext4', '8:1', '/', 915 * G, 429 * G, 'indexed')]
    for host, mp, src, fs, mm, root, total, used, state in mounts:
        add_mount(conn, hid[host], mp, src, fs, mm, root, total, used, state, [(now - 60, used)])
    nodes = [('rpi02', '/', 'local-only'), ('rpi02', '/mnt/storage', 'unknown'), ('rpi02', '/mnt/net/rpi01-Backups', 'unknown'),
             ('rpi02', '/mnt/net/rpi01-storage', 'unknown'), ('rpi02', '/mnt/ssd-shared', 'unknown'), ('rpi02', '/mnt/net/data01-tr01', 'unknown')]
    if rpi01:
        nodes += [('rpi01', '/', 'unknown'), ('rpi01', '/srv', 'protected')]
    for host, mp, health in nodes:
        conn.execute("INSERT INTO graph_nodes (node_id, kind, label, host, health, props_json, updated_at) VALUES (:n, 'MountPoint', :l, :h, :he, '{}', :t)",
                     {'n': f'mnt:{host}:{mp}', 'l': mp, 'h': host, 'he': health, 't': now})
    return now


def add_mount(conn, host_id, mp, src, fs, majmin, root, total, used, state, readings):
    conn.execute("""INSERT INTO mounts (host_id, mount_point, source, filesystem_type, dev_majmin, fs_root, total_bytes, used_bytes, scan_state)
                    VALUES (:h, :m, :s, :f, :mm, :r, :t, :u, :st)""",
                 {'h': host_id, 'm': mp, 's': src, 'f': fs, 'mm': majmin, 'r': root, 't': total, 'u': used, 'st': state})
    for at, u in readings:
        conn.execute('INSERT INTO mount_usage (host_id, mount_point, at, used_bytes, total_bytes) VALUES (:h, :m, :a, :u, :t)',
                     {'h': host_id, 'm': mp, 'a': at, 'u': u, 't': total})


class NetworkMounts(Db):
    def test_with_the_server_scanned_its_disk_counts_on_it_alone(self):
        now = fleet(self.db, self.conn, rpi01=True, server='rpi01.lan')
        got = datacenter.overview(self.conn, now)
        s = got['storage']
        used, total = (20 + 500 + 115 + 10 + 429) * G, (64 + 2000 + 657 + 64 + 915) * G
        self.assertEqual((s['used'], s['total'], s['free'], s['filesystems']), (used, total, total - used, 5))
        self.assertEqual([(m['host'], m['mount'], m['server'], m['used']) for m in s['largest']],
                         [('rpi02', '/mnt/storage', None, 500 * G), ('rpi01', '/srv', None, 429 * G), ('rpi02', '/mnt/net/data01-tr01', 'data01', 115 * G),
                          ('rpi02', '/', None, 20 * G), ('rpi01', '/', None, 10 * G)])
        by = {h['host']: h for h in got['hosts']}
        self.assertEqual((by['rpi02']['used'], by['rpi02']['total']), (520 * G, 2064 * G), 'its own disks only')
        self.assertEqual((by['rpi01']['used'], by['rpi01']['total']), (439 * G, 979 * G))
        self.assertEqual([(e['mount'], e['server'], e['counted_on']) for e in by['rpi02']['elsewhere']],
                         [('/mnt/net/data01-tr01', 'data01', None), ('/mnt/net/rpi01-Backups', 'rpi01.lan', 'rpi01'),
                          ('/mnt/net/rpi01-storage', 'rpi01.lan', 'rpi01'), ('/mnt/ssd-shared', 'rpi01.lan', 'rpi01')])
        self.assertEqual(by['rpi01']['elsewhere'], [])
        # protection: rpi02's / and /mnt/storage, the data01 share, rpi01's / and /srv. The NFS mounts are rpi01's /srv, counted there
        self.assertEqual(s['protection'], {'protected': 1, 'local-only': 1, 'broken': 0, 'unknown': 3})

    def test_the_server_is_found_by_its_address_too(self):
        now = fleet(self.db, self.conn, rpi01=True, server='10.0.0.1')
        s = datacenter.overview(self.conn, now)['storage']
        self.assertEqual((s['used'], s['filesystems']), ((20 + 500 + 115 + 10 + 429) * G, 5))

    def test_with_the_server_not_scanned_its_disk_counts_once(self):
        now = fleet(self.db, self.conn, rpi01=False)
        got = datacenter.overview(self.conn, now)
        s = got['storage']
        used, total = (20 + 500 + 429 + 115) * G, (64 + 2000 + 915 + 657) * G
        self.assertEqual((s['used'], s['total'], s['free'], s['filesystems']), (used, total, total - used, 4))
        rows = [(m['host'], m['mount'], m['server'], m['used'], m['also']) for m in s['largest']]
        self.assertEqual(rows, [('rpi02', '/mnt/storage', None, 500 * G, []),
                                ('rpi02', '/mnt/net/rpi01-Backups', 'rpi01', 429 * G,
                                 [{'host': 'rpi02', 'mount': '/mnt/net/rpi01-storage'}, {'host': 'rpi02', 'mount': '/mnt/ssd-shared'}]),
                                ('rpi02', '/mnt/net/data01-tr01', 'data01', 115 * G, []),
                                ('rpi02', '/', None, 20 * G, [])])
        h = got['hosts'][0]
        self.assertEqual((h['host'], h['used'], h['total']), ('rpi02', 520 * G, 2064 * G), 'what it mounts from elsewhere is not its own')
        self.assertEqual([e['counted_on'] for e in h['elsewhere']], [None] * 4)
        # protection: / and /mnt/storage, the share, and rpi01's two exports (the bind is of one of them)
        self.assertEqual(s['protection'], {'protected': 0, 'local-only': 1, 'broken': 0, 'unknown': 4})

    def test_a_second_disk_of_the_same_size_on_that_server_is_its_own(self):
        now = fleet(self.db, self.conn, rpi01=False)
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'rpi02'")
        add_mount(self.conn, hid, '/mnt/net/rpi01-other', 'rpi01:/srv/other', 'nfs', '0:80', '/', 915 * G, 300 * G, 'skipped', [(now - 60, 300 * G)])
        fs = [m for m in capacity.trends(self.conn) if m['server'] == 'rpi01']
        self.assertEqual(sorted(m['used'] for m in fs), [300 * G, 429 * G])

    def test_a_client_that_scans_later_still_meets_the_same_disk(self):
        now = fleet(self.db, self.conn, rpi01=False)
        self.conn.execute("INSERT INTO hosts (hostname, ip_address, ssh_host, ssh_user, inventory_json) VALUES ('pc', '10.0.0.3', 'pc', 'scan', '{}')")
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'pc'")
        add_mount(self.conn, hid, '/media/storage', 'rpi01:/srv/storage', 'nfs4', '0:50', '/', 915 * G, 429 * G + 300 * (1 << 20), 'skipped', [(now, 429 * G + 300 * (1 << 20))])
        fs = [m for m in capacity.trends(self.conn) if m['server'] == 'rpi01']
        self.assertEqual(len(fs), 1)
        self.assertEqual((fs[0]['host'], fs[0]['mount'], len(fs[0]['also'])), ('pc', '/media/storage', 3), 'shown at its newest reading')
        self.assertEqual(len(capacity.trends(self.conn, host='rpi02')), 4, "rpi02's own two disks, the share of data01, and rpi01's disk shown at pc")

    def test_where_a_mount_source_names_its_server(self):
        for src, server in (('rpi01:/srv', 'rpi01'), ('//nas/share', 'nas'), ('me@nas:/home/me', 'nas'), ('[fd00::1]:/srv', 'fd00::1'),
                            ('10.0.0.1:/srv/x', '10.0.0.1')):
            self.assertEqual(_remote_host(src), server, src)
        peers = {'rpi01': 'rpi01', '10.0.0.1': 'rpi01'}
        self.assertEqual([server_host(s, peers) for s in ('RPI01', 'rpi01.lan', '10.0.0.1', '10.0.0.9', 'nas')], ['rpi01', 'rpi01', 'rpi01', None, None])


class LocalDuplicates(Db):
    def setUp(self):
        super().setUp()
        self.now = int(time.time())
        self.conn.execute(f"INSERT INTO hosts (hostname, ip_address, ssh_host, ssh_user, inventory_json, last_scanned_at) VALUES ('nas', '10.0.0.9', 'nas', 'scan', '{{}}', {self.db.ts(':t')})",
                          {'t': self.now})
        self.hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas'")

    def add(self, mp, src, fs, majmin, total, used, state='indexed', root='/', readings=None):
        add_mount(self.conn, self.hid, mp, src, fs, majmin, root, total, used, state, readings or [(self.now - 60, used)])

    def test_btrfs_subvolumes_and_one_device_mounted_twice_count_once(self):
        self.add('/', '/dev/sda2[/@]', 'btrfs', '0:30', 1000 * G, 300 * G, root='/@')
        self.add('/home', '/dev/sda2[/@home]', 'btrfs', '0:30', 1000 * G, 300 * G, root='/@home')
        self.add('/data', '/dev/sdb1', 'ext4', '8:17', 4000 * G, 1000 * G)
        self.add('/srv/www', '/dev/sdb1[/www]', 'ext4', '8:17', 4000 * G, 1000 * G, root='/www')
        self.add('/old', '/dev/sdc1', 'ext4', '8:33', 500 * G, 100 * G, state='gone')
        self.add('/data/alias', '/dev/sdb1[/x]', 'ext4', '8:17', 4000 * G, 1000 * G, state='bind-alias', root='/x')
        fs = capacity.trends(self.conn)
        self.assertEqual([(m['mount'], m['used'], m['total'], m['also']) for m in fs],
                         [('/', 300 * G, 1000 * G, [{'host': 'nas', 'mount': '/home'}]),
                          ('/data', 1000 * G, 4000 * G, [{'host': 'nas', 'mount': '/srv/www'}])])
        s = datacenter.overview(self.conn, self.now)
        self.assertEqual((s['storage']['used'], s['storage']['total'], s['storage']['filesystems']), (1300 * G, 5000 * G, 2))
        self.assertEqual((s['hosts'][0]['used'], s['hosts'][0]['total']), (1300 * G, 5000 * G))

    def test_zfs_datasets_share_the_pool_free_space(self):
        t0, t1 = self.now - 10 * DAY, self.now - 60
        self.add('/tank', 'tank', 'zfs', '0:50', 1000 * G, 100 * G, readings=[(t0, 100 * G), (t1, 100 * G)])
        self.add('/tank/media', 'tank/media', 'zfs', '0:51', 1300 * G, 400 * G, readings=[(t0, 300 * G), (t1, 400 * G)])
        fs = capacity.trends(self.conn)
        self.assertEqual(len(fs), 1)
        self.assertEqual((fs[0]['mount'], fs[0]['used'], fs[0]['total'], fs[0]['also']), ('/tank', 500 * G, 1400 * G, [{'host': 'nas', 'mount': '/tank/media'}]),
                         'used added up, the 900 GiB free once')
        self.assertEqual(fs[0]['points'], [[t0, 400 * G], [t1, 500 * G]])

    def test_a_mergerfs_view_adds_nothing(self):
        self.add('/mnt/d1', '/dev/sdb1', 'ext4', '8:17', 4000 * G, 1000 * G)
        self.add('/mnt/d2', '/dev/sdc1', 'ext4', '8:33', 4000 * G, 2000 * G)
        self.add('/mnt/pool', '/mnt/d1:/mnt/d2', 'fuse.mergerfs', '0:90', 8000 * G, 3000 * G)
        s = datacenter.overview(self.conn, self.now)
        self.assertEqual((s['storage']['used'], s['storage']['total'], s['storage']['filesystems']), (3000 * G, 8000 * G, 2))
        self.assertEqual([(e['mount'], e['view']) for e in s['hosts'][0]['elsewhere']], [('/mnt/pool', True)])

    def test_a_reading_with_no_mount_row_counts_as_its_own(self):
        self.conn.execute('INSERT INTO mount_usage (host_id, mount_point, at, used_bytes, total_bytes) VALUES (:h, :m, :a, 5, 10)',
                          {'h': self.hid, 'm': '/x', 'a': self.now - 60})
        self.assertEqual([(m['mount'], m['used'], m['total']) for m in capacity.trends(self.conn)], [('/x', 5, 10)])


class NetworkMountsAreNotIndexed(unittest.TestCase):
    def test_plan_mounts_skips_network_filesystems_by_default(self):
        mounts = [MountInfo('/', '/dev/sda2', 'ext4', majmin='8:2'),
                  *(MountInfo(f'/mnt/{fs}', src, fs, majmin=f'0:{60 + i}') for i, (fs, src) in enumerate(
                      (('nfs', 'nas:/a'), ('nfs4', 'nas:/b'), ('cifs', '//nas/c'), ('smb3', '//nas/d'), ('fuse.sshfs', 'me@nas:/e'))))]
        plans = {p.info.target: p for p in plan_mounts(mounts, ScanOptions())}
        self.assertEqual(plans['/'].action, 'scan')
        for fs in ('nfs', 'nfs4', 'cifs', 'smb3', 'fuse.sshfs'):
            self.assertEqual(plans[f'/mnt/{fs}'].action, 'skip', fs)
            self.assertIn('network filesystem', plans[f'/mnt/{fs}'].reason)
        self.assertEqual(plan_mounts(mounts, ScanOptions(include_network=True))[-1].action, 'scan', 'only when asked for')


if __name__ == '__main__':
    unittest.main()
