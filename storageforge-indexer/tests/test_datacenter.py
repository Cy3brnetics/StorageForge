"""The Datacenter page (datacenter.py, routes_datacenter.py): the overview the index gives of the estate, locations and notes per machine
(migration 097), who may read and change them, and that a change is in the audit log."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

import dbfactory
from storageforge_index import backup, datacenter, retire, server, users
from storageforge_index.db import Database
from signin import sign_in

PW = 'correct horse battery staple'
DAY = 86400


def lsblk(*disks):
    return {'blockdevices': [{'name': name, 'type': 'disk', 'size': size, 'rota': rota, 'tran': tran, 'model': model} for name, size, rota, tran, model in disks]}


def smart(passed=True, temp=35, hours=1000, realloc=0):
    j = {'smart_status': {'passed': passed}, 'temperature': {'current': temp}, 'power_on_time': {'hours': hours},
         'ata_smart_attributes': {'table': [{'id': 5, 'raw': {'value': realloc}}]}}
    return j


def seed(db, conn, now=None):
    """A small estate: a NAS with two disks and a pool, a workstation, a host whose last scan failed and one never scanned well.
    Used by these tests and by the browser test of the page (test_browser_datacenter.py)."""
    now = int(now or time.time())
    from storageforge_index import health
    report = health.parse_report('## at\n%d\n## smart sda\n%s\n## smart sdb\n%s\n' % (now, json.dumps(smart()), json.dumps(smart(temp=48, realloc=8))))
    hosts = [
        ('nas-01', '10.0.0.10', 'Debian 13', now - 3600, {'lsblk': lsblk(('sda', 4_000_787_030_016, True, 'sata', 'WDC WD40EFRX'), ('sdb', 4_000_787_030_016, True, 'sata', 'WDC WD40EFRX')), 'health': report}),
        ('pc-ws', '10.0.0.20', 'Fedora 43', now - 7200, {'lsblk': lsblk(('nvme0n1', 1_000_204_886_016, False, 'nvme', 'Samsung 990 PRO'))}),
        ('old-box', '10.0.0.30', 'Ubuntu 22.04', now - 30 * DAY, {}),
        ('gone', '10.0.0.40', 'Alpine 3.20', now - 2 * DAY, {}),
    ]
    for name, ip, os_, at, inv in hosts:
        conn.execute(f"INSERT INTO hosts (hostname, ip_address, os_info, ssh_host, ssh_user, inventory_json, last_scanned_at) VALUES (:h, :ip, :os, :h, 'scan', :inv, {db.ts(':t')})",
                     {'h': name, 'ip': ip, 'os': os_, 'inv': json.dumps(inv), 't': at})
    conn.execute(f"INSERT INTO scan_jobs (host, requested_by, status, queued_at, finished_at) VALUES ('gone', 'test', 'failed', {now - DAY}, {now - DAY})")
    conn.execute(f"INSERT INTO scan_jobs (host, requested_by, status, queued_at, finished_at) VALUES ('nas-01', 'test', 'ok', {now - 3600}, {now - 3600})")
    hid = dict(conn.all('SELECT hostname, host_id FROM hosts'))
    for host, mp, total, used0, used1 in (('nas-01', '/srv/tank', 8_000_000_000_000, 4_000_000_000_000, 5_000_000_000_000),
                                          ('pc-ws', '/', 1_000_000_000_000, 300_000_000_000, 310_000_000_000)):
        for at, used in ((now - 10 * DAY, used0), (now - 60, used1)):
            conn.execute('INSERT INTO mount_usage (host_id, mount_point, at, used_bytes, total_bytes) VALUES (:h, :m, :a, :u, :t)',
                         {'h': hid[host], 'm': mp, 'a': at, 'u': used, 't': total})
    for nid, kind, label, host, health_, props in (
            ('pool:nas-01:tank', 'StoragePool', 'tank', 'nas-01', 'unknown', {'type': 'zfs', 'level': 'mirror', 'state': 'ONLINE', 'usable_bytes': 4_000_000_000_000}),
            ('pool:old-box:md0', 'StoragePool', 'md0', 'old-box', 'broken', {'type': 'md', 'level': 'raid1', 'state': 'DEGRADED'}),
            ('mnt:nas-01:/srv/tank', 'MountPoint', '/srv/tank', 'nas-01', 'protected', {}),
            ('mnt:pc-ws:/', 'MountPoint', '/', 'pc-ws', 'local-only', {}),
            ('mnt:pc-ws:/bind', 'MountPoint', '/bind', 'pc-ws', 'broken', {'bind': True}),
            ('mnt:old-box:/', 'MountPoint', '/', 'old-box', 'unknown', {})):
        conn.execute("INSERT INTO graph_nodes (node_id, kind, label, host, health, props_json, updated_at) VALUES (:n, :k, :l, :h, :he, :p, :t)",
                     {'n': nid, 'k': kind, 'l': label, 'h': host, 'he': health_, 'p': json.dumps(props), 't': now})
    datacenter.save_location(conn, 'nas-01', {'site': 'Home', 'room': 'Basement', 'rack': 'R1', 'rack_u': 12, 'note': 'UPS on the left.\nSpare disk on the shelf.'}, 'test')
    datacenter.save_location(conn, 'pc-ws', {'site': 'Home', 'room': 'Office', 'note': 'Under the desk'}, 'test')
    return now


class Db(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.db = self.make(tmp)
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def make(self, tmp):
        return dbfactory.make(self, tmp / 'index.db')


class Overview(Db):
    def test_an_empty_index_is_an_empty_overview(self):
        got = datacenter.overview(self.conn)
        self.assertEqual((got['fleet']['hosts'], got['hosts'], got['storage']['mounts'], got['storage']['total']), (0, [], [], 0))

    def test_the_fleet_its_storage_hardware_and_protection(self):
        now = seed(self.db, self.conn)
        got = datacenter.overview(self.conn, now)
        f = got['fleet']
        self.assertEqual((f['hosts'], f['online'], f['offline'], f['stale'], f['pools'], f['pools_degraded']), (4, 2, 1, 1, 2, 1))
        self.assertEqual((f['disks'], f['smart_warn'], f['smart_fail']), (3, 1, 0))
        by = {h['host']: h for h in got['hosts']}
        self.assertEqual({h: by[h]['state'] for h in by}, {'nas-01': 'online', 'pc-ws': 'online', 'old-box': 'stale', 'gone': 'offline'})
        nas = by['nas-01']
        self.assertEqual((nas['disk_count'], nas['smart'], nas['max_temp'], nas['pools'], nas['smart_collected']), (2, {'ok': 1, 'warn': 1, 'fail': 0, 'none': 0}, 48, 1, True))
        self.assertEqual(by['pc-ws']['smart'], {'ok': 0, 'warn': 0, 'fail': 0, 'none': 1}, 'no collector: no S.M.A.R.T., said as such')
        self.assertEqual(nas['location']['rack_u'], 12)
        self.assertIsNone(by['gone']['location'])
        s = got['storage']
        self.assertEqual((s['used'], s['total'], s['free']), (5_310_000_000_000, 9_000_000_000_000, 3_690_000_000_000))
        self.assertEqual(s['protection'], {'protected': 1, 'local-only': 1, 'broken': 0, 'unknown': 1}, 'a bind mount is not counted twice')
        self.assertEqual([m['host'] for m in s['growing']], ['nas-01', 'pc-ws'])
        self.assertAlmostEqual(s['growing'][0]['growth_per_day'], 100_000_000_000, delta=1_000_000_000)


class Locations(Db):
    def setUp(self):
        super().setUp()
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', 'nas', 'scan', '{}')")

    def test_set_change_and_clear(self):
        got = datacenter.save_location(self.conn, 'nas', {'site': ' Home ', 'rack': 'R1', 'rack_u': '7', 'note': 'line one\r\nline two'}, 'web:gabe')
        self.assertEqual({k: got['location'][k] for k in ('site', 'room', 'rack', 'rack_u', 'note', 'updated_by')},
                         {'site': 'Home', 'room': '', 'rack': 'R1', 'rack_u': 7, 'note': 'line one\nline two', 'updated_by': 'web:gabe'})
        datacenter.save_location(self.conn, 'nas', {'site': 'Office'}, 'web:gabe')
        self.assertEqual(datacenter.locations(self.conn)['nas']['site'], 'Office')
        self.assertIsNone(datacenter.save_location(self.conn, 'nas', {}, 'web:gabe')['location'], 'all empty clears it')
        self.assertEqual(datacenter.locations(self.conn), {})

    def test_what_a_location_may_not_be(self):
        for body, why in (({'site': 'x' * 65}, 'at most 64'), ({'rack': 'a\nb'}, 'one line'), ({'rack_u': 0}, 'from 1 to 99'), ({'rack_u': 100}, 'from 1 to 99'),
                          ({'rack_u': 'top'}, 'whole number'), ({'note': 'x' * 2001}, 'at most 2000'), ({'note': 'bell\x07'}, 'control'), ([], 'JSON object')):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, why):
                datacenter.save_location(self.conn, 'nas', body, 'web:gabe')
        with self.assertRaisesRegex(LookupError, 'not been scanned'):
            datacenter.save_location(self.conn, 'nowhere', {'site': 'x'}, 'web:gabe')

    def test_the_table_is_backed_up_and_goes_when_the_host_is_retired(self):
        self.assertIn('host_locations', backup.ESSENTIAL)
        datacenter.save_location(self.conn, 'nas', {'site': 'Home'}, 'web:gabe')
        retire.retire(self.conn, 'nas')
        self.assertEqual(datacenter.locations(self.conn), {})


class Migration(unittest.TestCase):
    def test_097_is_there_on_both_databases_with_the_same_columns(self):
        from storageforge_index.db import MIGRATIONS
        cols = {}
        for dialect in ('sqlite', 'postgres'):
            text = (Path(MIGRATIONS) / dialect / '097_host_locations.sql').read_text()
            self.assertIn('CREATE TABLE host_locations', text)
            self.assertIn("VALUES (97, 'host_locations'", text)
            cols[dialect] = [ln.split()[0] for ln in text.split('(', 1)[1].split(');', 1)[0].splitlines() if ln.strip() and not ln.strip().startswith('--')]
        self.assertEqual(cols['sqlite'], cols['postgres'])


class OverTheWeb(Db):
    def make(self, tmp):
        return Database(str(tmp / 'index.db'))

    def client(self, role):
        users.create(self.conn, role, PW, role)
        c = server.create_app(server.App(self.db), 's' * 48).test_client()
        self.assertEqual(sign_in(c, role).status_code, 200)
        return c

    def test_an_operator_reads_sets_and_clears_a_location_and_each_is_audited(self):
        seed(self.db, self.conn)
        c = self.client('operator')
        got = c.get('/api/datacenter').get_json()
        self.assertEqual(got['fleet']['hosts'], 4)
        self.assertEqual(c.get('/datacenter').status_code, 200)
        r = c.put('/api/datacenter/locations/old-box', json={'site': 'Home', 'room': 'Garage', 'rack': 'R2', 'rack_u': 3, 'note': 'Loud fans'})
        self.assertEqual((r.status_code, r.get_json()['location']['room'], r.get_json()['location']['updated_by']), (200, 'Garage', 'web:operator'))
        self.assertEqual(c.get('/api/datacenter/locations').get_json()['locations']['old-box']['note'], 'Loud fans')
        self.assertEqual(c.put('/api/datacenter/locations/old-box', json={'rack_u': 500}).status_code, 400)
        self.assertEqual(c.put('/api/datacenter/locations/nowhere', json={'site': 'x'}).status_code, 404)
        self.assertEqual(c.delete('/api/datacenter/locations/old-box').status_code, 200)
        self.assertEqual(c.delete('/api/datacenter/locations/old-box').status_code, 404)
        rows = [tuple(r) for r in self.conn.all("SELECT action, outcome, target_host FROM audit_log WHERE action LIKE 'datacenter.%' ORDER BY rowid")]
        self.assertEqual(rows, [('datacenter.location', 'ok', 'old-box'), ('datacenter.location.clear', 'ok', 'old-box')])
        detail = self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'datacenter.location'")
        self.assertNotIn('Loud fans', str(detail), 'the note itself is not copied into the audit log, only its length')

    def test_a_viewer_reads_but_cannot_change_and_search_only_cannot_read(self):
        seed(self.db, self.conn)
        v = self.client('viewer')
        self.assertEqual(v.get('/api/datacenter').status_code, 200)
        self.assertEqual(v.get('/api/datacenter/locations').status_code, 200)
        self.assertEqual(v.put('/api/datacenter/locations/nas-01', json={'site': 'x'}).status_code, 403)
        self.assertEqual(v.delete('/api/datacenter/locations/nas-01').status_code, 403)
        self.assertEqual(datacenter.locations(self.conn)['nas-01']['site'], 'Home')
        s = self.client('search')
        self.assertEqual(s.get('/api/datacenter').status_code, 403)
        self.assertEqual(s.get('/api/datacenter/locations').status_code, 403)
        self.assertEqual(s.get('/datacenter').status_code, 302, 'the page sends someone who may not see hosts elsewhere')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'datacenter.%'"), 0)


if __name__ == '__main__':
    unittest.main()
