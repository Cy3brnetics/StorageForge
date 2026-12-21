"""Behavioral tests for Wave-2 work package `misc` (all 13 items)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from signin import sign_in, confirm

try:
    import dbfactory
except ImportError:
    from tests import dbfactory

from storageforge_index import (
    console,
    filemap,
    pqpolicy,
    rotation,
    selfupdate,
    server,
    users,
    webauthn,
)
from storageforge_index.vault import StepUpNeeded, Vault

PW = 'correct horse battery staple 99'
SECRET = 'm' * 40
STATIC = Path(__file__).resolve().parent.parent / 'storageforge_index' / 'static'


class _BaseWeb(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='sfmisc-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._env = mock.patch.dict(os.environ, {
            'STORAGEFORGE_DATA_DIR': self.tmp,
            'STORAGEFORGE_VAULT_SECRET': SECRET,
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.core = server.App(self.db)
        self.web = server.create_app(self.core, session_secret='s' * 32)
        self.web.config['TESTING'] = True

    def _make_user(self, name: str, role: str):
        users.create(self.conn, name, PW, role)

    def _login(self, name: str):
        c = self.web.test_client()
        r = sign_in(c, name)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return c

    def _reauth(self, c):
        r = confirm(c)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))


class SearchAndSort(_BaseWeb):
    """4.5-api-age-errors, 4.5-search-page, 4.5-main-search-tab, 4.5-largest-files-sort."""

    def setUp(self):
        super().setUp()
        self._make_user('admin', 'admin')
        now = int(time.time())
        for host, files in (
            ('nas-a', [('/srv/old.bin', 5_000_000, now - 40 * 86400), ('/srv/new.bin', 2_000_000, now - 3600)]),
            ('nas-b', [('/srv/big.bin', 9_000_000, now - 7200)]),
        ):
            self.conn.execute('INSERT INTO hosts (hostname) VALUES (:h)', {'h': host})
            hid = self.conn.scalar('SELECT host_id FROM hosts WHERE hostname = :h', {'h': host})
            self.conn.execute("INSERT INTO mounts (host_id, mount_point, filesystem_type, scan_state) VALUES (:i, '/srv', 'ext4', 'indexed')", {'i': hid})
            mid = self.conn.scalar('SELECT mount_id FROM mounts WHERE host_id = :i', {'i': hid})
            self.conn.execute("INSERT INTO directories (mount_id, path) VALUES (:m, '/srv')", {'m': mid})
            did = self.conn.scalar('SELECT dir_id FROM directories WHERE mount_id = :m', {'m': mid})
            for full, sz, mtime in files:
                fname = full.rsplit('/', 1)[1]
                self.conn.execute(
                    f'INSERT INTO file_records (mount_id, dir_id, filename, file_size_bytes, modified_at) '
                    f'VALUES (:m, :d, :n, :s, {self.db.ts(":t")})',
                    {'m': mid, 'd': did, 'n': fname, 's': sz, 't': mtime},
                )

    def test_bad_age_returns_400_and_filters_sort_multi_host_work(self):
        c = self._login('admin')
        r = c.get('/api/search?newer_than=7days')
        self.assertEqual(r.status_code, 400)
        r2 = c.get('/api/search?older_than=notanage')
        self.assertEqual(r2.status_code, 400)

        r3 = c.get('/api/search?newer_than=7d&sort=size&desc=1')
        self.assertEqual(r3.status_code, 200)
        names = [x['path'] for x in r3.get_json()['results']]
        self.assertEqual(names, ['/srv/big.bin', '/srv/new.bin'])

        r4 = c.get('/api/search?host=nas-a&host=nas-b&under=/srv&size_gt=1MiB&sort=size&desc=1')
        self.assertEqual(r4.status_code, 200)
        sizes = [x['size'] for x in r4.get_json()['results']]
        self.assertEqual(sizes, [9_000_000, 5_000_000, 2_000_000])

    def test_static_search_and_largest_files_sort_wiring(self):
        s_html = (STATIC / 'search.html').read_text()
        s_js = (STATIC / 'search.js').read_text()
        for tok in ('id="shost" multiple', 'id="spath"', 'id="snewer"', 'id="solder"', 'id="slimit"'):
            self.assertIn(tok, s_html)
        for tok in ("q.append('host'", "set('path_contains'", "set('newer_than'", "set('older_than'"):
            self.assertIn(tok, s_js)

        idx = (STATIC / 'index.html').read_text()
        self.assertIn('id="sfilterform"', idx)
        app_js = (STATIC / 'app.js').read_text()
        self.assertIn('function searchFilterParams()', app_js)

        for fname, expected in (('app.js', 3), ('changes.js', 1), ('topology.js', 2), ('filemap.js', 2)):
            src = (STATIC / fname).read_text()
            self.assertEqual(src.count("size_gt: '1MiB', sort: 'size', desc: '1'"), expected, fname)


class RebuildAndPackages(_BaseWeb):
    """4.6-hostconfigs-packages, 4.6-rebuild-two-version-diff."""

    def setUp(self):
        super().setUp()
        self._make_user('admin', 'admin')
        self._make_user('viewer', 'viewer')
        for h, pm, pkgs in (
            ('deb1', 'apt', ['curl', 'vim']),
            ('fed1', 'dnf', ['curl', 'htop']),
        ):
            inv = json.dumps({'pkglist': {'pm': pm, 'distro': h, 'version': '1', 'packages': pkgs, 'flatpak': [], 'snap': [], 'repos': []}})
            self.conn.execute('INSERT INTO hosts (hostname, inventory_json) VALUES (:h, :j)', {'h': h, 'j': inv})

    def _insert_cfg(self, host: str, body: dict, digest: str) -> int:
        return self.conn.scalar(
            'INSERT INTO host_configs (hostname, captured_at, digest, body_json) VALUES (:h, :t, :d, :b) RETURNING config_id',
            {'h': host, 't': int(time.time()), 'd': digest, 'b': json.dumps(body)},
        )

    def test_packages_cross_family_and_two_version_diff(self):
        c = self._login('admin')
        r = c.get('/api/hostconfigs/packages?host=deb1&against=fed1')
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.get_json()['comparable'])

        def _mnt(tgt, dev):
            return {'target': tgt, 'spec': dev, 'fstype': 'ext4', 'kind': 'device', 'origin': 'fstab', 'options': 'defaults'}
        v1 = self._insert_cfg('deb1', {'mounts': [_mnt('/a', '/dev/sda1')], 'files': {'/etc/fstab': 'v1'}}, 'd1')
        self._insert_cfg('deb1', {'mounts': [_mnt('/a', '/dev/sda1'), _mnt('/b', '/dev/sdb1')], 'files': {'/etc/fstab': 'v2'}}, 'd2')
        v3 = self._insert_cfg('deb1', {'mounts': [_mnt('/a', '/dev/sda1'), _mnt('/b', '/dev/sdb1'), _mnt('/c', '/dev/sdc1')], 'files': {'/etc/fstab': 'v3'}}, 'd3')
        other = self._insert_cfg('fed1', {'mounts': [], 'files': {}}, 'd4')

        r_diff = c.get(f'/api/hostconfigs/{v3}?against={v1}')
        self.assertEqual(r_diff.status_code, 200)
        data = r_diff.get_json()
        self.assertEqual(data['previous'], v1)
        joined = json.dumps(data['changes'])
        self.assertIn('/b', joined)
        self.assertIn('/c', joined)

        r_bad = c.get(f'/api/hostconfigs/{v3}?against={other}')
        self.assertEqual(r_bad.status_code, 404)

        rb_js = (STATIC / 'rebuildview.js').read_text()
        self.assertIn('pk.pm', rb_js)
        self.assertNotIn('pk.manager', rb_js)
        self.assertIn('Different package families: names cannot be compared.', rb_js)
        self.assertIn("can('plans.scripts')", rb_js)


class PermissionsAndNav(_BaseWeb):
    """4.6-perm-schedule-nav, 4.6-perm-app-page."""

    def test_app_page_matches_sidebar_permissions(self):
        users.save_role(self.conn, 'sec_only', 'Security only', ['security.view'], 'test', True)
        users.save_role(self.conn, 'hosts_only', 'Hosts only', ['hosts.view'], 'test', True)
        users.save_role(self.conn, 'dev_only', 'Devices only', ['devices.view'], 'test', True)
        self._make_user('secu', 'sec_only')
        self._make_user('hostu', 'hosts_only')
        self._make_user('devu', 'dev_only')
        self._make_user('searchu', 'search')

        cs = self._login('secu')
        self.assertEqual(cs.get('/security').status_code, 200)
        r_root = cs.get('/')
        self.assertEqual(r_root.status_code, 302)
        self.assertTrue(r_root.headers['Location'].endswith('/security'))

        ch = self._login('hostu')
        self.assertEqual(ch.get('/').status_code, 200)
        r_sec = ch.get('/security')
        self.assertEqual(r_sec.status_code, 302)
        self.assertTrue(r_sec.headers['Location'].endswith('/'))

        cd = self._login('devu')
        self.assertEqual(cd.get('/manage').status_code, 200)
        r_droot = cd.get('/')
        self.assertEqual(r_droot.status_code, 302)
        self.assertTrue(r_droot.headers['Location'].endswith('/manage'))

        csearch = self._login('searchu')
        self.assertEqual(csearch.get('/').status_code, 302)
        self.assertTrue(csearch.get('/').headers['Location'].endswith('/search'))

    def test_schedule_nav_requires_both_plans_and_deploy_view(self):
        chrome = (STATIC / 'chrome.js').read_text()
        self.assertIn("['plans.view', 'deploy.view']", chrome)
        self.assertIn('sfHasNeed', chrome)


class InfraSettingsAndSelfUpdate(_BaseWeb):
    """4.6-infra-settings, 4.6-selfupdate-check."""

    def test_infra_settings_toggle_and_ui_wiring(self):
        self._make_user('admin', 'admin')
        self.conn.execute('INSERT INTO hosts (hostname) VALUES (:h)', {'h': 'nas-1'})
        c = self._login('admin')
        self._reauth(c)
        r = c.post('/api/infra/settings', json={'host': 'nas-1', 'off': True})
        self.assertEqual(r.status_code, 200)
        self.assertIn('nas-1', c.get('/api/infra/settings').get_json()['off'])
        infra_js = (STATIC / 'infraview.js').read_text()
        self.assertIn('/api/infra/settings', infra_js)
        self.assertIn("Read this host's infrastructure every 6 hours", infra_js)

    def test_selfupdate_check_route_and_permissions(self):
        self._make_user('admin', 'admin')
        self._make_user('viewer', 'viewer')
        selfupdate._state.clear()
        selfupdate._state.update(latest=None, checked_at=None, error=None)
        cv = self._login('viewer')
        self.assertEqual(cv.post('/api/version/check', json={}).status_code, 403)

        ca = self._login('admin')
        with mock.patch.dict(os.environ, {selfupdate.SOURCE_ENV: 'https://example.invalid/sf.git'}), \
             mock.patch.object(selfupdate, 'fetch', return_value=['9.9.9']):
            r = ca.post('/api/version/check', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        body = r.get_json()
        self.assertEqual(body['latest'], '9.9.9')
        self.assertTrue(body['update_available'])


class FileMapBackupTarget(unittest.TestCase):
    """4.6-filemap-backup-root."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='sffm-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def test_replicates_to_resolves_target_dataset_or_none(self):
        for h in ('nas1', 'nas2'):
            self.conn.execute('INSERT INTO hosts (hostname) VALUES (:h)', {'h': h})
        nodes = [
            ('fs:nas1:/data', 'Filesystem', 'nas1', 'tank/data', '{}'),
            ('mnt:nas1:/data', 'MountPoint', 'nas1', '/data', '{}'),
            ('fs:nas1:/docs', 'Filesystem', 'nas1', 'tank/docs', '{}'),
            ('mnt:nas1:/docs', 'MountPoint', 'nas1', '/docs', '{}'),
            ('fs:nas2:/srv/backups', 'Filesystem', 'nas2', 'tank/backups', '{"source":"tank/backups"}'),
            ('mnt:nas2:/srv/backups', 'MountPoint', 'nas2', '/srv/backups', '{}'),
            ('ext:nas2', 'Host', 'nas2', 'nas2', '{"external":true}'),
        ]
        now = int(time.time())
        for nid, kind, host, label, props in nodes:
            self.conn.execute(
                'INSERT INTO graph_nodes (node_id, kind, host, label, props_json, updated_at) VALUES (:i, :k, :h, :l, :p, :t)',
                {'i': nid, 'k': kind, 'h': host, 'l': label, 'p': props, 't': now},
            )
        edges = [
            ('fs:nas1:/data', 'mnt:nas1:/data', 'MOUNTED_AT', '{}'),
            ('fs:nas1:/docs', 'mnt:nas1:/docs', 'MOUNTED_AT', '{}'),
            ('fs:nas2:/srv/backups', 'mnt:nas2:/srv/backups', 'MOUNTED_AT', '{}'),
            ('fs:nas1:/data', 'ext:nas2', 'REPLICATES_TO', json.dumps({'mode': 'backup', 'detail': 'nas2:tank/backups'})),
            ('fs:nas1:/docs', 'ext:nas2', 'REPLICATES_TO', json.dumps({'mode': 'backup', 'detail': 'nas2'})),
        ]
        for src, dst, rel, props in edges:
            self.conn.execute(
                'INSERT INTO graph_edges (src, dst, rel, props_json) VALUES (:s, :d, :r, :p)',
                {'s': src, 'd': dst, 'r': rel, 'p': props},
            )
        rels = [r for r in filemap.relations(self.conn, None, {}) if r['kind'] == 'backup']
        by_label = {r['label']: r['dst'] for r in rels}
        self.assertEqual(by_label['nas2:tank/backups'], {'host': 'nas2', 'path': '/srv/backups'})
        self.assertEqual(by_label['nas2'], {'host': 'nas2', 'path': None})


class SerialHypervisors(unittest.TestCase):
    """4.6-serial-libvirt-only."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='sfcon-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.readings = {
            'pve1': {'proxmox': [{'name': 'db-vm', 'vmid': 105, 'kind': 'qemu'}]},
            'inc1': {'incus': [{'name': 'app1', 'type': 'vm'}]},
            'xen1': {'xen': [{'name': 'domu1'}]},
        }
        for h, addr in (('pve1', '10.0.0.10'), ('inc1', '10.0.0.11'), ('xen1', '10.0.0.12')):
            self.conn.execute('INSERT INTO hosts (hostname, ssh_host) VALUES (:h, :a)', {'h': h, 'a': addr})

    def test_serial_via_and_argv_for_proxmox_incus_xen(self):
        from storageforge_index import inframeasure
        with mock.patch.object(inframeasure, 'reading', side_effect=lambda _c, h: self.readings.get(h)), \
             mock.patch.object(console.subprocess, 'run', side_effect=OSError('no local virsh')):
            v_pve = console.serial_via(self.conn, 'db-vm')
            self.assertEqual(v_pve, {'via': 'proxmox', 'host': 'pve1', 'vmid': 105})
            self.assertEqual(console._serial_cmd(v_pve, 'db-vm'), ['qm', 'terminal', '105', '-iface', 'serial0'])
            self.assertIsNone(console.viewer(self.conn, 'db-vm'))

            v_inc = console.serial_via(self.conn, 'app1')
            self.assertEqual(v_inc, {'via': 'incus', 'host': 'inc1', 'name': 'app1'})
            self.assertEqual(console._serial_cmd(v_inc, 'app1'), ['incus', 'console', 'app1'])

            v_xen = console.serial_via(self.conn, 'domu1')
            self.assertEqual(v_xen, {'via': 'xen', 'host': 'xen1', 'name': 'domu1'})
            self.assertEqual(console._serial_cmd(v_xen, 'domu1'), ['xl', 'console', 'domu1'])

            kex = pqpolicy.kex_args(self.conn, 'pve1', 22, subject_type='host', subject='pve1')
            argv = console._ssh_argv('/tmp/s.sock', 'root', '10.0.0.10', 22, '10.0.0.10', console._serial_cmd(v_pve, 'db-vm'), kex=kex)
            self.assertTrue(any(a.startswith('KexAlgorithms=') for a in argv), argv)
            self.assertEqual(argv[-5:], ['qm', 'terminal', '105', '-iface', 'serial0'])


class WebKeyRotation(_BaseWeb):
    """4.6-rotation-cli-only."""

    def setUp(self):
        super().setUp()
        Vault(self.db, self.conn, SECRET.encode()).init()
        with Vault(self.db, self.conn).unlock() as v:
            v.generate_key('k1')
            v.generate_key('k2')
            v.bind('k1', 'nas', 'scan', actions='scan')
            v.bind('k2', 'pc', 'scan', actions='scan')
        for h in ('nas', 'pc'):
            self.conn.execute(
                f'INSERT INTO hosts (hostname, ssh_host, ssh_user, last_scanned_at) VALUES (:h, :h, :u, {self.db.ts(":t")})',
                {'h': h, 'u': 'scan', 't': int(time.time())},
            )
        users.save_role(self.conn, 'keys_no_hosts', 'Keys without hosts', ['keys.view', 'keys.manage'], 'test', True)
        self._make_user('admin', 'admin')
        self._make_user('viewer', 'viewer')
        self._make_user('keyonly', 'keys_no_hosts')

    def _fake_rotate_ok(self, calls: list):
        def _rot(v, conn, name, places):
            calls.append(name)
            return {'key': name, 'hosts': places, 'ok': True, 'left': [], 'steps': ['ok'], 'fingerprint': f'SHA256:new-{name}'}
        return _rot

    def test_plan_permissions_and_hosts_view_redaction(self):
        cv = self._login('viewer')
        self.assertEqual(cv.get('/api/keys/rotation').status_code, 403)

        ck = self._login('keyonly')
        rk = ck.get('/api/keys/rotation')
        self.assertEqual(rk.status_code, 200, rk.get_data(as_text=True))
        pk = rk.get_json()
        self.assertTrue(pk['hosts_hidden'])
        for k in pk['keys']:
            self.assertEqual(k['hosts'], [])
            self.assertEqual(k['elsewhere'], [])
        self.assertNotIn('"nas"', json.dumps(pk['keys']))
        self.assertNotIn('"pc"', json.dumps(pk['keys']))          # quoted: a fingerprint's letters can spell a host's name

        ca = self._login('admin')
        ra = ca.get('/api/keys/rotation')
        self.assertEqual(ra.status_code, 200)
        pa = ra.get_json()
        self.assertFalse(pa['hosts_hidden'])
        self.assertIn('nas', json.dumps(pa['keys']))
        self.assertTrue(pa['manual'])

    def test_apply_guards_reauth_webauthn_enclave_and_partial_retry(self):
        ck = self._login('keyonly')
        self._reauth(ck)
        self.assertEqual(ck.post('/api/keys/rotation', json={'only': ['k1']}).status_code, 403)

        ca = self._login('admin')
        # Expire password freshness -> 403 reauth
        with ca.session_transaction() as sess:
            sess['auth_at'] = 0
        r_no_pw = ca.post('/api/keys/rotation', json={'only': ['k1']})
        self.assertEqual(r_no_pw.status_code, 403)
        self.assertTrue(r_no_pw.get_json().get('reauth'))

        # With fresh password + enrolled WebAuthn key -> 403 webauthn
        self._reauth(ca)
        with mock.patch.object(webauthn, 'required', return_value=True):
            r_no_wa = ca.post('/api/keys/rotation', json={'only': ['k1']})
        self.assertEqual(r_no_wa.status_code, 403)
        self.assertTrue(r_no_wa.get_json().get('webauthn'))

        # With enclave StepUpNeeded on first key -> 403 stepup, no key rotated
        with mock.patch.object(rotation, 'rotate_key', side_effect=StepUpNeeded('touch enclave')):
            r_enc = ca.post('/api/keys/rotation', json={'only': ['k1']})
        self.assertEqual(r_enc.status_code, 403)
        self.assertTrue(r_enc.get_json().get('stepup'))

        # Partway step-up expiry after k1: stops cleanly, retry does not rotate k1 twice
        calls: list[str] = []

        def _partway(v, conn, name, places):
            if name == 'k2' and 'k2' not in calls and len(calls) == 1:
                raise StepUpNeeded('expired')
            return self._fake_rotate_ok(calls)(v, conn, name, places)

        with mock.patch.object(rotation, 'rotate_key', side_effect=_partway):
            r1 = ca.post('/api/keys/rotation', json={'only': ['k1', 'k2'], 'run_id': 'run-1'})
        self.assertEqual(r1.status_code, 200, r1.get_data(as_text=True))
        d1 = r1.get_json()
        self.assertTrue(d1['partial'])
        self.assertEqual(d1['rotated'], ['k1'])
        self.assertEqual(d1['remaining'], ['k2'])

        with mock.patch.object(rotation, 'rotate_key', side_effect=self._fake_rotate_ok(calls)):
            r2 = ca.post('/api/keys/rotation', json={'only': ['k1', 'k2'], 'run_id': 'run-1'})
        self.assertEqual(r2.status_code, 200, r2.get_data(as_text=True))
        d2 = r2.get_json()
        self.assertFalse(d2['partial'])
        self.assertEqual(calls, ['k1', 'k2'])
        # Audit row written
        aud = self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'keys.rotate'")
        self.assertGreaterEqual(aud, 2)


if __name__ == '__main__':
    unittest.main()
