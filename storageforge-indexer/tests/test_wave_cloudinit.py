"""Wave-2 cloudinit behavioral tests covering all six work-package items:
  - 3.2-osinstall-picker (mldsa87 key filtering, encoded cloudinit_values, UI wiring)
  - 3.2-truenas-wizard (apitruenas.parse_vms + digits/hostdoc contract, VM_READ, steps_truenas.makers, /api/workloads)
  - 3.2-changes-select-textbox (changes.js ciStepPanel wiring, index.html script loading)
  - 3.8-compositor-mismatch (server refusal of mango+profile and mismatched Dux/profile compositors)
  - 3.8-profile-versioning (version counter, history, rollback, plan pinning, stale-profile check warning)
  - 3.8-secureboot-incomplete (dbx, SBAT, kernel sbverify checks, no silent pass, uefi-secure-boot inventory row)
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import json
import os
import shlex
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import dbfactory
from storageforge_index import (
    apitruenas,
    changes,
    cloudinit_store,
    cryptoinventory,
    desktop,
    osoffer,
    server,
    steps_desktop,
    steps_osinstall,
    steps_truenas,
    users,
)
from test_osinstall_more import CA_2011, DB, PRELUDE, pe_file
from test_osoffer import KEY, NAS, form
from signin import sign_in

STATIC = Path(__file__).resolve().parent.parent / 'storageforge_index' / 'static'
PW = 'correct horse battery staple'
DBX = 'dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f'
SBAT = 'SbatLevel-605dab50-e046-4300-abb6-3dd810dd8b23'


class DbMixin:
    def make_db(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, str(self.tmp / 't.db'))
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)


class OsInstallPickerAndChanges(DbMixin, unittest.TestCase):
    def setUp(self):
        self.make_db()
        self.conn.execute(
            f"INSERT INTO hosts (hostname, ssh_user, os_info, inventory_json, last_scanned_at) VALUES ('nas', 'scan', 'Debian 13', :i, {self.db.ts(':t')})",
            {'i': json.dumps(NAS), 't': 1700000000},
        )

    def test_osoffer_excludes_mldsa87_keys(self):
        self.conn.execute(
            "INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at) "
            "VALUES ('u1', 'laptop', 'ssh-ed25519', :k, 'SHA256:ed', :b, :b, :b, :b, 1)",
            {'k': KEY, 'b': b'0'},
        )
        self.conn.execute(
            "INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at) "
            "VALUES ('u2', 'signer', 'mldsa87', 'mldsa87 AAAA', 'SHA256:pq', :b, :b, :b, :b, 1)",
            {'b': b'0'},
        )
        keys = osoffer.offer(self.conn)['keys']
        self.assertEqual([k['name'] for k in keys], ['laptop'])

    def test_osoffer_accepts_percent_encoded_cloudinit_values(self):
        cloudinit_store.save(
            self.conn,
            'media-base',
            {
                'params': [{'name': 'media', 'label': 'Media path', 'kind': 'text', 'required': True}],
                'write_files': [{'path': '/etc/media.conf', 'content': 'dir={media}\n'}],
            },
            'gabe',
        )
        made = osoffer.stage(self.conn, form(cloudinit='media-base', cloudinit_values='media=%2Fsrv%2Fmedia%2Ca'), 'gabe')
        plan = changes.get_plan(self.conn, made['plans'][0]['plan_id'])
        params = plan['tasks'][0]['params']
        self.assertTrue(params['cloudinit'].startswith('media-base@1:'))
        self.assertEqual(params['cloudinit_values'], 'media=%2Fsrv%2Fmedia%2Ca')

    def test_static_ui_loads_cloudinitwiz_and_wires_pickers(self):
        html = (STATIC / 'index.html').read_text()
        self.assertIn('<script src="/cloudinitwiz.js"></script>', html)
        self.assertLess(html.index('/cloudinitwiz.js'), html.index('/changes.js'))
        self.assertLess(html.index('/cloudinitwiz.js'), html.index('/osinstallview.js'))
        os_js = (STATIC / 'osinstallview.js').read_text()
        self.assertIn('ciStepPanel(', os_js)
        self.assertNotIn("placeholder: 'key=value, ...'", os_js)
        ch_js = (STATIC / 'changes.js').read_text()
        self.assertIn('ciStepPanel(sf, { type, host })', ch_js)


class CompositorMismatch(DbMixin, unittest.TestCase):
    def setUp(self):
        self.make_db()
        self.conn.execute(
            f"INSERT INTO hosts (hostname, ssh_user, os_info, inventory_json, last_scanned_at) VALUES ('nas', 'scan', 'Debian 13', :i, {self.db.ts(':t')})",
            {'i': json.dumps(NAS), 't': 1700000000},
        )
        desktop.save(self.conn, {'name': 'fleet', 'binds': [{'keys': 'mod+Return', 'action': 'spawn', 'arg': 'ghostty'}]}, 'gabe')

    def test_refuses_mango_with_profile_and_mismatched_compositors(self):
        with self.assertRaisesRegex(ValueError, 'no profile renderer for mango'):
            osoffer.stage(self.conn, form(desktop={'dux': True, 'compositor': 'mango', 'profile': 'fleet'}), 'gabe')
        with self.assertRaisesRegex(ValueError, 'use the same compositor'):
            osoffer.stage(self.conn, form(desktop={'dux': True, 'compositor': 'niri', 'profile': 'fleet', 'profile_compositor': 'hyprland'}), 'gabe')
        self.assertEqual(changes.list_plans(self.conn), [], 'refusals leave no plan behind')

    def test_allows_sway_profile_without_dux(self):
        made = osoffer.stage(self.conn, form(desktop={'profile': 'fleet', 'profile_compositor': 'sway'}), 'gabe')
        self.assertEqual(len(made['plans']), 2)


class ProfileVersioning(DbMixin, unittest.TestCase):
    def setUp(self):
        self.make_db()
        self.conn.execute("INSERT INTO hosts (hostname) VALUES ('desk-01')")

    def test_versions_pinning_and_rollback(self):
        v1 = desktop.save(self.conn, {'name': 'fleet', 'binds': [{'keys': 'mod+Return', 'action': 'spawn', 'arg': 'ghostty'}]}, 'gabe')
        self.assertEqual(v1['version'], 1)
        plan_id = changes.save_plan(
            self.conn,
            {'name': 'desk', 'tasks': [{'type': 'desktop-profile', 'host': 'desk-01', 'params': {'profile': 'fleet', 'user': 'gabe', 'compositor': 'niri'}}]},
            'gabe',
        )
        saved_plan = changes.get_plan(self.conn, plan_id)
        self.assertEqual(saved_plan['tasks'][0]['params']['profile'], 'fleet@1')
        expected_v1 = base64.b64encode(desktop.render(v1, 'niri', 'desk-01').encode()).decode()

        v2 = desktop.save(self.conn, {'name': 'fleet', 'binds': [{'keys': 'mod+Return', 'action': 'spawn', 'arg': 'kitty'}]}, 'gabe')
        self.assertEqual(v2['version'], 2)
        self.assertEqual([x['version'] for x in desktop.versions(self.conn, 'fleet')], [2, 1])

        # Saved plan still renders v1 (ghostty), not v2 (kitty)
        script = changes.script(self.conn, saved_plan)
        self.assertIn(expected_v1, script)
        expected_v2 = base64.b64encode(desktop.render(v2, 'niri', 'desk-01').encode()).decode()
        self.assertNotIn(expected_v2, script)

        # Check warns that profile changed since plan was saved
        said = []
        steps_desktop._check_profile(self.conn, None, {'name': 'desk-01'}, saved_plan['tasks'][0]['params'], lambda lv, txt: said.append((lv, txt)))
        self.assertTrue(any(lv == 'warn' and 'profile changed since the plan was saved' in txt for lv, txt in said), said)

        # Rollback creates v3 with v1's content
        v3 = desktop.rollback(self.conn, 'fleet', 1, 'gabe')
        self.assertEqual(v3['version'], 3)
        self.assertEqual(v3['binds'][0]['arg'], 'ghostty')

        # Deleting the profile leaves pinned v1 renderable, with a warn on check
        desktop.delete(self.conn, 'fleet', 'gabe')
        self.assertIn(expected_v1, changes.script(self.conn, saved_plan))
        said.clear()
        steps_desktop._check_profile(self.conn, None, {'name': 'desk-01'}, saved_plan['tasks'][0]['params'], lambda lv, txt: said.append((lv, txt)))
        self.assertTrue(any(lv == 'warn' and 'deleted since the plan was saved' in txt for lv, txt in said), said)


class TrueNasWizard(DbMixin, unittest.TestCase):
    def setUp(self):
        self.make_db()
        inv = {'packages': 'pm none\nhave bash\nprobed 1\ninit systemd\nplatform truenas 25.10.5\n'}
        self.conn.execute(
            f"INSERT INTO hosts (hostname, ssh_host, ip_address, os_info, inventory_json, last_scanned_at) "
            f"VALUES ('tn1', '10.0.0.20', '10.0.0.20', 'TrueNAS SCALE 25.10.5', :i, {self.db.ts(':t')})",
            {'i': json.dumps(inv), 't': 1700000000},
        )
        self.conn.execute(
            f"INSERT INTO hosts (hostname, os_info, inventory_json, last_scanned_at) "
            f"VALUES ('linux1', 'Debian 13', :i, {self.db.ts(':t')})",
            {'i': json.dumps({'os_release': {'ID': 'debian'}}), 't': 1700000000},
        )

    def test_parse_vms_and_digits_contract(self):
        sample = [
            {'id': 1, 'name': 'web01', 'status': {'state': 'STOPPED'}, 'vcpus': 2, 'cores': 2, 'threads': 1, 'memory': 4096, 'autostart': False, 'devices': []},
            {'id': 2, 'name': 'db01', 'status': {'state': 'STOPPED'}, 'vcpus': 2, 'memory': 2048, 'devices': [{'attributes': {'path': '/mnt/tank/seeds/sf-db01-seed.iso'}}]},
            {'id': '²3', 'name': 'bad-id', 'status': {'state': 'STOPPED'}},
            {'id': True, 'name': 'bool-id', 'status': {'state': 'STOPPED'}},
            {'id': 4, 'name': 'nan-mem', 'status': {'state': 'RUNNING'}, 'vcpus': '9' * 40, 'memory': float('nan')},
        ]
        got = apitruenas.parse_vms(json.dumps(sample))
        self.assertFalse(got['unreadable'])
        self.assertEqual([v['name'] for v in got['vms']], ['web01', 'db01', 'nan-mem'])
        self.assertEqual((got['vms'][0]['vcpus'], got['vms'][0]['memory_mib'], got['vms'][0]['seeded']), (4, 4096, False))
        self.assertTrue(got['vms'][1]['seeded'])
        self.assertIsNone(got['vms'][2]['vcpus'])
        self.assertIsNone(got['vms'][2]['memory_mib'])
        # Ensure strict JSON serialization succeeds with no NaN/Infinity
        json.dumps(got, allow_nan=False)
        self.assertTrue(apitruenas.parse_vms('not json')['unreadable'])
        self.assertTrue(apitruenas.parse_vms('{}')['unreadable'])

    def test_vm_read_role_and_judge(self):
        self.assertEqual(apitruenas.READ['vms']['roles'], ['VM_READ'])
        rb = apitruenas.judge(['READONLY_ADMIN'], False)
        self.assertTrue(rb['features']['vms']['ok'])
        self.assertEqual(rb['over'], [])

    def test_makers_and_workloads_route(self):
        # Insert a read TrueNAS API connection with VMs, datasets, and a share
        self.conn.execute(
            "INSERT INTO platform_connections (kind, name, base_url, host, token_id, secret_name, created_by, created_at, token_set_at, read_at) "
            "VALUES ('truenas', 'tn-api', 'https://10.0.0.20', 'tn1', 'storageforge', 'api:tn-api', 'gabe', 1700000000, 1700000000, 1700000000)"
        )
        cid = self.conn.scalar("SELECT conn_id FROM platform_connections WHERE name = 'tn-api'")
        objs = [
            ('vm', 'web01', {'id': 1, 'name': 'web01', 'state': 'STOPPED', 'seeded': False}),
            ('vm', 'db01', {'id': 2, 'name': 'db01', 'state': 'STOPPED', 'seeded': True}),
            ('vm', 'run01', {'id': 3, 'name': 'run01', 'state': 'RUNNING', 'seeded': False}),
            ('dataset', 'tank/vm-seeds', {'name': 'tank/vm-seeds', 'type': 'FILESYSTEM', 'mountpoint': '/mnt/tank/vm-seeds'}),
            ('dataset', 'tank/media', {'name': 'tank/media', 'type': 'FILESYSTEM', 'mountpoint': '/mnt/tank/media'}),
            ('share', 'smb:/mnt/tank/media:media', {'protocol': 'smb', 'name': 'media', 'path': '/mnt/tank/media'}),
        ]
        for kind, ref, data in objs:
            self.conn.execute(
                "INSERT INTO platform_objects (conn_id, kind, ref, data_json, read_at) VALUES (:c, :k, :r, :d, 1700000000)",
                {'c': cid, 'k': kind, 'r': ref, 'd': json.dumps(data)},
            )
        ms = steps_truenas.makers(self.conn)
        self.assertEqual(len(ms), 1)
        m = ms[0]
        self.assertEqual(m['host'], 'tn1')
        self.assertFalse(m['deploy_bound'])
        self.assertIn('Bind a vault key', m['why'])
        self.assertEqual([v['name'] for v in m['vms']], ['web01'], 'only stopped unseeded VMs')
        self.assertEqual(m['datasets'], ['tank/vm-seeds'], 'shared datasets excluded')

        # Bind a deploy key and verify deploy_bound flips to True
        self.conn.execute(
            "INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at) "
            "VALUES ('u1', 'tnkey', 'ssh-ed25519', :k, 'SHA256:t', :b, :b, :b, :b, 1)",
            {'k': KEY, 'b': b'0'},
        )
        kid = self.conn.scalar("SELECT key_id FROM ssh_keys WHERE name = 'tnkey'")
        self.conn.execute(
            "INSERT INTO key_bindings (key_id, host_pattern, pattern_kind, ssh_user, ssh_port, allowed_actions, priority, created_at) "
            "VALUES (:k, 'tn1', 'host', 'root', 22, 'scan,deploy', 10, 1)",
            {'k': kid},
        )
        self.assertTrue(steps_truenas.makers(self.conn)[0]['deploy_bound'])

        # Route check: workloads.view user sees truenas_makers
        users.create(self.conn, 'viewer', PW, 'viewer')
        app = server.create_app(server.App(self.db), 's' * 48)
        c = app.test_client()
        self.assertEqual(sign_in(c, 'viewer').status_code, 200)
        body = c.get('/api/workloads').get_json()
        self.assertEqual([x['host'] for x in body['truenas_makers']], ['tn1'])
        self.assertIn("truenas: ['truenas-seed']", (STATIC / 'workloadwiz.js').read_text())


class SecureBootChecks(DbMixin, unittest.TestCase):
    def setUp(self):
        self.make_db()
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        self.fw = self.tmp / 'efi'
        (self.fw / 'efivars').mkdir(parents=True)
        # Keep PATH restricted to our bin + standard coreutils so missing tools are deterministic
        self.plain = self.tmp / 'plain'
        self.plain.mkdir()
        for name in ('bash', 'sh', 'awk', 'grep', 'od', 'tr', 'tail', 'head', 'sort', 'paste', 'sed', 'mktemp', 'rm', 'cat'):
            p = shutil.which(name)
            if p:
                (self.plain / name).symlink_to(p)
        self.env = {'PATH': f'{self.bin}:{self.plain}', 'SF_FIRMWARE': str(self.fw), 'T': str(self.tmp)}
        (self.fw / 'efivars' / DB).write_bytes(b'\xa1\x59\xc0\xa5\x30\x82' + CA_2011.encode() + b'\x00\x01')
        self.shim = pe_file(self.tmp / 'shimx64.efi', b'\x30\x82' + CA_2011.encode())
        self.kern = self.tmp / 'vmlinuz'
        self.kern.write_bytes(b'MZfakekernel')
        self.cert = self.tmp / 'vendor.crt'
        self.cert.write_text('-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n')

    def tool(self, name, body):
        p = self.bin / name
        p.write_text('#!/bin/bash\n' + body + '\n')
        p.chmod(0o755)

    def boots(self, extra_args=''):
        ran = subprocess.run(
            ['bash', '-c', PRELUDE + steps_osinstall.bash() + f'\nsf_os_boots on {shlex.quote(str(self.shim))} /EFI/x/shimx64.efi {extra_args}'],
            capture_output=True, text=True, env=self.env,
        )
        self.assertEqual(ran.stderr, '')
        return ran.stdout.strip()

    def test_dbx_revocation_refused(self):
        digest = 'ab' * 32
        self.tool('pesign', f'echo "{digest}  shimx64.efi"')
        # Write 4-byte efivar attr + EFI_SIGNATURE_LIST containing the 32-byte digest
        (self.fw / 'efivars' / DBX).write_bytes(struct.pack('<I', 6) + bytes(16) + bytes.fromhex(digest))
        out = self.boots()
        self.assertTrue(out.startswith('no '), out)
        self.assertIn('revoked by the firmware dbx', out)
        self.assertIn(digest, out)

    def test_sbat_revocation_refused(self):
        (self.fw / 'efivars' / SBAT).write_bytes(struct.pack('<I', 6) + b'sbat,1,2024010900\nshim,4\n')
        self.tool('objcopy', 'out=; for a in "$@"; do out=$a; done; printf "sbat,1,SBAT\\nshim,2,UEFI shim\\n" > "$out"')
        out = self.boots()
        self.assertTrue(out.startswith('no '), out)
        self.assertIn('revoked by SBAT (shim generation 2 < required 4)', out)

    def test_kernel_sbverify_refusal_and_pass(self):
        digest = 'cd' * 32
        self.tool('pesign', f'echo "{digest}  shimx64.efi"')
        (self.fw / 'efivars' / DBX).write_bytes(struct.pack('<I', 6) + bytes(32))
        (self.fw / 'efivars' / SBAT).write_bytes(struct.pack('<I', 6) + b'sbat,1,2024010900\nshim,2\n')
        self.tool('objcopy', 'out=; for a in "$@"; do out=$a; done; printf "sbat,1,SBAT\\nshim,4,UEFI shim\\n" > "$out"')
        self.tool('sbverify', 'exit 1')
        bad = self.boots(f'{shlex.quote(str(self.kern))} {shlex.quote(str(self.cert))}')
        self.assertTrue(bad.startswith('no '), bad)
        self.assertIn('failed signature verification', bad)

        self.tool('sbverify', 'exit 0')
        good = self.boots(f'{shlex.quote(str(self.kern))} {shlex.quote(str(self.cert))}')
        self.assertTrue(good.startswith('yes '), good)
        self.assertIn('Checked: dbx (Authenticode SHA-256 not revoked); SBAT (generations meet SbatLevel); kernel signature (sbverify).', good)
        self.assertNotIn('Not checked:', good)
        self.assertIn('Not lab-tested on a Secure Boot machine', good)

    def test_missing_tools_report_not_checked_never_silent_pass(self):
        (self.fw / 'efivars' / DBX).write_bytes(struct.pack('<I', 6) + bytes(32))
        (self.fw / 'efivars' / SBAT).write_bytes(struct.pack('<I', 6) + b'sbat,1,2024010900\nshim,2\n')
        out = self.boots(f'{shlex.quote(str(self.kern))} {shlex.quote(str(self.cert))}')
        self.assertTrue(out.startswith('yes '), out)
        self.assertIn('pesign is not installed', out)
        self.assertIn('objcopy is not installed', out)
        self.assertIn('sbverify is not installed', out)

    def test_cryptoinventory_includes_uefi_secure_boot_row(self):
        inv = cryptoinventory.inventory(self.conn)
        rows = {r['id']: r for r in cryptoinventory.rows(inv)}
        self.assertIn('uefi-secure-boot', rows)
        self.assertEqual(rows['uefi-secure-boot']['status'], 'classical-no-pq')
        self.assertTrue(rows['uefi-secure-boot']['detail'])


if __name__ == '__main__':
    unittest.main()
