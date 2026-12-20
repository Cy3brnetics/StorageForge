"""Regression tests for the 2026-12-01 half-finished feature audit fixes (HF-01 through HF-34)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import (
    agentmonitor,
    alerts,
    apiguide,
    backfind,
    changes,
    clone,
    cloudinit_store,
    filemap,
    folders,
    permissions,
    retire,
    rotation,
    routecode,
    secplus,
    secscripts,
    server,
    share_nbd,
    shares,
    snmp,
    steps_clone,
    steps_desktop,
    steps_services,
    users,
    webauthn,
    wlread,
)
from storageforge_index.db import Database
from signin import sign_in


class FreshDB(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db = Database(f'sqlite:///{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.db.migrate(self.conn)
        self.addCleanup(self.conn.close)


class Phase1Fixes(FreshDB):
    def test_hf01_webauthn_assert_finish_unwraps_response_object(self):
        cd = base64.urlsafe_b64encode(json.dumps({
            'type': 'webauthn.get', 'challenge': 'wrong-challenge', 'origin': 'https://sf.lan',
        }).encode()).rstrip(b'=').decode()
        w3c_body = {
            'id': 'cred1',
            'response': {
                'clientDataJSON': cd,
                'authenticatorData': 'AAAA',
                'signature': 'BBBB',
            },
        }
        with self.assertRaises(ValueError) as ctx:
            webauthn.assert_finish(w3c_body, 'expected-challenge', 'https://sf.lan', 'sf.lan', 'AAAA', 0)
        self.assertIn('challenge', str(ctx.exception).lower())

    def test_hf07_share_nbd_does_not_clobber_tls_key(self):
        self.assertIn('tls_key=$(par tls_key "$p")', share_nbd.BASH)
        self.assertIn('-K "$tls_key"', share_nbd.BASH)
        self.assertNotIn('-K "$key"', share_nbd.BASH)

    def test_hf08_wlread_rootless_quadlets_emitted_in_quadlet_section(self):
        q_idx = wlread.BODY.index('sec quadlet')
        u_idx = wlread.BODY.index('sec wl_units')
        home_idx = wlread.BODY.index('/.config/containers/systemd')
        self.assertGreater(home_idx, q_idx)
        self.assertLess(home_idx, u_idx)

    def test_hf09_snmp_maps_vault_credentials_for_v3(self):
        with mock.patch.object(snmp.shutil, 'which', return_value='/usr/bin/snmpwalk'), \
             mock.patch.object(snmp.subprocess, 'run') as run:
            run.return_value = mock.MagicMock(returncode=0, stdout='', stderr='')
            creds = {'username': 'snmpuser', 'password': 'auth-secret', 'enable': 'priv-secret'}
            snmp.collect('10.0.0.1', 161, secret=creds)
            self.assertTrue(run.called)
            args = run.call_args[0][0]
            self.assertIn('snmpuser', args)
            self.assertIn('auth-secret', args)
            self.assertIn('priv-secret', args)

    def test_hf10_alerts_preserve_report_url_and_allow_pagerduty_test(self):
        with mock.patch.object(alerts, '_check_target', return_value=None), \
             mock.patch.object(alerts, '_post', return_value=None) as post:
            alerts.save_settings(self.conn, {'report_url': 'https://sf.lan:8443'}, 'admin')
            alerts.save_settings(self.conn, {'alerts': {'webhook': {'url': 'https://192.0.2.1/x'}}}, 'admin')
            got = alerts.settings(self.conn, reveal=True)
            self.assertEqual(got.get('report_url'), 'https://sf.lan:8443')
            self.assertEqual(got['alerts']['webhook']['url'], 'https://192.0.2.1/x')

            alerts.save_settings(self.conn, {'alerts': {'pagerduty': {'routing_key': 'rk1234567890abcdef1234567890'}}}, 'admin')
            cfg_full = alerts.settings(self.conn, reveal=True)
            res = alerts.send(cfg_full['alerts'], 'Test alert', 'testing', level='ok', extra={'kind': 'test'})
            self.assertIn('pagerduty: sent', res)
            self.assertTrue(any('pagerduty' in str(c) for c in post.call_args_list))

    def test_hf11_playbook_order_and_event_fields(self):
        secplus.save_playbook(self.conn, {
            'name': 'Ordered response',
            'trigger': 'entropy_flagged',
            'actions': ['notify', 'snapshot', 'kill_proc'],
            'enabled': True,
        }, 'admin')
        pbs = [p for p in secplus.list_playbooks(self.conn) if p['name'] == 'Ordered response']
        self.assertEqual(len(pbs), 1)
        self.assertEqual(pbs[0]['actions'], ['notify', 'snapshot', 'kill_proc'])
        # JSON list (entropy_flagged): every flagged path, the first as 'path'
        self.assertEqual(secplus.event_fields(json.dumps(['/srv/data/a.enc', '/srv/data/b.enc']), 'entropy_flagged'),
                         {'path': '/srv/data/a.enc', 'paths': ['/srv/data/a.enc', '/srv/data/b.enc']})
        # aide_changed: a JSON list of report lines (secplus.aide_detail), each path taken whole
        self.assertEqual(secplus.event_fields(json.dumps(['changed: /etc/fstab', 'f   +  : /etc/exports']), 'aide_changed'),
                         {'path': '/etc/fstab', 'paths': ['/etc/fstab', '/etc/exports']})
        # Falco: the path alone, whole; never a client or pid (security invariant)
        self.assertEqual(secplus.event_fields(json.dumps({'rule': 'r', 'path': '/srv/x;client=1.2.3.4'}), 'falco_crit'),
                         {'path': '/srv/x;client=1.2.3.4', 'paths': ['/srv/x;client=1.2.3.4']})

    def test_hf12_shares_smb_vault_secret_and_cleanup(self):
        src = Path(shares.__file__).read_text()
        self.assertIn('/run/storageforge/secrets', src)
        self.assertIn('/etc/samba/credentials', src)


class Phase2Fixes(FreshDB):
    def test_hf14_resticprofile_inherit_and_cycle_guard(self):
        lines = [
            (0, 'base', ''),
            (2, 'repository', 'sftp:backup@nas:/srv/repo'),
            (2, 'password-file', '/etc/restic/pass'),
            (0, 'daily', ''),
            (2, 'inherit', 'base'),
            (2, 'backup', ''),
            (4, 'source', '/srv/data'),
            (4, 'schedule', 'daily'),
        ]
        parsed = backfind._resticprofile(lines)
        self.assertIn('daily', parsed)
        self.assertEqual(parsed['daily']['repository'], 'sftp:backup@nas:/srv/repo')
        self.assertEqual(parsed['daily']['sources'], ['/srv/data'])
        # Cycle guard does not infinite-loop
        cyc = [(0, 'a', ''), (2, 'inherit', 'b'), (0, 'b', ''), (2, 'inherit', 'a'), (2, 'backup', ''), (4, 'source', '/x')]
        backfind._resticprofile(cyc)

    def test_hf17_cloudinit_from_step_accepts_all_vm_steps(self):
        for stype in ('incus', 'xo-vm', 'truenas-seed'):
            body = cloudinit_store.from_step(stype, {'name': 'vm1', 'user': 'admin'})
            self.assertIsInstance(body, dict)

    def test_hf18_apiguide_kinds_include_actions(self):
        kinds = apiguide.kinds()
        self.assertTrue(kinds)
        self.assertTrue(all('actions' in k for k in kinds))

    def test_hf19_ansible_refuses_rollback_and_services_conflict_exits(self):
        net_yml = changes.ansible(self.conn, {'name': 'net', 'tasks': [{'type': 'net-address', 'host': 'nas', 'params': {'iface': 'eth0', 'address': '10.0.0.2/24', 'rollback': '60'}}]})
        self.assertIn('rollback timer is not available from an Ansible export', net_yml)
        ca_yml = changes.ansible(self.conn, {'name': 'ca', 'tasks': [{'type': 'ssh-ca-trust', 'host': 'nas', 'params': {'users': 'admin', 'rollback': '60'}}]})
        self.assertIn('rollback timer is not available from an Ansible export', ca_yml)
        fw_yml = changes.ansible(self.conn, {'name': 'fw', 'tasks': [{'type': 'fw-fence', 'host': 'nas', 'params': {'name': 'nfs', 'service': 'nfs', 'clients': '10.0.0.1', 'rollback': '60'}}]})
        self.assertIn('rollback timer is not available from an Ansible export', fw_yml)
        svc_ansible = steps_services._ansible({'type': 'services', 'host': 'nas', 'params': {'from_host': 'nas', 'only': ''}}, None)
        self.assertIn('exit 1', svc_ansible['ansible.builtin.shell']['cmd'])


class Phase3And4Fixes(FreshDB):
    def test_hf20_permissions_roles_and_apparmor_stage(self):
        self.assertTrue(permissions.allows(frozenset({'roles.manage'}), 'GET', '/api/roles'))
        self.assertTrue(permissions.allows(frozenset({'users.manage'}), 'GET', '/api/roles'))
        self.assertFalse(permissions.allows(frozenset({'hosts.view'}), 'GET', '/api/roles'))
        self.assertEqual(permissions.required('POST', '/api/security/mac/apparmor/stage'), 'plans.edit')

    def test_hf21_routecode_sensitive_includes_agents(self):
        self.assertTrue(routecode.sensitive('POST', '/api/agents/nas/install'))

    def test_hf24_compliance_script_tailors_to_profile_and_measures_runtime_cis(self):
        s_l1 = secscripts.compliance_script('cis-l1', 'nas')
        s_rt = secscripts.compliance_script('cis-runtime', 'nas')
        self.assertNotEqual(s_l1, s_rt)
        self.assertIn('Container & virtualization runtime hardening', s_rt)
        self.assertNotIn('Container & virtualization runtime hardening', s_l1)
        self.assertIn('runtime_cis', secscripts.MEASURE_BODY)

    def test_hf26_rotation_actions_includes_console(self):
        self.assertIn('console', rotation.ACTIONS)

    def test_hf28_folders_and_filemap_respect_ignore_and_system(self):
        self.conn.execute("INSERT INTO hosts (hostname, ip_address) VALUES ('h1', '10.0.0.1')")
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'h1'")
        self.conn.execute("INSERT INTO mounts (host_id, mount_point, filesystem_type, scan_state) VALUES (:h, '/srv', 'ext4', 'indexed')", {'h': hid})
        mid = self.conn.scalar("SELECT mount_id FROM mounts WHERE host_id = :h", {'h': hid})
        for d in ('/srv/a', '/srv/b'):
            self.conn.execute("INSERT INTO directories (mount_id, path) VALUES (:m, :p)", {'m': mid, 'p': d})
            did = self.conn.scalar("SELECT dir_id FROM directories WHERE mount_id = :m AND path = :p", {'m': mid, 'p': d})
            for fn in ('f1', 'f2', 'f3'):
                self.conn.execute(
                    "INSERT INTO file_records (mount_id, dir_id, filename, extension, file_size_bytes, modified_at, is_directory, is_symlink) VALUES (:m, :d, :f, '', 1048576, 1000, 0, 0)",
                    {'m': mid, 'd': did, 'f': fn},
                )
        before = folders.duplicate_folders(self.conn, min_files=3, min_bytes=1024)
        self.assertEqual(len(before['groups']), 1)
        folders.save_ignore(self.conn, 'h1', ['/srv/b'], 'admin')
        after = folders.duplicate_folders(self.conn, min_files=3, min_bytes=1024)
        self.assertEqual(len(after['groups']), 0)

        # broken_links respects system=True for /usr symlinks
        self.conn.execute("INSERT INTO graph_nodes (node_id, host, kind, label, health, props_json, updated_at) VALUES ('l1', 'h1', 'Symlink', '/usr/local/broken', 'broken', '{}', 1000)")
        self.assertEqual(filemap.broken_links(self.conn, 'h1', {}, system=False), [])
        self.assertEqual(len(filemap.broken_links(self.conn, 'h1', {}, system=True)), 1)

    def test_hf30_steps_clone_initramfs_and_hypervisor_not_vm(self):
        self.assertIn('update-initramfs', steps_clone.PHASE7_BASH)
        self.assertIn('mkinitcpio', steps_clone.PHASE7_BASH)
        # Verify hypervisor host running a VM named 'guest1' is NOT treated as a VM when targeting 'pve1'
        self.conn.execute("INSERT INTO hosts (hostname, ip_address) VALUES ('src', '10.0.0.1'), ('pve1', '10.0.0.2')")
        with mock.patch('storageforge_index.workloads.listing', return_value={'workloads': [{'host': 'pve1', 'name': 'guest1', 'kind': 'vm'}]}):
            built = clone.build(self.conn, 'src', 'pve1', mode='test', packages=False, accounts=False, shares=False, snapshots=False)
            self.assertEqual(built['isolation']['network'], 'standalone')

    def test_hf31_desktop_validates_hyprland_and_sway(self):
        b = steps_desktop.bash()
        self.assertIn('Hyprland --verify-config', b)
        self.assertIn('sway -C', b)

    # HF-32 (a copy target only where the backup can run) is tested in tests/test_wave_pg.py: RealPg runs the routes on a real
    # PostgreSQL database with pg_dump missing, failing and working. Patching the dialect of this SQLite database to 'postgres'
    # sends its connections to psycopg, so it cannot stand in for one.

    def test_hf33_agentmonitor_no_cert_authority_option(self):
        self.assertNotIn('cert-authority,', Path(agentmonitor.__file__).read_text())

    def test_hf34_retire_host_settings_includes_job_probes(self):
        # keyed by the short name, so they go only when no other host shares it: tests/test_wave_pg.py RetireLeftovers runs it
        for prefix in ('snapjobs.probe.', 'backupjobs.probe.', 'backupjobs.look.'):
            self.assertIn(prefix, retire.SLUG_SETTINGS)

    def test_hf36_enclave_vm_arm64_support(self):
        import hashlib
        from storageforge_index import enclave_vm
        img = self.tmp / 'arm64-img'
        img.mkdir()
        lines = []
        for name in ('init', 'initramfs.cpio.gz', 'Image'):
            (img / name).write_bytes(b'data-' + name.encode())
            lines.append(f'{hashlib.sha256((img / name).read_bytes()).hexdigest()}  {name}\n')
        (img / 'SHA256SUMS').write_text(''.join(lines))
        dig = enclave_vm.image_digest(img, arch_name='arm64')
        self.assertEqual(len(dig), 64)
        sup_q = enclave_vm.Supervisor(img, vmm_name='qemu', runtime_dir=self.tmp, arch_name='arm64')
        q_argv = sup_q._argv(42)
        self.assertEqual(q_argv[0], 'qemu-system-aarch64')
        self.assertIn('virt,gic-version=host,acpi=off', q_argv)
        self.assertIn(str(img / 'Image'), q_argv)
        self.assertIn('vhost-vsock-device,guest-cid=42', q_argv)
        self.assertIn('console=ttyAMA0 panic=-1 quiet', q_argv)
        # arm64 kernel has only VIRTIO_MMIO, no virtio_pci driver: never ask QEMU for a *-pci device
        ks = Path(__file__).resolve().parent.parent / 'enclave' / 'image' / 'kernel-sources.arm64.txt'
        if ks.exists() and 'virtio_pci' not in ks.read_text():
            self.assertFalse(any('-pci' in arg for arg in q_argv), f'arm64 kernel has no virtio_pci: {q_argv}')
        sup_fc = enclave_vm.Supervisor(img, vmm_name='firecracker', runtime_dir=self.tmp, arch_name='arm64')
        fc_argv = sup_fc._argv(3)
        self.assertEqual(fc_argv[0], 'firecracker')
        conf = json.loads((self.tmp / 'enclave-vm.json').read_text())
        self.assertEqual(conf['boot-source']['kernel_image_path'], str(img / 'Image'))
        self.assertEqual(conf['boot-source']['boot_args'], 'console=ttyS0 panic=-1 quiet')
        self.assertNotIn('reboot=k', conf['boot-source']['boot_args'])
        self.assertNotIn('ttyAMA0', conf['boot-source']['boot_args'])
        self.assertNotIn('smt', conf['machine-config'])

    def test_hf38_nebula_cert_expiry_alerts_and_routes(self):
        import time
        from storageforge_index import overlaykeys
        now = int(time.time())
        alerts.set_setting(self.conn, overlaykeys.SETTING, {
            'home': {
                'key': 'nebula-ca-home',
                'certificate': '-----BEGIN NEBULA CERTIFICATE-----\nAAAA\n-----END NEBULA CERTIFICATE-----\n',
                'fingerprint': 'a' * 64,
                'networks': ['10.9.0.0/24'],
                'not_after': now + 5 * 86400,  # 5 days -> crit
                'made': now - 86400,
                'issued': [
                    {'name': 'nas', 'address': '10.9.0.2/24', 'groups': [], 'fingerprint': 'b' * 64, 'not_after': now + 15 * 86400, 'revoked': None},
                    {'name': 'old', 'address': '10.9.0.3/24', 'groups': [], 'fingerprint': 'c' * 64, 'not_after': now - 10, 'revoked': now - 20},
                ],
            },
        }, 'admin')
        probs = alerts.nebula_cert_problems(self.conn)
        self.assertIn('nebula-ca-ending:home', probs)
        self.assertEqual(probs['nebula-ca-ending:home'][4], 'crit')
        self.assertIn('nebula-cert-ending:home:nas', probs)
        self.assertEqual(probs['nebula-cert-ending:home:nas'][4], 'warn')
        self.assertNotIn('nebula-cert-expired:home:old', probs)

        # GET /api/keys/nebula route works for admin
        core = server.App(self.db)
        app = server.create_app(core, session_secret='test-secret')
        app.config['TESTING'] = True
        users.create(self.conn, 'admin', 'StrongPass123!', role='admin')
        c = app.test_client()
        self.assertEqual(sign_in(c, 'admin').status_code, 200)
        r = c.get('/api/keys/nebula')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()['cas'][0]['name'], 'home')

    def test_hf39a_autorestic_parsing_and_redaction(self):
        lines = [
            (0, 'backends', ''),
            (2, 'offsite', ''),
            (4, 'type', 's3'),
            (4, 'path', 's3.example.com/bucket'),
            (4, 'key', 'set'),
            (0, 'locations', ''),
            (2, 'docs', ''),
            (4, 'from', '/srv/docs'),
            (4, 'to', 'offsite'),
            (4, 'cron', '0 3 * * *'),
            (4, 'options', ''),
            (6, 'forget', ''),
            (8, 'keep-daily', '7'),
        ]
        parsed = backfind._autorestic(lines)
        self.assertIn('docs', parsed)
        self.assertEqual(parsed['docs']['repository'], 's3:s3.example.com/bucket')
        self.assertEqual(parsed['docs']['sources'], ['/srv/docs'])
        self.assertEqual(parsed['docs']['keep'], {'daily': 7})
        self.assertIn('key', parsed['docs']['secrets'])

    def test_hf39b_wlexport_covers_pve_ct_xo_vm_and_libvirt_infra(self):
        from storageforge_index import wlexport
        from test_workload_export import hcl_read, puppet_read
        plan = {
            'name': 'expanded',
            'tasks': [
                {'type': 'pve-ct', 'host': 'pve1', 'params': {'hostname': 'ct1', 'template': 'local:vztmpl/debian.tar.zst', 'storage': 'local-lvm'}},
                {'type': 'xo-vm', 'host': 'api:xo1', 'params': {'name': 'xo1', 'pool': 'pool1', 'template': 'tmpl1', 'user': 'admin'}},
                {'type': 'libvirt-network', 'host': 'kvm', 'params': {'name': 'labnet', 'mode': 'nat', 'address': '10.99.0.1/24', 'autostart': True}},
                {'type': 'libvirt-pool', 'host': 'kvm', 'params': {'name': 'images', 'type': 'dir', 'path': '/srv/vm', 'autostart': True}},
            ],
        }
        tf = wlexport.terraform(plan, 'terraform', self.conn)
        res = {(lab[0], lab[1]): b for kind, lab, b in hcl_read(tf) if kind == 'resource'}
        self.assertEqual(res[('proxmox_lxc', 'pve1_ct1')]['attrs']['hostname'], 'ct1')
        self.assertEqual(res[('xenorchestra_vm', 'api_xo1_xo1')]['attrs']['name_label'], 'xo1')
        self.assertEqual(res[('libvirt_network', 'kvm_labnet')]['attrs']['mode'], 'nat')
        self.assertEqual(res[('libvirt_pool', 'kvm_images')]['attrs']['type'], 'dir')
        pp = wlexport.puppet(plan, self.conn)
        nodes = puppet_read(pp)
        kvm = {(t, title): a for t, title, a in nodes['kvm']}
        self.assertIn(('exec', 'libvirt-pool images'), kvm)
        self.assertIn(('exec', 'libvirt-net-define labnet'), kvm)
        self.assertIn(('exec', 'libvirt-net-start labnet'), kvm)
        pve = {(t, title): a for t, title, a in nodes['pve1']}
        self.assertIn(('exec', 'pve-ct ct1'), pve)

    def test_hf39_retire_follows_the_owners_ruling(self):
        """The owner ruled on 2026-12-02: a host's counters and caches go with it, and its history, audit trail and what an
        operator wrote for it stay. The agent's tables and the saved host configurations are still not ruled on, so they stay too."""
        gone = {'host_log_counts', 'host_log_kinds', 'log_rule_hits', 'traffic_samples', 'scan_signatures', 'host_checks', 'toolbox_status'}
        stay = {'alerts', 'notification_events', 'security_playbook_runs', 'host_logs', 'task_runs', 'secret_deliveries', 'ssh_ca_hosts',
                'netconsole_sources', 'workload_captures', 'toolbox_installs', 'toolbox_overrides', 'toolbox_host_roles'}
        removed = {t for t, _, _ in retire.HOST_TABLES}
        self.assertLessEqual(gone, removed)
        self.assertFalse(stay & removed, 'a table the owner keeps is deleted on retire')
        for t in stay:
            self.assertIn("owner's decision of 2026-12-02", retire.KEPT[t], t)
        undecided = {t for t, why in retire.KEPT.items() if why.startswith('not decided')}
        self.assertEqual(undecided, {'host_configs'} | {t for t in retire.KEPT if t == 'agents' or t.startswith('agent_')})

        # and on a real database: a counter goes, the record that a secret reached the machine stays
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('old01', 'old01', 'scan', '{}')")
        self.conn.execute("INSERT INTO traffic_samples (host, iface, at, rx_bytes, tx_bytes) VALUES ('old01', 'eth0', 1, 2, 3)")
        self.conn.execute("INSERT INTO host_checks (host, source, checked_at) VALUES ('old01', 'scan', 1)")
        self.conn.execute("INSERT INTO secret_deliveries (name, host, first_at, last_at) VALUES ('db-pass', 'old01', 1, 1)")
        retire.retire(self.conn, 'old01')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM traffic_samples WHERE host = 'old01'"), 0)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM host_checks WHERE host = 'old01'"), 0)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM secret_deliveries WHERE host = 'old01'"), 1)

    # HF-40 (PostgreSQL pg_dump and pg_restore) is tested in tests/test_wave_pg.py: a stand-in pg_dump on a Database whose dialect
    # is the one db.py sets ('postgres'), and backups, restores, archive and reset against a real server (RealPg, RealPgSite).


if __name__ == '__main__':
    unittest.main()
