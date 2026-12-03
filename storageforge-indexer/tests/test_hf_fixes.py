"""Regression tests for the 2026-12-01 half-finished feature audit fixes (HF-01 through HF-34)."""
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

    def test_hf32_backup_target_refused_on_postgres(self):
        from storageforge_index import backup
        core = server.App(self.db)
        app = server.create_app(core, session_secret='test-secret')
        app.config['TESTING'] = True
        users.create(self.conn, 'admin', 'StrongPass123!', role='admin')
        c = app.test_client()
        self.assertEqual(c.post('/api/login', json={'username': 'admin', 'password': 'StrongPass123!'}).status_code, 200)
        with mock.patch.object(self.db, 'dialect', 'postgresql'), mock.patch.object(backup, 'pg_available', return_value=False):
            r = c.put('/api/backups/target', json={'host': 'nas', 'path': '/srv/bk', 'password': 'StrongPass123!'})
            self.assertEqual(r.status_code, 400)
        with mock.patch.object(self.db, 'dialect', 'postgresql'), mock.patch.object(backup, 'pg_available', return_value=True):
            r = c.put('/api/backups/target', json={'host': 'nas', 'path': '/srv/bk', 'password': 'StrongPass123!'})
            self.assertEqual(r.status_code, 200)

    def test_hf33_agentmonitor_no_cert_authority_option(self):
        self.assertNotIn('cert-authority,', Path(agentmonitor.__file__).read_text())

    def test_hf34_retire_host_settings_includes_job_probes(self):
        for prefix in ('snapjobs.probe.', 'backupjobs.probe.', 'backupjobs.look.'):
            self.assertIn(prefix, retire.HOST_SETTINGS)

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
        self.assertIn('vhost-vsock-pci,guest-cid=42', q_argv)
        self.assertIn('console=ttyAMA0 panic=-1 quiet', q_argv)
        sup_fc = enclave_vm.Supervisor(img, vmm_name='firecracker', runtime_dir=self.tmp, arch_name='arm64')
        fc_argv = sup_fc._argv(3)
        self.assertEqual(fc_argv[0], 'firecracker')
        conf = json.loads((self.tmp / 'enclave-vm.json').read_text())
        self.assertEqual(conf['boot-source']['kernel_image_path'], str(img / 'Image'))
        self.assertIn('ttyAMA0', conf['boot-source']['boot_args'])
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
        self.assertEqual(c.post('/api/login', json={'username': 'admin', 'password': 'StrongPass123!'}).status_code, 200)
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
        self.assertIn('resource "proxmox_lxc"', tf)
        self.assertIn('resource "xenorchestra_vm"', tf)
        self.assertIn('resource "libvirt_network"', tf)
        self.assertIn('resource "libvirt_pool"', tf)
        pp = wlexport.puppet(plan)
        self.assertIn('libvirt-pool images', pp)
        self.assertIn('libvirt-net-start labnet', pp)

    def test_winbox_dsl_staging_and_static_serving(self):
        from storageforge_index import rostranspiler, routes_network
        script = '\n'.join([
            '/ip firewall filter add chain=input protocol=tcp dst-port=443 action=accept comment="HTTPS"',
            '/ip firewall nat add chain=dstnat in-interface=eth0 protocol=tcp dst-port=443 action=dst-nat to-addresses=10.42.0.20 to-ports=443',
            '/ip firewall address-list add list=mgmt-lan address=10.42.0.0/24',
            '/interface bridge add name=br0 vlan-filtering=yes mtu=1500',
            '/interface vlan add name=vlan20 vlan-id=20 interface=eth0',
            '/interface bonding add name=bond0 slaves=eth0,eth1 mode=802.3ad',
            '/ip address add address=10.42.0.10/24 interface=br0',
            '/ip route add dst-address=10.90.0.0/16 gateway=10.42.0.1 distance=10',
            '/ip dhcp-client add interface=eth0 add-default-route=yes',
            '/interface wireguard peers add interface=wg0 public-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= allowed-address=10.8.0.2/32',
            '/ip firewall nat add chain=srcnat out-interface=eth0 action=masquerade',
        ])
        stmts = rostranspiler.parse(script)
        tasks, left = routes_network.tasks_of(stmts)
        types = [t['type'] for t in tasks]
        self.assertEqual(types, ['fw-rule', 'fw-nat', 'fw-set', 'net-bridge', 'net-vlan', 'net-bond', 'net-address', 'net-route', 'net-dhcp', 'wg-peer'])
        self.assertEqual(len(left), 1)
        self.assertIn('masquerade', left[0])

        core = server.App(self.db)
        app = server.create_app(core, session_secret='test-secret')
        app.config['TESTING'] = True
        users.create(self.conn, 'admin', 'StrongPass123!', role='admin')
        c = app.test_client()
        self.assertEqual(c.post('/api/login', json={'username': 'admin', 'password': 'StrongPass123!'}).status_code, 200)
        with c.get('/winbox.js') as resp:
            self.assertEqual(resp.status_code, 200)
        with c.get('/manage') as resp:
            html = resp.get_data(as_text=True)
        self.assertIn('id="wbnav"', html)
        self.assertIn('id="mapview"', html)
        self.assertIn('id="netscanview"', html)
        self.assertIn('/winbox.js', html)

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

    def test_hf40_postgres_pg_dump_and_pg_restore(self):
        from storageforge_index import backup
        dsn, env = backup._pg_dsn_env('postgresql://sfuser:SuperSecret!@db.internal:5432/storageforge')
        self.assertNotIn('SuperSecret', dsn)
        self.assertEqual(env['PGPASSWORD'], 'SuperSecret!')

        pg_db = mock.Mock()
        pg_db.dialect = 'postgresql'
        pg_db.url = 'postgresql://sfuser:SuperSecret!@db.internal:5432/storageforge'
        pg_db.connect.return_value = mock.Mock()

        def fake_run(argv, env=None, **kwargs):
            if argv[0] == '/usr/bin/pg_dump':
                out_path = Path(argv[argv.index('-f') + 1])
                out_path.write_bytes(b'PGDMP-fake-custom-archive')
            return mock.Mock(returncode=0, stdout='TABLE public users\n', stderr='')

        with mock.patch('shutil.which', side_effect=lambda x: f'/usr/bin/{x}'), mock.patch('subprocess.run', side_effect=fake_run) as run_mock:
            res = backup.create(pg_db, 'essentials', dest=self.tmp, keep=5)
            self.assertEqual(res['dialect'], 'postgresql')
            self.assertTrue(res['path'].endswith('.dump'))
            self.assertTrue(Path(res['path']).exists())
            argv = run_mock.call_args.args[0]
            self.assertIn('-Fc', argv)
            self.assertIn('-t', argv)
            self.assertNotIn('SuperSecret', ' '.join(argv))
            listed = backup.listing(self.tmp)
            self.assertEqual(len(listed), 1)

            restored = backup.restore(pg_db, res['path'])
            self.assertEqual(restored['dialect'], 'postgresql')
            self.assertEqual(pg_db.migrate.call_count, 1)


if __name__ == '__main__':
    unittest.main()
