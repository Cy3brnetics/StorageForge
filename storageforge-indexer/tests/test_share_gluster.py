"""GlusterFS shares through the share wizard's code (netshares.py, share_gluster.py): checked and saved like the others, the volume is made
by the server after its peers have run their part, a design that does not fit is refused, and the script runs as a report on every side."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_tasks import Fleet

from storageforge_index import netshares, shares

SHARE = {'protocol': 'GLUSTER', 'name': 'vol1', 'path': '/mnt/pool/vol1', 'clients': '10.0.0.0/24 10.1.*',
         'settings': {'peers': 'pc', 'replica': 2},
         'mounts': [{'host': 'pc', 'path': '/mnt/vol1', 'settings': {}}]}
SOLO = {**SHARE, 'settings': {}, 'clients': '10.0.0.0/24'}


class GlusterShare(Fleet):
    def items(self, export):
        r = shares.validate(self.conn, 'nas', export)
        return r, [(x['level'], x['text']) for x in r['items']]

    def test_it_is_offered_with_its_fields(self):
        self.assertIn('GLUSTER', shares.protocols())
        pub = netshares.DRIVERS['GLUSTER'].public()
        self.assertEqual(pub['label'], 'GlusterFS')
        self.assertEqual([f['name'] for f in pub['fields']], ['peers', 'replica'])
        self.assertEqual(pub['mount_fields'], [])

    def test_a_good_share_checks_clean_and_saves_with_its_settings(self):
        r, items = self.items(SHARE)
        self.assertEqual(r['crit'], 0, items)
        self.assertTrue(any(lv == 'warn' and 'split-brain' in t for lv, t in items))
        saved = shares.save_export(self.db, self.conn, 'nas', SHARE, None, 'test')['export']
        self.assertEqual((saved['protocol'], saved['settings']), ('GLUSTER', {'peers': 'pc', 'replica': '2'}))
        self.assertEqual([e['proto'] for e in shares.design_exports(self.conn, 'nas')], ['GLUSTER'])
        r, items = self.items({**SHARE, 'settings': {'peers': 'pc', 'replica': 3}})
        self.assertTrue(any(lv == 'crit' and 'replica 3 needs 3 bricks' in t for lv, t in items), items)

    def test_what_cannot_work_is_refused(self):
        _, items = self.items({**SHARE, 'name': 'bad name!'})
        self.assertTrue(any(lv == 'crit' and 'volume name' in t for lv, t in items))
        _, items = self.items({**SHARE, 'settings': {'peers': 'nas', 'replica': 2}})
        self.assertTrue(any(lv == 'crit' and 'this server' in t for lv, t in items), items)
        _, items = self.items({**SHARE, 'settings': {'peers': 'ghost', 'replica': 2}})
        self.assertTrue(any(lv == 'crit' and 'has not been scanned' in t for lv, t in items))
        _, items = self.items({**SOLO, 'settings': {'replica': 2}})
        self.assertTrue(any(lv == 'crit' and 'replica 2 needs 2 bricks' in t for lv, t in items))
        _, items = self.items({**SHARE, 'clients': 'bad;rm'})
        self.assertTrue(any(lv == 'crit' for lv, t in items))
        for bad in ({'peers': 'pc; rm -rf /'}, {'peers': '-x'}, {'replica': 4}, {'replica': 'many'}):
            with self.assertRaises(ValueError):
                shares.normalize_export({**SHARE, 'settings': bad})
        _, items = self.items({**SHARE, 'path': '/mnt/pool/vol1', 'settings': {'peers': 'pc', 'replica': 2}})
        self.assertTrue(any(lv == 'warn' and 'system disk of pc' in t for lv, t in items), items)

    def test_the_script_has_both_sides_and_the_peers_addresses(self):
        shares.save_export(self.db, self.conn, 'nas', SHARE, None, 'test')
        text = shares.script(self.conn, 'nas')
        for fn in ('server_gluster()', 'client_gluster()', 'cleanup_gluster()', 'peer_gluster()'):
            self.assertIn(fn, text)
        self.assertIn('peer_addrs=10.0.0.9', text)
        self.assertIn('replica=2', text)
        self.assertIn("P_HOST=(pc)", text)
        self.assertIn('49152-60999', text)
        self.assertIn('49152:60999', text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)

    def test_a_peer_that_moved_is_reached_at_its_new_address(self):
        shares.save_export(self.db, self.conn, 'nas', SHARE, None, 'test')
        self.assertIn('peer_addrs=10.0.0.9', shares.script(self.conn, 'nas'))
        self.conn.execute("UPDATE hosts SET ssh_host = '10.0.0.77' WHERE hostname = 'pc'")
        text = shares.script(self.conn, 'nas')
        self.assertIn('peer_addrs=10.0.0.77', text)
        self.assertNotIn('10.0.0.9', text)

    def test_an_apply_runs_the_peer_first_and_brings_no_secrets(self):
        shares.save_export(self.db, self.conn, 'nas', SHARE, None, 'test')
        self.assertEqual(shares.share_secrets(self.conn, shares.check(self.conn, 'nas')), {})
        items = shares.deploy_items(self.db, self.conn, 'nas', 'apply', 'test')
        self.assertEqual([(i['host'], i['phase']) for i in items], [('pc', -1), ('nas', 0), ('pc', 1)])
        self.assertTrue(all('--secrets-stdin' not in i['args'] and 'data' not in i for i in items))

    def run_report(self, as_host, export):
        shares.save_export(self.db, self.conn, 'nas', export, None, 'test')
        text = shares.script(self.conn, 'nas')
        tmp = Path(tempfile.mkdtemp(dir=self.tmp))
        (tmp / 'uname').write_text(f'#!/bin/sh\necho {as_host}\n')
        (tmp / 'uname').chmod(0o755)
        env = {**os.environ, 'PATH': f'{tmp}:{os.environ["PATH"]}'}
        r = subprocess.run(['bash', '-s', '--', '--report'], input=text, env=env, capture_output=True, text=True, timeout=120)
        return r.stdout + r.stderr

    def clean(self, out):
        self.assertNotIn('unbound variable', out)
        self.assertNotIn('command not found', out)
        self.assertNotIn('syntax error', out)

    def test_the_report_runs_on_the_server_and_changes_nothing(self):
        out = self.run_report('nas', SHARE)
        self.assertIn('GlusterFS volume vol1', out)
        self.assertIn('/mnt/pool/vol1/brick', out)
        self.clean(out)

    def test_the_report_runs_on_a_peer(self):
        out = self.run_report('pc', {**SHARE, 'mounts': []})
        self.assertIn('GlusterFS brick for vol1 (a peer of nas)', out)
        self.clean(out)

    def test_the_report_runs_on_a_client_and_names_the_backup_servers(self):
        out = self.run_report('pc', SHARE)
        self.assertIn('(GlusterFS)', out)
        self.clean(out)

    def test_a_client_that_is_no_peer_only_mounts(self):
        out = self.run_report('pc', SOLO)
        self.assertNotIn('GlusterFS brick for', out)
        self.assertIn('(GlusterFS)', out)
        self.clean(out)

    def test_already_mounted_gluster_share_is_ok_when_editing_clients(self):
        pc_id = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'pc'")
        nas_ip = self.conn.scalar("SELECT ssh_host FROM hosts WHERE hostname = 'nas'")
        self.conn.execute(
            "INSERT INTO mounts (host_id, mount_point, source, filesystem_type, total_bytes, used_bytes, scan_state, mount_options) "
            "VALUES (:h, '/mnt/vol1', :s, 'fuse.glusterfs', 1000, 1, 'indexed', 'rw')",
            {'h': pc_id, 's': f'{nas_ip}:/vol1'})
        r, items = self.items(SHARE)
        self.assertEqual(r['crit'], 0, items)
        self.assertTrue(any(lv == 'ok' and 'already mounts this server' in t for lv, t in items), items)

    def test_remote_node_without_shared_overlay_auto_sets_up_sfnet(self):
        from storageforge_index import sfnet, sfnetwork
        self.conn.execute("UPDATE hosts SET ssh_host = '127.77.0.1' WHERE hostname = 'pc'")
        r, items = self.items(SOLO)
        self.assertEqual(r['crit'], 0, items)
        self.assertTrue(any(lv == 'note' and 'storage network (sf0)' in t for lv, t in items), items)
        shares.save_export(self.db, self.conn, 'nas', SOLO, None, 'test')
        # Report mode queues the phase -2 sfnet preview without mutating sfnet
        rep_items = shares.deploy_items(self.db, self.conn, 'nas', 'report', 'test')
        self.assertEqual(rep_items[0]['phase'], -2)
        self.assertEqual(rep_items[0]['host'], 'sfnet:nas')
        self.assertIn('work', rep_items[0])
        self.assertIsNone(sfnetwork.load(self.conn))
        # Apply mode creates sfnet, joins both hosts, queues phase -2 bootstrap, and uses nas's sf0 IP in the script
        app_items = shares.deploy_items(self.db, self.conn, 'nas', 'apply', 'test')
        self.assertEqual(app_items[0]['phase'], -2)
        self.assertEqual(app_items[0]['host'], 'sfnet:nas')
        net = sfnetwork.load(self.conn)
        self.assertIsNotNone(net)
        m_nas, m_pc = sfnet.member(net, 'nas'), sfnet.member(net, 'pc')
        self.assertIsNotNone(m_nas)
        self.assertIsNotNone(m_pc)
        self.assertIsNone(m_pc['endpoint'])           # remote node joined as reachable=False
        self.assertIn(f'C_ADDR=({m_nas["address"]})', app_items[1]['script'])
        self.assertIn(f'{m_nas["address"]}:/vol1', app_items[1]['script'])

    def test_remote_node_prefers_dedicated_sfnet_over_tailscale(self):
        import json
        from storageforge_index import sfnet, sfnetwork
        self.conn.execute("UPDATE hosts SET ssh_host = '127.77.0.1' WHERE hostname = 'pc'")
        nas_id = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas'")
        pc_id = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'pc'")
        for hid, ip in ((nas_id, '100.64.0.10'), (pc_id, '100.64.0.20')):
            self.conn.execute(
                "INSERT INTO host_network (host_id, data_json, updated_at) VALUES (:h, :d, 1)",
                {'h': hid, 'd': json.dumps({'interfaces': [{'name': 'tailscale0', 'kind': 'tun', 'addresses': [{'ip': ip, 'prefix': 32}]}]})})
        # Even with Tailscale present on both hosts, share traffic uses a dedicated sfnet (sf0) tunnel instead of Tailscale
        r, items = self.items(SOLO)
        self.assertEqual(r['crit'], 0, items)
        self.assertTrue(any(lv == 'note' and 'storage network (sf0)' in t for lv, t in items), items)
        shares.save_export(self.db, self.conn, 'nas', SOLO, None, 'test')
        app_items = shares.deploy_items(self.db, self.conn, 'nas', 'apply', 'test')
        self.assertEqual(app_items[0]['phase'], -2)
        net = sfnetwork.load(self.conn)
        m_nas, m_pc = sfnet.member(net, 'nas'), sfnet.member(net, 'pc')
        self.assertIn('10.0.0.5/32', m_nas.get('extra_allowed') or [])  # GlusterFS brick IP routed over sfnet
        text = app_items[1]['script']
        self.assertIn(f'C_ADDR=({m_nas["address"]})', text)
        self.assertIn(f'{m_nas["address"]}:/vol1', text)
        self.assertNotIn('100.64.0.10', text)       # did not route file traffic over Tailscale
        self.assertIn(m_pc['address'], text)        # client's sf0 IP automatically allowed on the server
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        # Same for NFS: client's sf0 IP must be included in E_RULES (not just E_CLIENTS)
        nfs_share = {'protocol': 'NFSv4.2', 'name': 'share1', 'path': '/mnt/pool/share1', 'clients': '10.0.0.0/24',
                     'mounts': [{'host': 'pc', 'path': '/mnt/share1', 'settings': {}}]}
        shares.save_export(self.db, self.conn, 'nas', nfs_share, None, 'test')
        nfs_text = shares.script(self.conn, 'nas')
        self.assertIn(f'{m_pc["address"]}(', nfs_text)     # in E_RULES for /etc/exports
        self.assertIn(f'{m_nas["address"]}:/mnt/pool/share1', nfs_text)

    def test_sfnet_nat_probe_parser_and_punch_keepalive(self):
        from storageforge_index import sfnet, sfnetwork
        self.assertEqual(subprocess.run(['bash', '-n'], input=sfnetwork.NAT_PROBE_SH, text=True, capture_output=True).returncode, 0)
        parsed = sfnetwork.parse_nat_probe('SFNET_NAT ip=1.2.3.4 port=61234 symmetric=0 upnp=1\n')
        self.assertEqual(parsed, {'ip': '1.2.3.4', 'port': 61234, 'symmetric': False, 'upnp': True})
        self.assertIsNone(sfnetwork.parse_nat_probe('SFNET_NAT ip=10.20.0.13 port=51820 symmetric=0 upnp=0\n'))
        net = sfnet.new([], '10.177.0.0/24', 'mesh')
        a = sfnet.join(net, 'nas', '1.2.3.4')
        b = sfnet.join(net, 'pc', '5.6.7.8')
        a.update({'state': 'active', 'public_key': 'A' * 43 + '=', 'endpoint_port': 61234, 'nat': True})
        b.update({'state': 'active', 'public_key': 'B' * 43 + '=', 'endpoint_port': 54321, 'nat': True})
        p_nas = sfnet.desired_peers(net, 'nas')[0]
        p_pc = sfnet.desired_peers(net, 'pc')[0]
        self.assertEqual(p_nas['endpoint'], '5.6.7.8:54321')
        self.assertEqual(p_nas['keepalive'], sfnet.KEEPALIVE)
        self.assertEqual(p_pc['endpoint'], '1.2.3.4:61234')
        self.assertEqual(p_pc['keepalive'], sfnet.KEEPALIVE)

    def test_fix_perms_items_targets_server_and_clients_with_valid_bash(self):
        shares.save_export(self.db, self.conn, 'nas', SOLO, None, 'test')
        items = shares.fix_perms_items(self.db, self.conn, 'nas', 'apply', 'test')
        self.assertEqual([(it['host'], it['phase']) for it in items], [('nas', 0), ('pc', 1)])
        text = items[0]['script']
        self.assertIn('SHARE_USER=sfshare', text)
        self.assertIn('SHARE_ID=2900', text)
        self.assertIn('/mnt/pool/vol1', text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)


if __name__ == '__main__':
    unittest.main()
