"""Operator devices on the storage network (sfnetdevices.py; docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, Phase 5):
two /32s per device from the operator slice, each homed to one of two access hubs, the hubs' forward rules with the MSS clamp, the
members' operator rule, the profiles and their preshared keys, the inventory rows, and who may do what.

The arithmetic and the nft text first, then nft itself in check mode, then the index and the routes, and last a stock wg-quick
"laptop" in Docker that reaches a member's 22 and 8006 through hub A, then through hub B once hub A is gone, while another member's
try at 8006 over the interface is dropped.
"""
import base64
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import accessrules as ar, cryptoinventory, permissions, server, sfnet, sfnetdevices, sfnetwork, users, vault
from signin import confirm, sign_in
from test_sfnet import key

PW = 'correct horse battery staple 9'
VAULT_SECRET = 'v' * 48


def device(i=1, hub_a='hub-a', hub_b='hub-b', **kw):
    return {'id': i, 'name': f'laptop{i}', 'username': 'gabe', 'public_key': key(100 + i), 'key_made_here': 0, 'address_a': f'10.203.15.{191 + 2 * i}',
            'address_b': f'10.203.15.{192 + 2 * i}', 'hub_a': hub_a, 'hub_b': hub_b, 'profile_a_at': None, 'profile_b_at': None, 'revoked': None, **kw}


def network(topology='mesh', devices=None):
    members = [{'host': h, 'address': f'10.203.0.{i}', 'public_key': key(i), 'next_public_key': None, 'endpoint': f'192.168.1.{i}', 'hub': h.startswith('hub'),
                'state': 'active', 'rotation': None} for i, h in enumerate(('hub-a', 'hub-b', 'pve', 'nas'), 1)]
    return {'range': '10.203.0.0/20', 'port': 51903, 'topology': topology, 'controller': 'hub-a', 'members': members,
            'devices': [device()] if devices is None else devices}


def peer(net, host, of):
    return next(p for p in sfnet.desired_peers(net, host) if p['host'] == of)


class Arithmetic(unittest.TestCase):
    def test_the_slice_is_the_top_slash_26_and_members_never_get_it(self):
        self.assertEqual(sfnet.operator_slice(network()), '10.203.15.192/26')
        self.assertEqual(sfnet.operator_slice({'range': '10.9.0.0/24', 'members': []}), '10.9.0.192/26')
        self.assertIsNone(sfnet.operator_slice({'range': '10.9.0.0/25', 'members': []}), 'a range smaller than a /24 has no room')
        n = sfnet.new(range_='10.9.0.0/24')
        for i in range(190):
            sfnet.join(n, f'h{i}')
        self.assertEqual(n['members'][-1]['address'], '10.9.0.190')
        self.assertEqual(sfnet.join(n, 'h190')['address'], '10.9.0.191')
        with self.assertRaises(sfnet.NetworkError):
            sfnet.join(n, 'h191')                      # .191 is the last below the slice; .192/26 stays the devices'
        self.assertNotIn('operators', n, 'the slice is worked out, not stored: the setting keeps its keys')

    def test_two_free_addresses_never_one_on_record(self):
        n = network(devices=[])
        self.assertEqual(sfnet.device_addresses(n), ('10.203.15.193', '10.203.15.194'))
        self.assertEqual(sfnet.device_addresses(n, ['10.203.15.193', '10.203.15.194', '10.203.15.196']), ('10.203.15.195', '10.203.15.197'))
        with self.assertRaises(sfnet.NetworkError):
            sfnet.device_addresses({**n, 'range': '10.203.0.0/28'})

    def test_each_hub_carries_its_own_path_and_only_that(self):
        n = network()
        self.assertEqual(peer(n, 'hub-a', 'device:1'), {'host': 'device:1', 'public_key': key(101), 'allowed': ['10.203.15.193/32'], 'endpoint': None, 'keepalive': None})
        self.assertEqual(peer(n, 'hub-b', 'device:1')['allowed'], ['10.203.15.194/32'])
        self.assertNotIn('device:1', [p['host'] for p in sfnet.desired_peers(n, 'pve')], 'a member that is no hub never peers with a device')
        self.assertEqual(sorted(peer(n, 'pve', 'hub-a')['allowed']), ['10.203.0.1/32', '10.203.15.193/32'])
        self.assertEqual(sorted(peer(n, 'pve', 'hub-b')['allowed']), ['10.203.0.2/32', '10.203.15.194/32'])
        self.assertEqual(peer(n, 'hub-b', 'hub-a')['allowed'], ['10.203.0.1/32', '10.203.15.193/32'], 'hub B holds path A on hub A, never its own path B')
        self.assertIn(sfnet.pair_key('hub-a', 'device:1'), sfnet.pairs(n))
        self.assertIn(sfnet.pair_key('hub-b', 'device:1'), sfnet.pairs(n))

    def test_a_revoked_device_comes_off_its_hubs(self):
        n = network(devices=[device(revoked=1700000000)])
        self.assertEqual(sfnet.devices(n), [])
        self.assertEqual(peer(n, 'pve', 'hub-a')['allowed'], ['10.203.0.1/32'])
        seen = [{'name': 'sf0', 'public_key': key(1), 'peers': [{'public_key': key(101), 'allowed_ips': ['10.203.15.193/32']}]}]
        gone = [s for s in sfnet.steps(n, 'hub-a', seen) if s['params']['state'] == 'absent']
        self.assertEqual([(s['params']['pubkey'], s['why']) for s in gone], [(key(101), 'operator device laptop1 is no longer on the network')])

    def test_in_the_hub_topology_the_whole_range_holds_the_path_already(self):
        n = network('hub')
        self.assertEqual(peer(n, 'pve', 'hub-a')['allowed'], ['10.203.0.0/20'])

    def test_a_device_key_is_no_members(self):
        n = network()
        n['members'].append({'host': 'new', 'address': '10.203.0.9', 'public_key': None, 'next_public_key': None, 'endpoint': None, 'hub': False, 'state': 'pending', 'rotation': None})
        with self.assertRaises(sfnet.NetworkError):
            sfnet.set_key(n, 'new', key(101))


class Rules(unittest.TestCase):
    def test_a_member_lets_the_devices_in_on_the_admin_ports_only(self):
        n = network()
        own = {r['self']: r for r in ar.self_rules(n, 'pve', 2222)}
        self.assertEqual(own['operators']['match']['source'], ['10.203.15.193/32', '10.203.15.194/32'])
        self.assertEqual(own['operators']['match']['ports'], ['22', '80', '443', '2222', '3128', '8006', '8007', '8443', '9090', '9443', '10000'])
        ev = lambda src, port: ar.sfnet_evaluate(n, 'pve', [], {'source': src, 'protocol': 'tcp', 'port': port})['action']     # noqa: E731
        self.assertEqual((ev('10.203.15.193', 8006), ev('10.203.15.194', 22), ev('10.203.15.193', 3306)), ('allow', 'allow', 'deny'))
        self.assertEqual(ev('10.203.0.4', 8006), 'deny', 'another member is not an operator')
        self.assertEqual(ev('10.203.15.200', 22), 'deny', 'an address of the slice nobody was given is nobody\'s')
        self.assertNotIn('operators', {r['self'] for r in ar.self_rules(network(devices=[]), 'pve')})

    def test_an_access_hub_forwards_its_own_path_to_admin_ports_with_the_clamp(self):
        text = ar.sfnet_ruleset(network(), 'hub-a', [], {}, 'sf0', 22, member_ports=(2222,))
        fwd = text.split('chain forward {')[1]
        self.assertIn('iifname "sf0" oifname "sf0" ip saddr 10.203.15.192/26 tcp flags syn tcp option maxseg size set 1300', fwd)
        self.assertIn('iifname "sf0" oifname "sf0" ip daddr 10.203.15.192/26 tcp flags syn tcp option maxseg size set 1300', fwd)
        self.assertIn('ip saddr { 10.203.15.193 } ip daddr { 10.203.0.1, 10.203.0.2, 10.203.0.3, 10.203.0.4 } tcp dport { 22, 80, 443, 2222, 3128, 8006, 8007, 8443, 9090, 9443, 10000 } '
                      'counter accept comment "sfnet-fwd-operator"', fwd)
        self.assertNotIn('10.203.15.194', fwd, 'hub A never forwards path B')
        order = [c for c in re.findall(r'comment "(sfnet-fwd-[a-z-]+)"', fwd)]
        self.assertEqual(order, ['sfnet-fwd-to-edge', 'sfnet-fwd-from-edge', 'sfnet-fwd-operator-mss', 'sfnet-fwd-operator-mss', 'sfnet-fwd-operator-reply',
                                 'sfnet-fwd-operator', 'sfnet-fwd-operator-drop', 'sfnet-fwd-operator-drop', 'sfnet-fwd-mesh-drop'])
        hub = ar.sfnet_ruleset(network('hub'), 'hub-a', [], {}, 'sf0')
        self.assertNotIn('sfnet-fwd-mesh-drop', hub, 'a hub of the hub topology still forwards between spokes')
        for other in ('pve', 'nas'):
            self.assertNotIn('sfnet-fwd-operator', ar.sfnet_ruleset(network(), other, [], {}, 'sf0'), 'a member that is no hub forwards nothing for devices')
        self.assertNotIn('sfnet-fwd-operator', ar.sfnet_ruleset(network(devices=[]), 'hub-a', [], {}, 'sf0'))

    def test_the_traffic_tab_names_the_hub_counters(self):
        self.assertEqual(ar.OPERATOR_FWD['fwd-operator'], ('allow', 'admin'))
        self.assertEqual(ar.OPERATOR_FWD['fwd-mesh-drop'][0], 'deny')


NS_OK = bool(shutil.which('nft') and shutil.which('unshare')) and subprocess.run(['unshare', '-rn', 'true'], capture_output=True).returncode == 0


@unittest.skipUnless(NS_OK, 'needs nft and unshare, and a user namespace')
class NftCheck(unittest.TestCase):
    """nft reads every member's table, a hub's forward rules and their clamp included, and a loaded hub's counters read back."""

    def nft(self, script, text=''):
        return subprocess.run(['unshare', '-rn', 'bash', '-c', script], input=text, capture_output=True, text=True, timeout=60)

    def test_every_table_passes_check_mode_and_loads(self):
        for topo in ('mesh', 'hub'):
            for host in ('hub-a', 'hub-b', 'pve', 'nas'):
                text = ar.sfnet_ruleset(network(topo, [device(1), device(2, hub_a='hub-b', hub_b='hub-a')]), host, [], {}, 'sf0', 22, member_ports=(2222,))
                p = self.nft('nft -c -f -', text)
                self.assertEqual(p.returncode, 0, f'{topo} {host}: {p.stderr}\n{text}')
        p = self.nft('nft -f - && nft -j list table inet storageforge_sfnet', ar.sfnet_ruleset(network(), 'hub-a', [], {}, 'sf0'))
        self.assertEqual(p.returncode, 0, p.stderr)
        from storageforge_index import firewall
        got = ar.counters_of({'firewall': {'readable': True, **firewall.parse_nft(p.stdout)}})
        self.assertTrue({'sfnet-fwd-operator', 'sfnet-fwd-operator-reply', 'sfnet-fwd-operator-drop', 'sfnet-fwd-mesh-drop', 'sfnet-self-operators'} <= set(got))


class Kept(unittest.TestCase):
    """Enrolment, the plan, the profile and the inventory against the index."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for name, address in (('hub-a', '192.168.1.1'), ('hub-b', '192.168.1.2'), ('pve', '192.168.1.3'), ('nas', '192.168.1.4')):
            self.conn.execute('INSERT INTO hosts (hostname, ip_address, ssh_host, ssh_port) VALUES (:h, :a, :a, :p)', {'h': name, 'a': address, 'p': 2222 if name == 'nas' else 22})
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, VAULT_SECRET.encode()).init()
        self.open_vault = lambda: vault.Vault(self.db, self.conn).unlock()
        sfnetwork.create(self.conn, 'gabe')
        for i, host in enumerate(('hub-a', 'hub-b', 'pve', 'nas'), 1):
            sfnetwork.join(self.conn, host, 'gabe')
            self.read(host, i)
        sfnetwork.observe(self.conn)
        sfnetwork.controller_on(self.conn, 'hub-a', 'gabe')

    def read(self, host, own, peers=None, firewall=None):
        data = {'access': {'wireguard': [{'name': 'sf0', 'public_key': key(own), 'listen_port': 51903, 'peers': peers or []}]}}
        if firewall:
            data['firewall'] = firewall
        self.conn.execute("DELETE FROM security_measurements WHERE host = :h AND kind = 'infra'", {'h': host})
        self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                          {'h': host, 't': int(time.time()), 'd': json.dumps(data)})

    def enrol(self, **kw):
        args = {'name': 'laptop', 'username': 'gabe', 'public_key': key(101), 'hub_b': 'hub-b', **kw}
        return sfnetdevices.enrol(self.conn, 'gabe', open_vault=self.open_vault, **args)

    def test_enrolment_and_what_it_refuses(self):
        d = self.enrol()
        self.assertEqual((d['address_a'], d['address_b'], d['hub_a'], d['hub_b'], d['key_made_here']), ('10.203.15.193', '10.203.15.194', 'hub-a', 'hub-b', 0),
                         'hub A is the member the controller runs on, by default')
        for kw, words in (({'name': 'laptop'}, 'already a device named'), ({'name': 'x', 'public_key': key(101)}, 'already on record'),
                          ({'name': 'x', 'public_key': key(3)}, 'already on record'), ({'name': 'x', 'hub_b': 'hub-a'}, 'two different hubs'),
                          ({'name': 'x', 'public_key': 'short'}, 'public key'), ({'name': 'x', 'hub_b': 'nowhere'}, 'not an active member'),
                          ({'name': 'x;rm', 'public_key': key(102)}, 'device name'), ({'name': 'x', 'username': '', 'public_key': key(102)}, 'whose device')):
            with self.subTest(kw=kw), self.assertRaises(sfnet.NetworkError) as cm:
                self.enrol(**{'public_key': key(102), **kw})
            self.assertIn(words, str(cm.exception))
        network = sfnetwork.load(self.conn)
        network['members'][1]['endpoint'] = None
        sfnetwork._save(self.conn, network, 't')
        with self.assertRaises(sfnet.NetworkError) as cm:
            self.enrol(name='x', public_key=key(102))
        self.assertIn('no address a device can call', str(cm.exception))
        sfnetwork.controller_on(self.conn, None, 'gabe')
        with self.assertRaises(sfnet.NetworkError) as cm:
            self.enrol(name='y', public_key=key(103), hub_b='pve')
        self.assertIn('name hub A', str(cm.exception))
        again = self.enrol(name='y', public_key=key(103), hub_a='nas', hub_b='pve')
        self.assertEqual((again['address_a'], again['address_b']), ('10.203.15.195', '10.203.15.196'))
        sfnetdevices.revoke(self.conn, d['id'], 'gabe')
        third = self.enrol(name='laptop', public_key=key(104), hub_a='nas', hub_b='pve')
        self.assertEqual(third['address_a'], '10.203.15.197', 'a revoked device\'s addresses are never handed on')

    def test_the_link_is_no_access_hub(self):
        network = sfnetwork.load(self.conn)
        network['members'].append({'host': sfnetwork.sfcontroller.NAME, 'address': '10.203.0.9', 'public_key': key(9), 'next_public_key': None, 'endpoint': '192.168.1.9',
                                   'hub': False, 'state': 'active', 'rotation': None})
        sfnetwork._save(self.conn, network, 't')
        with self.assertRaises(sfnet.NetworkError) as cm:
            self.enrol(hub_a=sfnetwork.sfcontroller.NAME)
        self.assertIn('does not forward', str(cm.exception))

    def test_the_plan_profile_and_inventory(self):
        d = self.enrol()
        with self.assertRaises(sfnet.NetworkError):
            sfnetdevices.plan(self.conn, 'gabe', '', self.open_vault)
        with self.assertRaises(sfnet.NetworkError) as cm:
            sfnetdevices.profile(self.conn, d['id'], 'a', 'gabe', self.open_vault)
        self.assertIn('no preshared key yet', str(cm.exception))
        # pve's table is loaded already, so its operator rule is reloaded; nas has none, and is not given the default deny here
        self.read('pve', 3, firewall={'readable': True, 'chains': [{'table': 'inet storageforge_sfnet', 'hook': 'input'}], 'rules': []})
        made = sfnetdevices.plan(self.conn, 'gabe', 10, self.open_vault)
        plan = json.loads(self.conn.scalar('SELECT body_json FROM change_plans WHERE plan_id = :i', {'i': made['plan_id']}))
        tasks = [(t['type'], t['host'], t['params'].get('pubkey'), t['params'].get('allowed'), bool(t['params'].get('psk'))) for t in plan['tasks']]
        rules = [t for t in plan['tasks'] if t['type'] == 'sfnet-rules']
        self.assertEqual([(t['host'], t['params']) for t in rules], [(h, {'state': 'present', 'rollback': '10'}) for h in ('hub-a', 'hub-b', 'pve')],
                         'every hub rule change under the rollback timer, the hubs and the loaded member only')
        self.assertIn(('wg-peer', 'hub-a', key(101), '10.203.15.193/32', True), tasks)
        self.assertIn(('wg-peer', 'hub-b', key(101), '10.203.15.194/32', True), tasks)
        self.assertIn(('wg-peer', 'pve', key(1), '10.203.0.1/32,10.203.15.193/32', True), tasks)
        self.assertEqual(sorted(t['host'] for t in plan['tasks'] if t['type'] == 'wg-forward'), ['hub-a', 'hub-b'])
        self.assertLess(plan['tasks'].index(rules[0]), min(i for i, t in enumerate(plan['tasks']) if t['type'] == 'wg-forward'), 'the forward rules before forwarding')
        policy = json.loads(self.conn.scalar('SELECT policy_json FROM device_credentials WHERE name = :n',
                                             {'n': sfnetwork._psk_state(self.conn)['pairs'][sfnet.pair_key('hub-a', 'device:1')]['secret']}))
        self.assertEqual((policy['hosts'], policy['steps']), (['device:1', 'hub-a'], ['operator-profile', 'wg-peer']))

        # before the profile, the device's end does not hold the key: the inventory says so, and the network's finding does not
        rows = {r['id']: r for r in sfnetdevices.inventory_rows(self.conn)}
        self.assertEqual(rows['sfnet-device:1:a']['status'], 'needs-action')
        self.assertEqual(rows['sfnet-access-hub:hub-a']['status'], 'classical-exception')
        self.assertIn('10.203.15.193/32', rows['sfnet-access-hub:hub-a']['detail'])
        with self.assertRaises(PermissionError):
            sfnetdevices.profile(self.conn, d['id'], 'a', 'someone-else', self.open_vault)
        got = sfnetdevices.profile(self.conn, d['id'], 'a', 'gabe', self.open_vault)
        text = got['config']
        psk = self.open_vault().credential(sfnetwork._psk_state(self.conn)['pairs'][sfnet.pair_key('hub-a', 'device:1')]['secret'], host='device:1', step='operator-profile')['password']
        self.assertIn(f'PresharedKey = {psk}', text)
        for line in ('Address = 10.203.15.193/32', f'PublicKey = {key(1)}', 'Endpoint = 192.168.1.1:51903', 'AllowedIPs = 10.203.0.0/20', 'PersistentKeepalive = 25',
                     'PrivateKey = THIS-DEVICE-PRIVATE-KEY', '#   10.203.0.3       pve'):
            self.assertIn(line, text)
        self.assertNotIn('StorageForge', text)
        self.assertEqual(got['filename'], 'laptop-path-a.conf')
        self.assertTrue(got['qr_svg'].startswith('<svg'))
        self.assertNotIn(psk, json.dumps(sfnetdevices.listing(self.conn)), 'the key is in the profile alone')
        rows = {r['id']: r for r in sfnetdevices.inventory_rows(self.conn)}
        self.assertEqual(rows['sfnet-device:1:a']['status'], 'needs-action', 'the hub has not shown the key yet')
        self.read('hub-a', 1, peers=[{'public_key': key(101), 'allowed_ips': ['10.203.15.193/32'], 'psk': True, 'handshake': int(time.time()) - 30}])
        name = sfnetwork._psk_state(self.conn)['pairs'][sfnet.pair_key('hub-a', 'device:1')]['secret']
        self.conn.execute("INSERT INTO secret_installs (name, host, step, installed_at) VALUES (:n, 'hub-a', 'wg-peer', :t)", {'n': name, 't': int(time.time()) + 5})
        rows = {r['id']: r for r in sfnetdevices.inventory_rows(self.conn)}
        self.assertEqual(rows['sfnet-device:1:a']['status'], 'hybrid')
        self.assertTrue(sfnetdevices.fresh_handshake(self.conn))
        inv = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        self.assertNotIn(f'sfnet-pair:device:1|hub-a', inv)
        self.assertEqual(inv['sfnet-device:1:a']['status'], 'hybrid')

    def test_a_key_made_here_is_an_exception_and_in_its_profile(self):
        d = self.enrol(public_key=None, make_key=True)
        self.assertEqual(d['key_made_here'], 1)
        sfnetdevices.plan(self.conn, 'gabe', 5, self.open_vault)
        text = sfnetdevices.profile(self.conn, d['id'], 'b', 'gabe', self.open_vault)['config']
        private = re.search(r'^PrivateKey = (\S+)$', text, re.M)[1]
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        pub = X25519PrivateKey.from_private_bytes(base64.b64decode(private)).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(base64.b64encode(pub).decode(), d['public_key'])
        self.assertIn('Address = 10.203.15.194/32', text)
        rows = {r['id']: r for r in sfnetdevices.inventory_rows(self.conn)}
        self.assertEqual(rows['sfnet-device-key:1']['status'], 'classical-exception')
        self.assertEqual(rows['sfnet-operator-devices']['status'], 'classical-exception')
        sfnetdevices.revoke(self.conn, d['id'], 'gabe')
        self.assertFalse(self.conn.scalar('SELECT 1 FROM device_credentials WHERE name = :n', {'n': sfnetdevices.key_secret(d['public_key'])}), 'revoking takes the key away')
        with self.assertRaises(sfnet.NetworkError):
            sfnetdevices.profile(self.conn, d['id'], 'a', 'gabe', self.open_vault)

    def test_the_command_line(self):
        import contextlib
        import io
        from storageforge_index import cli

        def run(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(['--db', self.db.url, 'operator-device', *args])
            return code, out.getvalue() + err.getvalue()
        code, said = run('add', 'phone', '--hub-b', 'hub-b', '--make-key', '--user', 'gabe')
        self.assertEqual(code, 0, said)
        self.assertIn('path A 10.203.15.193 through hub-a, path B 10.203.15.194 through hub-b', said)
        self.assertEqual(run('profile', '1', 'a')[0], 1, 'no key before the plan')
        self.assertEqual(run('plan', '--rollback', '0')[0], 1)
        code, said = run('plan', '--rollback', '15')
        self.assertEqual(code, 0, said)
        code, said = run('profile', '1', 'b')
        self.assertEqual(code, 0, said)
        self.assertRegex(said, r'PrivateKey = [A-Za-z0-9+/]{43}=\nAddress = 10.203.15.194/32')
        code, said = run('list')
        self.assertIn('phone\tgabe\tin use', said)
        self.assertEqual(run('revoke', '1')[0], 0)
        self.assertIn('revoked', run('list', '--json')[1])

    def test_owner_and_admin_enrol_and_the_operator_role_does_not(self):
        self.assertIn('sfnet.devices', permissions.HIGH_RISK)
        self.assertNotIn('sfnet.devices', permissions.BUILTIN['operator'][1])
        self.assertIn('sfnet.devices', permissions.BUILTIN['admin'][1])
        for method, path, need in (('GET', '/api/sfnet/devices', 'security.view'), ('POST', '/api/sfnet/devices', 'sfnet.devices'),
                                   ('POST', '/api/sfnet/devices/3/profile', 'sfnet.devices'), ('POST', '/api/sfnet/devices/3/revoke', 'sfnet.devices'),
                                   ('POST', '/api/sfnet/devices/plan', 'sfnet.devices')):
            self.assertEqual(permissions.required(method, path), need, path)
        users.create(self.conn, 'admin', PW, 'admin')
        users.create(self.conn, 'op', PW, 'operator')
        app = server.create_app(server.App(self.db), 's' * 48)
        admin, op = app.test_client(), app.test_client()
        self.assertEqual(sign_in(op, 'op').status_code, 200)
        self.assertEqual(sign_in(admin, 'admin', fresh=False).status_code, 200)
        self.assertEqual(op.post('/api/sfnet/devices', json={'name': 'x', 'hub_b': 'hub-b', 'public_key': key(101)}).status_code, 403)
        self.assertEqual(op.get('/api/sfnet/devices').status_code, 200)
        stale = admin.post('/api/sfnet/devices', json={'name': 'laptop', 'hub_b': 'hub-b', 'public_key': key(101)})
        self.assertEqual((stale.status_code, stale.get_json().get('reauth')), (403, True), 'a fresh second factor first')
        self.assertEqual(confirm(admin).status_code, 200)
        made = admin.post('/api/sfnet/devices', json={'name': 'laptop', 'hub_b': 'hub-b', 'public_key': key(101)})
        self.assertEqual((made.status_code, made.get_json()['username']), (200, 'admin'), made.get_json())
        did = made.get_json()['id']
        self.assertEqual(admin.post('/api/sfnet/devices/plan', json={}).status_code, 400, 'no rollback timer')
        self.assertEqual(admin.post('/api/sfnet/devices/plan', json={'rollback': 10}).status_code, 200)
        prof = admin.post(f'/api/sfnet/devices/{did}/profile', json={'side': 'b'})
        self.assertEqual(prof.status_code, 200, prof.get_json())
        self.assertIn('Address = 10.203.15.194/32', prof.get_json()['config'])
        self.assertEqual(admin.post(f'/api/sfnet/devices/{did}/revoke', json={}).get_json()['revoked'] > 0, True)
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'sfnet.device.%' ORDER BY audit_id")]
        self.assertEqual(actions, ['sfnet.device.enrol', 'sfnet.device.plan', 'sfnet.device.profile', 'sfnet.device.revoke'])
        listed = op.get('/api/sfnet/devices').get_json()
        self.assertEqual((listed['slice'], [d['name'] for d in listed['devices']]), ('10.203.15.192/26', ['laptop']))


# ── a stock wg-quick laptop, two hubs, a member with 22 and 8006, and another member, in Docker ─────────────────────────────
IMAGE = 'ring-p5-opdev:test'
DOCKERFILE = 'FROM alpine:3\nRUN apk add --no-cache bash nftables iproute2 python3 wireguard-tools iputils\n'
# a listener per port, answering who it is: a dummy sshd on 22 and a dummy panel on 8006, and 5000, which no operator may reach
LISTEN = r'''
import socket, sys, threading
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen(8)
    while True:
        c, _ = s.accept(); c.sendall(f"port {port}\n".encode()); c.close()
for p in (22, 8006, 5000):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
'''
# exit 0 and print the banner when the port answers within 4 s, exit 1 when it does not
KNOCK = 'import socket, sys\ns = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4)\nprint(s.recv(64).decode().strip())\n'


def _docker_ok() -> bool:
    return bool(shutil.which('docker')) and subprocess.run(['docker', 'info'], capture_output=True, timeout=30).returncode == 0


def _keypair():
    return sfnetdevices._x25519()


class InDocker(unittest.TestCase):
    """The network as sfnet and accessrules write it, set by hand with wg and nft in containers, and the laptop's profiles as
    sfnetdevices writes them, brought up by wg-quick itself."""

    @classmethod
    def setUpClass(cls):
        if not _docker_ok():
            raise unittest.SkipTest('needs a Docker daemon this user may use')
        d = Path(tempfile.mkdtemp())
        try:
            (d / 'Dockerfile').write_text(DOCKERFILE)
            b = subprocess.run(['docker', 'build', '-q', '-t', IMAGE, str(d)], capture_output=True, text=True, timeout=600)
        finally:
            shutil.rmtree(d)
        if b.returncode:
            raise unittest.SkipTest(f'could not build the test image from alpine:3 (no registry or package mirror?): {b.stderr.strip()[-300:]}')
        cls.tag = uuid.uuid4().hex[:8]
        cls.net = f'ring-p5-net-{cls.tag}'
        cls.names = {}
        r = subprocess.run(['docker', 'network', 'create', cls.net], capture_output=True, text=True, timeout=60)
        if r.returncode:
            cls.tearDownClass()
            raise unittest.SkipTest(f'could not make a Docker network: {r.stderr.strip()[-300:]}')
        for role in ('hub-a', 'hub-b', 'pve', 'nas', 'laptop'):
            name = f'ring-p5-{role}-{cls.tag}'
            argv = ['docker', 'run', '-d', '--name', name, '--network', cls.net, '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW']
            if role.startswith('hub'):
                argv += ['--sysctl', 'net.ipv4.ip_forward=1']
            r = subprocess.run(argv + [IMAGE, 'sleep', 'infinity'], capture_output=True, text=True, timeout=120)
            cls.names[role] = name
            if r.returncode:
                cls.tearDownClass()
                raise unittest.SkipTest(f'could not start a container with NET_ADMIN here: {r.stderr.strip()[-300:]}')
        cls.build()

    @classmethod
    def tearDownClass(cls):
        for name in getattr(cls, 'names', {}).values():
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=120)
        if getattr(cls, 'net', None):
            subprocess.run(['docker', 'network', 'rm', cls.net], capture_output=True, timeout=60)
        subprocess.run(['docker', 'rmi', '-f', IMAGE], capture_output=True, timeout=120)

    @classmethod
    def sh(cls, role, script, stdin=None, ok=True):
        r = subprocess.run(['docker', 'exec', '-i', cls.names[role], 'bash', '-c', script], input=stdin, capture_output=True, text=True, timeout=120)
        if ok and r.returncode:
            raise AssertionError(f'{role}: {script}\n{r.stdout}{r.stderr}')
        return r

    @classmethod
    def build(cls):
        ip = {role: subprocess.run(['docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', name], capture_output=True, text=True).stdout.strip()
              for role, name in cls.names.items()}
        keys = {role: _keypair() for role in ('hub-a', 'hub-b', 'pve', 'nas', 'laptop')}
        members = [{'host': h, 'address': f'10.203.0.{i}', 'public_key': keys[h][1], 'next_public_key': None, 'endpoint': ip[h], 'hub': False, 'state': 'active',
                    'rotation': None} for i, h in enumerate(('hub-a', 'hub-b', 'pve', 'nas'), 1)]
        n = {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh', 'controller': 'hub-a', 'members': members, 'devices': []}
        addr_a, addr_b = sfnet.device_addresses(n)
        dev = {'id': 1, 'name': 'laptop', 'username': 'gabe', 'public_key': keys['laptop'][1], 'key_made_here': 0, 'address_a': addr_a, 'address_b': addr_b,
               'hub_a': 'hub-a', 'hub_b': 'hub-b', 'profile_a_at': None, 'profile_b_at': None, 'revoked': None}
        n['devices'] = [dev]
        psk = {p: base64.b64encode(secrets.token_bytes(32)).decode() for p in sfnet.pairs(n)}
        for m in members:
            h = m['host']
            conf = [f'[Interface]\nPrivateKey = {keys[h][0]}\nListenPort = 51903\n']
            for p in sfnet.desired_peers(n, h):
                conf.append(f'[Peer]\nPublicKey = {p["public_key"]}\nPresharedKey = {psk[sfnet.pair_key(h, p["host"])]}\nAllowedIPs = {",".join(p["allowed"])}\n'
                            + (f'Endpoint = {p["endpoint"]}\n' if p['endpoint'] else ''))
            cls.sh(h, 'cat > /tmp/sf0.conf', '\n'.join(conf))
            cls.sh(h, f'ip link add sf0 type wireguard && wg setconf sf0 /tmp/sf0.conf && ip addr add {m["address"]}/20 dev sf0 && ip link set sf0 up')
            table = ar.sfnet_ruleset(n, h, [], {}, 'sf0', 22)
            cls.sh(h, 'nft -f -', table)
        cls.sh('pve', 'cat > /tmp/listen.py && (nohup python3 /tmp/listen.py >/dev/null 2>&1 &)', LISTEN)
        cls.sh('nas', 'cat > /tmp/listen.py && (nohup python3 /tmp/listen.py >/dev/null 2>&1 &)', LISTEN)
        for role in ('laptop', 'nas'):
            cls.sh(role, 'cat > /tmp/knock.py', KNOCK)
        for side in ('a', 'b'):
            text = sfnetdevices.profile_text(n, dev, side, psk[sfnet.pair_key(dev[f'hub_{side}'], 'device:1')], keys['laptop'][0], 'today')
            cls.sh('laptop', f'mkdir -p /etc/wireguard && umask 077 && cat > /etc/wireguard/path{side}.conf', text)
        cls.n, cls.dev = n, dev
        time.sleep(0.5)

    def knock(self, role, address, port):
        return self.sh(role, f'python3 /tmp/knock.py {address} {port}', ok=False)

    def counter(self, role, comment):
        out = self.sh(role, 'nft list chain inet storageforge_sfnet forward').stdout
        line = next(x for x in out.splitlines() if f'comment "{comment}"' in x)
        return int(re.search(r'packets (\d+)', line)[1])

    def test_path_a_then_path_b_and_nothing_else(self):
        pve = '10.203.0.3'
        self.sh('laptop', 'wg-quick up patha')
        for port in (22, 8006):
            r = self.knock('laptop', pve, port)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, f'port {port}'), f'through hub A to {port}: {r.stderr}')
        self.assertGreater(self.counter('hub-a', 'sfnet-fwd-operator'), 0, 'hub A forwarded it')
        self.assertNotEqual(self.knock('laptop', pve, 5000).returncode, 0, 'a port that is not an administration port is not reached')
        self.assertGreater(self.counter('hub-a', 'sfnet-fwd-operator-drop'), 0)
        # another member, straight over its own interface: the member's default deny drops it; the path itself works (echo is let in)
        self.assertNotEqual(self.knock('nas', pve, 8006).returncode, 0, 'another member does not reach 8006')
        self.assertEqual(self.sh('nas', f'ping -c1 -W3 {pve}', ok=False).returncode, 0, 'while the path between them works')
        drops = self.sh('pve', 'nft list chain inet storageforge_sfnet input').stdout
        self.assertGreater(int(re.search(r'packets (\d+) bytes \d+ drop comment "sfnet-default-deny"', drops)[1]), 0)

        subprocess.run(['docker', 'kill', self.names['hub-a']], capture_output=True, timeout=60)
        self.assertNotEqual(self.knock('laptop', pve, 22).returncode, 0, 'path A is gone with its hub')
        self.sh('laptop', 'wg-quick down patha && wg-quick up pathb')
        for port in (22, 8006):
            r = self.knock('laptop', pve, port)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, f'port {port}'), f'through hub B to {port}: {r.stderr}')
        self.assertGreater(self.counter('hub-b', 'sfnet-fwd-operator'), 0, 'hub B forwarded it')
        show = self.sh('pve', 'wg show sf0 allowed-ips').stdout
        self.assertIn(f'{self.dev["address_b"]}/32', show)
        self.assertEqual(sum(1 for line in show.splitlines() if self.dev['address_a'] in line), 1, 'path A stays on hub A\'s peer only')


if __name__ == '__main__':
    unittest.main()
