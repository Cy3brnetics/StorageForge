"""Relays of the storage network (the ring design, section 3, phase 4): the signed paths in the directory, which only both signatures
carry; two-ended relay tolerance in steps() and the pull script; route() and _holds() as they were while a pair is relayed; the
sfnet-relay step (socat units with their limits, meters, a rollback timer, no forwarding, no Ansible) planned only on relay members;
the probe reading its steer file and a drill's force file; the controller's link running the probe (LINK v3); and the drill step.
The data path itself, with real WireGuard, socat and relays that fail, is test_sfnet_ring_docker."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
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

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

import dbfactory
from storageforge_index import alerts, changes, deploy, pqsign, ringpath as rp, sfcontroller, sfnet, sfnetwork, steps_sfnetpath, users, vault
from test_sfnet import key
from test_ringpath import NET, STANDINS, member, net

try:
    from test_wave_keys import STEP_HARNESS
    from test_wave_pqsign import MLDSA_OPENSSL, ed_line, no_mldsa_openssl, pq_raw
except ImportError:          # run as tests.test_x from the project folder
    from tests.test_wave_keys import STEP_HARNESS
    from tests.test_wave_pqsign import MLDSA_OPENSSL, ed_line, no_mldsa_openssl, pq_raw

PW = 'correct horse battery staple 9'
VAULT_SECRET = 'v' * 48
NOW = 1_800_000_000
RELAY_EP = '203.0.113.5'


def relayed_net():
    """a calls b (a is less reachable only by name here: both have fixed endpoints), r1 relays the pair on 44000."""
    n = net(member('a', 2, endpoint='198.51.100.7'), member('b', 3, endpoint='198.51.100.8'), member('r1', 4, endpoint=RELAY_EP, relay=True, domain='dc1'))
    n['allocations'] = [{'pair': sfnet.pair_key('a', 'b'), 'relay': 'r1', 'port': 44000, 'caller': 'a', 'callee': 'b', 'gen': 1}]
    return n


def seen_with(host_key, peer_key, peer_address, endpoint):
    return [{'name': 'sf0', 'public_key': key(host_key), 'listen_port': 51903,
             'peers': [{'public_key': key(peer_key), 'allowed_ips': [f'{peer_address}/32'], 'endpoint': endpoint, 'psk': None}]}]


def paths_doc(n=None):
    n = n or relayed_net()
    section = {'policy': {'probe_every': 2, 'misses': 3, 'up_after': 180, 'trial_backoff': [60, 120, 300, 900]},
               'pairs': [{'pair': ['a', 'b'], 'caller': 'a', 'callee': 'b', 'mode': 'direct', 'direct': '198.51.100.8:51903', 'underlay': None,
                          'relays': [{'relay': 'r1', 'endpoint': f'{RELAY_EP}:44000', 'port': 44000, 'gen': 1}]}]}
    return sfnet.directory_payload(n, seq=4, issued=NOW, ttl=3600, paths=section)


class Directory(unittest.TestCase):
    def setUp(self):
        self.ed, self.pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        self.ed_pub, self.pq_pub = ed_line(self.ed), pqsign.public_line(pq_raw(self.pq))

    def signed(self, doc, pq=True):
        text = json.dumps(doc, separators=(',', ':'), sort_keys=True)
        data = text.encode()
        sig = pqsign.hybrid(self.ed, self.pq, data, sfnet.DIRECTORY_NS) if pq else deploy.sshsig(self.ed, data, sfnet.DIRECTORY_NS)
        return text, sig

    def test_require_pq_refuses_a_paths_section_signed_with_ed25519_alone(self):
        text, ed_only = self.signed(paths_doc(), pq=False)
        with self.assertRaisesRegex(sfnet.NetworkError, 'there is none'):
            sfnet.verify_directory(text, ed_only, [self.ed_pub], now=NOW, mldsa_signers=[self.pq_pub], require_pq=True)
        # with no ML-DSA key pinned it is refused too, rather than taken on Ed25519 alone
        with self.assertRaisesRegex(sfnet.NetworkError, 'post-quantum .* is required here for a directory with relay paths'):
            sfnet.verify_directory(text, ed_only, [self.ed_pub], now=NOW)
        text, both = self.signed(paths_doc())
        got = sfnet.verify_directory(text, both, [self.ed_pub], now=NOW, mldsa_signers=[self.pq_pub], require_pq=True)
        self.assertEqual(got['paths']['pairs'][0]['relays'][0]['endpoint'], f'{RELAY_EP}:44000')

    def test_require_pq_holds_for_a_directory_without_paths_too_and_one_without_is_as_it_was(self):
        doc = sfnet.directory_payload(relayed_net(), seq=1, issued=NOW)
        self.assertNotIn('paths', doc)
        text, ed_only = self.signed(doc, pq=False)
        self.assertEqual(sfnet.verify_directory(text, ed_only, [self.ed_pub], now=NOW)['seq'], 1)
        with self.assertRaisesRegex(sfnet.NetworkError, 'no ML-DSA-87 key is pinned'):
            sfnet.verify_directory(text, ed_only, [self.ed_pub], now=NOW, require_pq=True)

    def test_a_paths_section_out_of_shape_is_refused_before_it_is_signed_and_when_read(self):
        good = paths_doc()['paths']
        for bad in ({**good, 'pairs': [{**good['pairs'][0], 'relays': [{**good['pairs'][0]['relays'][0], 'port': 41000,
                                                                         'endpoint': f'{RELAY_EP}:41000'}]}]},
                    {**good, 'pairs': [{**good['pairs'][0], 'relays': [{**good['pairs'][0]['relays'][0], 'relay': 'b'}]}]},
                    {**good, 'pairs': [{**good['pairs'][0], 'caller': 'b', 'callee': 'b'}]},
                    {**good, 'pairs': [{**good['pairs'][0], 'relays': []}]}):
            with self.assertRaises(sfnet.NetworkError):
                sfnet.directory_payload(relayed_net(), paths=bad)
        bad = {**good, 'pairs': [{**good['pairs'][0], 'relays': [{**good['pairs'][0]['relays'][0], 'near': 'yes'}]}]}
        with self.assertRaises(sfnet.NetworkError):
            sfnet.directory_payload(relayed_net(), paths=bad)
        sfnet.directory_payload(relayed_net(), paths={**bad, 'pairs': [{**good['pairs'][0], 'relays': [{**good['pairs'][0]['relays'][0], 'near': True}]}]})
        doc = paths_doc()
        doc['paths']['pairs'][0]['relays'][0]['endpoint'] = f'{RELAY_EP}:44001'          # an endpoint that is not its port
        text, both = self.signed(doc)
        with self.assertRaisesRegex(sfnet.NetworkError, 'relay of the paths section'):
            sfnet.verify_directory(text, both, [self.ed_pub], now=NOW, mldsa_signers=[self.pq_pub])


class Tolerance(unittest.TestCase):
    """steps() treats an endpoint a relay of the pair put there as conforming on both ends, and anything else as drift."""

    def steps_for(self, host, peer, endpoint, n=None, handshake=None, taken_at=None):
        n = n or relayed_net()
        hk = {'a': 2, 'b': 3}[host]
        others = [m for m in n['members'] if m['host'] not in (host, sfcontroller.NAME)]
        seen = [{'name': 'sf0', 'public_key': key(hk), 'listen_port': 51903, 'peers': [
            {'public_key': m['public_key'], 'allowed_ips': [f'{m["address"]}/32'], 'handshake': handshake if m['host'] == peer else None,
             'endpoint': endpoint if m['host'] == peer else sfnet.format_endpoint(m['endpoint'], 51903)} for m in others]}]
        return [s for s in sfnet.steps(n, host, seen, **({'taken_at': taken_at} if taken_at else {})) if s['kind'] == 'wg-peer']

    def test_a_relay_in_the_callees_failure_domain_is_followed_at_its_lan_address(self):
        near = relayed_net()
        sfnet.member(near, 'b')['domain'] = 'dc1'          # r1 is in dc1: it reaches b across their LAN, from its LAN address
        self.assertEqual(self.steps_for('b', 'a', '192.168.7.4:38211', near), [], 'the callee followed the caller to the near relay')
        self.assertEqual(len(self.steps_for('b', 'a', '192.168.7.4:38211')), 1, 'a relay in another domain never sends from a LAN address')
        self.assertEqual(len(self.steps_for('b', 'a', '1.2.3.4:38211', near)), 1, 'an unknown public address is drift still')
        self.assertEqual(len(self.steps_for('a', 'b', '192.168.7.4:51903', near)), 1, 'the caller is steered to the relay, not followed')

    def test_a_peer_with_a_recent_handshake_is_left_where_it_answers(self):
        # a peer with two uplinks, or behind a port forward, answers from another address than the one it is called at
        other = '192.0.2.66:51903'
        self.assertEqual(self.steps_for('a', 'b', other, handshake=NOW - 30, taken_at=NOW), [], 'its tunnel works there')
        self.assertEqual(len(self.steps_for('a', 'b', other, handshake=NOW - 600, taken_at=NOW)), 1, 'no handshake for ten minutes: set back')
        self.assertEqual(len(self.steps_for('a', 'b', other, handshake=NOW - 30)), 1, 'a reading with no time says nothing of how recent')
        self.assertEqual(len(self.steps_for('a', 'b', other, taken_at=NOW)), 1, 'no handshake at all')

    def test_no_wg_peer_for_an_allocated_relay_address_on_either_end_but_one_for_an_unknown_address(self):
        self.assertEqual(self.steps_for('a', 'b', '198.51.100.8:51903'), [], 'direct, as wanted')
        self.assertEqual(self.steps_for('a', 'b', f'{RELAY_EP}:44000'), [], 'the caller pointed at its relay')
        self.assertEqual(self.steps_for('b', 'a', f'{RELAY_EP}:38211'), [], 'the callee followed the caller to the relay')
        for host, peer, ep in (('a', 'b', '192.0.2.66:51903'), ('b', 'a', '192.0.2.66:38211'), ('a', 'b', f'{RELAY_EP}:44001')):
            got = self.steps_for(host, peer, ep)
            self.assertEqual(len(got), 1, (host, ep))
            self.assertEqual(got[0]['params']['endpoint'], sfnet.format_endpoint({'a': '198.51.100.7', 'b': '198.51.100.8'}[peer], 51903))

    def test_without_the_allocation_the_relay_address_is_drift_and_a_nat_peer_roams_freely(self):
        n = relayed_net()
        n['allocations'] = []
        self.assertFalse(sfnet.relay_tolerated(n, 'a', 'b', f'{RELAY_EP}:44000'))
        n = relayed_net()
        sfnet.member(n, 'a')['nat'] = True
        seen = seen_with(3, 2, '10.203.0.2', '192.0.2.66:1')
        self.assertFalse(any(s['kind'] == 'wg-peer' and s['params']['pubkey'] == key(2) for s in sfnet.steps(n, 'b', seen)))

    def test_route_and_holds_are_unchanged_when_relayed(self):
        n = relayed_net()
        direct = {'a': seen_with(2, 3, '10.203.0.3', '198.51.100.8:51903'), 'b': seen_with(3, 2, '10.203.0.2', '198.51.100.7:51903')}
        relayed = {'a': seen_with(2, 3, '10.203.0.3', f'{RELAY_EP}:44000'), 'b': seen_with(3, 2, '10.203.0.2', f'{RELAY_EP}:40123')}
        a, b = sfnet.member(n, 'a'), sfnet.member(n, 'b')
        for readings in (direct, relayed):
            self.assertTrue(sfnetwork._holds(n, a, b, readings))
            self.assertTrue(sfnetwork._holds(n, b, a, readings))


class RouteRelayed(unittest.TestCase):
    """route() through a real index: the controller and a host confirm each other by key and address, whether the endpoints are
    direct or at a relay of the pair."""

    def test_route_is_the_same_when_relayed(self):
        try:
            from test_sfnet_paths import Base
        except ImportError:
            from tests.test_sfnet_paths import Base

        class Case(Base):
            def runTest(inner):
                inner.host('nas', '192.0.2.20')
                inner.host('pi', '192.0.2.21')
                inner.up()
                before = sfnetwork.route(inner.conn, 'nas')
                network = sfnetwork.load(inner.conn)
                network['members'].append({'host': 'r1', 'address': '10.203.0.9', 'public_key': key(9), 'next_public_key': None, 'endpoint': RELAY_EP,
                                           'hub': False, 'state': 'active', 'rotation': None, 'relay': True})
                network['allocations'] = [{'pair': sfnet.pair_key(sfcontroller.NAME, 'nas'), 'relay': 'r1', 'port': 44000, 'caller': 'nas',
                                           'callee': sfcontroller.NAME, 'gen': 1}]
                alerts.set_setting(inner.conn, 'sfnet', {k: v for k, v in network.items() if k != 'devices'}, 'test')
                lines = (inner.state / 'sf0.state').read_text().splitlines()
                lines.append(f'e\tsf0\t{key(2)}\t{RELAY_EP}:40000')
                (inner.state / 'sf0.state').write_text('\n'.join(lines) + '\n')
                store_peers = [{'name': 'sf0', 'public_key': key(2), 'listen_port': 51903, 'peers': [
                    {'public_key': key(1), 'allowed_ips': [inner.a[sfcontroller.NAME] + '/32'], 'endpoint': f'{RELAY_EP}:44000'},
                    {'public_key': key(3), 'allowed_ips': [inner.a['pi'] + '/32']}]}]
                from test_sfnet_rotation import store
                store(inner.conn, 'nas', store_peers)
                inner.assertIsNotNone(before)
                inner.assertEqual(sfnetwork.route(inner.conn, 'nas'), before)
        with open(os.devnull, 'w') as quiet:
            r = unittest.TextTestRunner(stream=quiet).run(Case())
        self.assertTrue(r.wasSuccessful(), r.failures + r.errors)


class RelayUnit(unittest.TestCase):
    def test_the_unit_has_its_limits_and_the_socat_argv_and_no_ip_forward(self):
        unit = steps_sfnetpath.relay_unit(44000, '198.51.100.8:51903', 'a and b')
        for line in ('DynamicUser=yes', 'CapabilityBoundingSet=', 'ProtectSystem=strict', 'TasksMax=16', 'MemoryMax=32M', 'NoNewPrivileges=yes',
                     'ExecStart=socat -T 60 UDP4-LISTEN:44000,fork,reuseaddr,max-children=12 UDP4:198.51.100.8:51903'):
            self.assertIn(line, unit.splitlines())
        self.assertNotIn('ip_forward', unit)
        self.assertIn('socat -hh', steps_sfnetpath.RELAY_BASH, 'a socat without max-children is refused: a flood would stop it')
        self.assertNotIn('ip_forward', steps_sfnetpath.RELAY_BASH)
        self.assertNotIn('forwarding', steps_sfnetpath.RELAY_BASH)
        v6 = steps_sfnetpath.relay_unit(44001, '[2001:db8::8]:51903')
        self.assertIn('ExecStart=socat -T 60 UDP6-LISTEN:44001,fork,reuseaddr,max-children=12 UDP6:[2001:db8::8]:51903', v6.splitlines())
        with self.assertRaises(ValueError):
            steps_sfnetpath.relay_unit(44000, 'nas.example:51903')

    def test_the_meters_drop_over_the_rate_per_source_then_in_all_and_pin_a_fixed_caller(self):
        work = [{'port': 44000, 'to': '198.51.100.8:51903', 'pair': 'a\nb', 'gen': 2, 'pin': '198.51.100.7'},
                {'port': 44001, 'to': '198.51.100.9:51903', 'pair': 'c\nd', 'gen': 1, 'pin': None}]
        text = steps_sfnetpath.relay_nft(work)
        lines = [line.strip() for line in text.splitlines()]
        first = [i for i, line in enumerate(lines) if 'udp dport 44000' in line]
        self.assertIn('ip saddr != 198.51.100.7', lines[first[0]])
        self.assertIn('update @relay_rate4 { ip saddr limit rate over 25000/second', lines[first[1]])
        self.assertIn('limit rate over 50000/second', lines[first[2]])
        self.assertNotIn('saddr !=', ''.join(line for line in lines if 'udp dport 44001' in line))
        self.assertEqual([line for line in lines if 'accept' in line], ['type filter hook input priority -160; policy accept;'], 'no rule accepts')
        if shutil.which('nft'):
            got = subprocess.run(['nft', '-c', '-f', '-'], input=text, capture_output=True, text=True)
            if 'Operation not permitted' not in got.stderr:
                self.assertEqual(got.returncode, 0, got.stderr)

    def test_a_step_with_a_rollback_timer_is_refused_for_ansible_and_needs_its_timer(self):
        t = {'type': 'sfnet-relay', 'host': 'r1', 'params': {'state': 'present', 'rollback': '10'}}
        out = json.dumps(changes.EXTRA['sfnet-relay']['ansible'](t, None))
        self.assertIn('an Ansible export does not have', out)
        with self.assertRaisesRegex(ValueError, 'rollback timer'):
            changes.VALIDATE['sfnet-relay']({'state': 'present', 'rollback': ''}, 'step 1')
        changes.VALIDATE['sfnet-relay']({'state': 'present', 'rollback': '10'}, 'step 1')


class Planned(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'admin', PW, 'admin')
        for name in ('nas', 'pi', 'relay1'):
            self.conn.execute(f"INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json, last_scanned_at) VALUES (:h, :h, 22, 'scan', '{{}}', {self.db.ts(':t')})",
                              {'h': name, 't': 1600000000})
        alerts.set_setting(self.conn, 'sfnet', json.loads(json.dumps(NET)), 'test')
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, VAULT_SECRET.encode()).init()
        self.open_vault = lambda: vault.Vault(self.db, self.conn).unlock()

    def applied(self, plan_id, host, output, confirmed=True):
        """The plan's run on host ended clean with this output, as deploy.start_group would report it, and the confirm run after it
        says what the host's timer did."""
        from storageforge_index import deploy
        plan = {**changes.get_plan(self.conn, plan_id), 'id': plan_id}
        items = changes.deploy_items(self.db, self.conn, plan, 'apply', 'gabe')
        item = next(i for i in items if i.get('host') == host and 'script' in i)
        said = {'output': 'FW-ROLLBACK confirmed\n' if confirmed else 'FW-ROLLBACK reverted\n', 'status': 'ok'}
        with mock.patch.object(deploy, 'run', return_value=said), mock.patch.object(deploy, 'mark_deployed'):
            item['on_ok']({'output': output, 'status': 'ok'})

    def relays(self):
        return sorted((t['host'], t['params']['state'], t['params']['rollback']) for t in sfnetwork.tasks(self.conn) if t['type'] == 'sfnet-relay')

    def test_tasks_emit_sfnet_relay_only_on_relay_members_always_with_a_rollback(self):
        self.assertEqual(self.relays(), [], 'not measuring: nothing relays')
        sfnetwork.set_measure(self.conn, True, 'gabe')
        self.assertEqual(self.relays(), [('relay1', 'present', '10')])
        # the controller's link calls nas, which relay1 can reach: relay1 carries it on the first port. The link and pi are both
        # behind NAT (the link has no endpoint): relay1 carries that pair as a learning relay, on the next port (test_sfnet_learn)
        want: list = []
        sfnetwork.tasks(self.conn, staged_out=want)
        self.assertEqual([(x['pair'], x['relay'], x['port'], x['caller'], x['callee']) for x in want if not x.get('learn')],
                         [(sfnet.pair_key(sfcontroller.NAME, 'nas'), 'relay1', 44000, sfcontroller.NAME, 'nas')])
        self.assertEqual([(x['pair'], x['relay'], x['port']) for x in want if x.get('learn')], [(sfnet.pair_key(sfcontroller.NAME, 'pi'), 'relay1', 44001)])
        # every task of the kind on any plan the network makes carries a rollback; the plan keeps the allocations for the scripts
        made = sfnetwork.plan(self.conn, 'gabe', self.open_vault)
        self.assertTrue(made['plan_id'])
        self.assertEqual(sfnetwork.load(self.conn)['allocations'], want)
        work = sfnetwork.relay_work(sfnetwork.load(self.conn), 'relay1')
        self.assertEqual([(x['port'], x['to'], x['pin']) for x in work], [(44000, '192.0.2.10:51903', None), (44001, None, None)])
        # once the step said what runs there, and its timer was confirmed, nothing is planned again; another member never gets the step
        blob = steps_sfnetpath.relay_blob(work).encode()
        out = f'  ok        this host relays 2 port(s): 44000 44001\nRELAY-UNITS {hashlib.sha256(blob).hexdigest()} 44000 44001\nFW-ROLLBACK armed\n'
        self.assertNotIn('on_output', changes.EXTRA['sfnet-relay'], 'what a run printed is not enough: its timer may take it back')
        self.applied(made['plan_id'], 'relay1', out, confirmed=False)
        self.assertEqual(self.relays(), [('relay1', 'present', '10')], 'never confirmed: the timer took it back, and it is planned again')
        self.applied(made['plan_id'], 'relay1', out, confirmed=True)
        self.assertEqual(self.relays(), [])
        # the role taken away: absent, still with its timer
        sfnetwork.set_relay(self.conn, 'relay1', 'gabe', relay=False)
        self.assertEqual(self.relays(), [('relay1', 'absent', '10')])

    def test_a_private_target_needs_the_relay_in_its_failure_domain(self):
        network = sfnetwork.load(self.conn)
        sfnet.member(network, 'nas')['endpoint'] = '192.168.1.20'
        alerts.set_setting(self.conn, 'sfnet', {k: v for k, v in network.items() if k != 'devices'}, 'test')
        sfnetwork.set_measure(self.conn, True, 'gabe')
        allocs, why = sfnetwork.staged(self.conn)
        self.assertEqual([x for x in allocs if not x.get('learn')], [], 'the link and pi, both behind NAT, have a learning relay: no target')
        self.assertTrue(any('not a public address' in w for w in why), why)
        sfnetwork.set_relay(self.conn, 'nas', 'gabe', domain='office')            # relay1 is in office too
        allocs, why = sfnetwork.staged(self.conn)
        self.assertEqual([x['relay'] for x in allocs if not x.get('learn')], ['relay1'])

    def test_the_signed_paths_name_only_relays_in_place_and_the_probe_reads_its_steer_file(self):
        sfnetwork.set_measure(self.conn, True, 'gabe')
        sfnetwork.plan(self.conn, 'gabe', self.open_vault)
        network = sfnetwork.load(self.conn)
        self.assertIsNone(sfnetwork.current_paths(self.conn, network), 'no port in place yet')
        # a port of that number in place, forwarding as other allocations had it (a plan never applied since): not named
        sfnetwork.record_relay(self.conn, 'relay1', [44000], 'e' * 64)
        self.assertIsNone(sfnetwork.current_paths(self.conn), 'the port runs, but not to where these allocations send it')
        self.assertEqual([x['placed'] for x in sfnetwork.paths(self.conn)['relays']], [False, False])
        got = sfnetwork.paths(self.conn)
        self.assertEqual((got['relaying'], got['observe']), (True, False))
        self.assertEqual([(x['relay'], x['port'], x['placed'], x['learn']) for x in got['relays']], [('relay1', 44000, False, False), ('relay1', 44001, False, True)])
        sfnetwork.record_relay(self.conn, 'relay1', [44000], sfnetwork.relay_sha(sfnetwork.load(self.conn), 'relay1'))
        self.assertEqual([x['placed'] for x in sfnetwork.paths(self.conn)['relays']], [True, False], 'the learning port is not said to run')
        from storageforge_index import cryptoinventory
        rows = {r['id']: r for r in cryptoinventory._wireguard(self.conn)}
        self.assertEqual(rows['sfnet-relays']['status'], 'hybrid')
        self.assertIn('holds no key', rows['sfnet-relays']['detail'])
        section = sfnetwork.current_paths(self.conn)
        self.assertEqual(section['pairs'], [{'pair': sorted([sfcontroller.NAME, 'nas']), 'caller': sfcontroller.NAME, 'callee': 'nas', 'mode': 'direct',
                                             'direct': '192.0.2.10:51903', 'underlay': None,
                                             'relays': [{'relay': 'relay1', 'endpoint': '192.0.2.10:44000', 'port': 44000, 'gen': 1}]}])
        # nas in relay1's failure domain: the relay is near, and the callee's pull follows it at its LAN address
        sfnetwork.set_relay(self.conn, 'nas', 'gabe', domain='office')
        self.assertEqual(sfnetwork.current_paths(self.conn)['pairs'][0]['relays'][0].get('near'), True)
        sfnetwork.set_relay(self.conn, 'nas', 'gabe', domain='')
        # every member's probe names the steer file the pull timer writes
        conf = sfnetwork.path_conf(sfnetwork.load(self.conn), 'pi')
        self.assertIn('mode steer', conf.splitlines())
        self.assertIn(f'paths {rp.STEER_FILE}', conf.splitlines())
        # the controller's link is the caller here: its own configuration carries the pair inline
        with mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: self.tmp, sfcontroller.STATE_ENV: self.tmp}):
            link = sfnetwork.link_path_conf(self.conn, sfnetwork.load(self.conn))
        self.assertIn(f'via {key(2)} 192.0.2.10:44000 relay1', link.splitlines())
        self.assertNotIn('paths ', link)
        # the drill knows the pairs the link calls, and relay1's failure domain
        self.assertEqual(sfnetwork.drill_lines(sfnetwork.load(self.conn), sfcontroller.NAME),
                         [f'peer {key(2)} 10.203.0.2 nas', 'domain relay1 office'])

    def test_sign_directory_carries_the_paths_and_both_signatures(self):
        sfnetwork.set_measure(self.conn, True, 'gabe')
        sfnetwork.plan(self.conn, 'gabe', self.open_vault)
        sfnetwork.record_relay(self.conn, 'relay1', [44000], sfnetwork.relay_sha(sfnetwork.load(self.conn), 'relay1'))
        ed, pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        pq_line = pqsign.public_line(pq_raw(pq))
        rec = sfnetwork.sign_directory(self.conn, ed, ed_line(ed), pq=pq, pq_public=pq_line, now=NOW)
        got = sfnet.verify_directory(rec['directory_json'], rec['signature'], [ed_line(ed)], now=NOW + 1, mldsa_signers=[pq_line], require_pq=True)
        self.assertEqual(got['paths']['pairs'][0]['relays'][0]['relay'], 'relay1')
        with self.assertRaises(sfnet.NetworkError):
            sfnet.verify_directory(rec['directory_json'], rec['signature'].split(pqsign.BEGIN)[0], [ed_line(ed)], now=NOW + 1)

    def signed(self):
        sfnetwork.set_measure(self.conn, True, 'gabe')
        sfnetwork.plan(self.conn, 'gabe', self.open_vault)
        sfnetwork.record_relay(self.conn, 'relay1', [44000], sfnetwork.relay_sha(sfnetwork.load(self.conn), 'relay1'))
        ed, pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        sfnetwork.sign_directory(self.conn, ed, ed_line(ed), pq=pq, pq_public=pqsign.public_line(pq_raw(pq)), now=int(time.time()))
        return sfnetwork.signed_paths(self.conn)

    def test_a_caller_at_a_fixed_endpoint_is_planned_its_steer_file_where_its_probe_steers_by_an_older_one(self):
        doc = self.signed()
        # pi calls nas in these paths (a member at a fixed endpoint has no pull timer of its own)
        doc = {**doc, 'paths': {**doc['paths'], 'pairs': [{**doc['paths']['pairs'][0], 'pair': ['nas', 'pi'], 'caller': 'pi', 'callee': 'nas'}]}}
        reading = lambda seq: {'pi': ({'path': {'conf': 'x', 'paths': {'seq': seq, 'expires': 0}}}, NOW)}  # noqa: E731
        steps = lambda infra, capable=True: [t for t in self.tasks_with(doc, infra, capable) if t['type'] == 'sfnet-directory']  # noqa: E731
        self.assertEqual(steps(reading(0)), [{'type': 'sfnet-directory', 'host': 'pi', 'params': {'state': 'present'}}])
        self.assertEqual(steps(reading(doc['seq'])), [], 'its probe steers by these paths already')
        self.assertEqual(steps({}), [], 'no probe state read: nothing to say it is behind')
        self.assertEqual(steps(reading(0), capable=False), [], 'a runner that cannot check ML-DSA-87 would write no steer file')
        network = sfnetwork.load(self.conn)
        with mock.patch.object(sfnetwork, 'signed_paths', return_value=doc), mock.patch.object(sfnetwork, '_verifies_mldsa', return_value=False):
            self.assertIn('pi: its path probe steers by signed paths seq 0', ' '.join(sfnetwork.steer_behind(self.conn, network, reading(0))))
        # what the step writes for pi: its pair by nas's key, by the payload's seq and expiry
        text = sfnetwork.steer_file_of(doc, 'pi')
        self.assertIn(f'seq {doc["seq"]}\n', text)
        self.assertIn(f'path {key(2)} 192.0.2.10:51903 none\nvia {key(2)} 192.0.2.10:44000 relay1\n', text)
        self.assertEqual([x for x in sfnetwork.steer_file_of(doc, 'nas').splitlines() if x.startswith(('path ', 'via '))], [], 'the callee steers nothing')

    def tasks_with(self, doc, infra, capable):
        with mock.patch.object(sfnetwork, 'signed_paths', return_value=doc), mock.patch.object(sfnetwork, '_infra', return_value=infra), \
                mock.patch.object(sfnetwork, '_verifies_mldsa', return_value=capable):
            return sfnetwork.tasks(self.conn)

    @unittest.skipUnless(MLDSA_OPENSSL and shutil.which('ssh-keygen'), 'needs openssl 3.5 or later and ssh-keygen')
    def test_the_directory_step_writes_the_steer_file_only_from_a_payload_whose_ml_dsa_signature_it_checked(self):
        import shlex
        from storageforge_index import steps_infra
        doc = self.signed()
        caller = sfcontroller.NAME                       # the only caller in these paths: the step is run as if on it
        words = ['present', *steps_infra._sfnet_directory_args(self.conn, {'host': caller, 'params': {'state': 'present'}})]
        self.assertTrue(words[8], 'the plan carries the steer file')
        d = Path(self.tmp)
        (d / 'bin').mkdir()
        env = {**os.environ, 'SFNET_STATE': str(d / 'state'), 'SFNET_STEER': str(d / 'steer' / 'sfnet-steer.conf')}
        run = lambda env=env: subprocess.run(['bash', '-c', STEP_HARNESS + 'APPLY=1\n' + steps_infra.SFNET_DIR_BASH + '\nt_sfnet_directory '  # noqa: E731
                                              + ' '.join(shlex.quote(w) for w in words) + '\n'], capture_output=True, text=True, env=env, timeout=60).stdout
        out = run()
        self.assertNotIn('conflict', out)
        self.assertEqual((d / 'steer' / 'sfnet-steer.conf').read_text(), sfnetwork.steer_file_of(doc, caller))
        self.assertEqual(oct((d / 'steer' / 'sfnet-steer.conf').stat().st_mode & 0o777), '0o644')
        self.assertIn('steers 1 pair(s) by the signed paths', out)
        self.assertNotIn('doing', run(), 'the same seq and the same steer file: nothing to do')
        (d / 'steer' / 'sfnet-steer.conf').write_text('seq 0\n')
        self.assertIn('doing: write the steer file of the path probe', run(), 'a steer file that is not the one wanted is written again at the same seq')
        self.assertEqual((d / 'steer' / 'sfnet-steer.conf').read_text(), sfnetwork.steer_file_of(doc, caller))
        # where the ML-DSA-87 signature cannot be checked: the directory is written, the steer file is not
        shutil.rmtree(d / 'state')
        (d / 'steer' / 'sfnet-steer.conf').unlink()
        no_mldsa_openssl(d / 'bin')
        out = run({**env, 'PATH': f'{d / "bin"}:{os.environ["PATH"]}'})
        self.assertIn('conflict: the relay paths are not taken', out)
        self.assertFalse((d / 'steer' / 'sfnet-steer.conf').exists())
        self.assertNotIn("'", steps_infra.SFNET_DIR_BASH)


class LinkV3(unittest.TestCase):
    def test_the_link_carries_the_probe_and_refuses_a_configuration_for_another_interface(self):
        self.assertEqual(sfcontroller.LINK_PROBE, 3)
        self.assertGreaterEqual(sfcontroller.LINK_VERSION, sfcontroller.LINK_PROBE)
        self.assertIn(f'VERSION={sfcontroller.LINK_VERSION}\n', sfcontroller.LINK)
        self.assertIn(base64.b64encode(rp.AGENT.encode()).decode(), sfcontroller.LINK)
        self.assertNotIn("'", sfcontroller.LINK)
        self.assertNotIn('dump', rp.AGENT, 'the probe never reads the private key a dump begins with')
        self.assertIn('grep -qxF "iface $IFACE" "$PWANT"', sfcontroller.LINK)
        self.assertIn('grep -q "^paths[[:space:]]" "$PWANT"', sfcontroller.LINK)
        p = subprocess.run(['bash', '-n'], input=sfcontroller.LINK, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_the_controller_writes_the_conf_and_reads_the_state_back(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: str(d), sfcontroller.STATE_ENV: str(d)}):
            sfcontroller.write_path('self x\n')
            self.assertEqual(sfcontroller.wanted_path(), 'self x\n')
            sfcontroller.write_path(None)
            self.assertIsNone(sfcontroller.wanted_path())
            st = {'format': 1, 'agent': 3, 'self': sfcontroller.NAME, 'iface': 'sf0', 'mode': 'steer', 'conf': 'a' * 64, 'every': 2,
                  'written': NOW, 'peers': {}, 'paths': {'seq': 0, 'expires': 0}}
            (d / 'sf0.path.json').write_text(json.dumps(st))
            got, at = sfcontroller.path_state()
            self.assertEqual((got['self'], got['mode']), (sfcontroller.NAME, 'steer'))
            self.assertGreater(at, 0)

    def test_the_link_runs_the_probe_from_the_want_folder(self):
        """The link's probe_sync against stand-ins: a configuration for sf0 starts it, one naming another interface stops it."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / 'want').mkdir()
        (d / 'state').mkdir()
        lib = sfcontroller.LINK.rsplit('case ${1:-run} in', 1)[0]
        conf = rp.agent_conf(rp.sfnet_ring(NET, sfcontroller.NAME, link_agent=True), sfcontroller.NAME, 'sf0', sfcontroller.PATH_STATE)
        (d / 'want' / 'sf0.path').write_text(conf)
        script = (lib + f'\nSTATE_DIR={d}/state; WANT_DIR={d}/want; PWANT=$WANT_DIR/$IFACE.path; PSTATE=$STATE_DIR/$IFACE.path.json\n'
                  'probe_sync; sleep 3; [[ -s $PSTATE ]] && echo STATE-WRITTEN\n'
                  'was=$PPID_; sed -i "s/^iface sf0$/iface eth0/" "$PWANT"; probe_sync; sleep 0.5; [[ -z $PPID_ ]] && ! kill -0 "$was" 2>/dev/null && echo STOPPED\n'
                  'probe_stop; rm -rf "$PDIR"\n')
        bin_ = d / 'bin'
        bin_.mkdir()
        for name, text in STANDINS.items():
            (bin_ / name).write_text(text)
            (bin_ / name).chmod(0o755)
        script = script.replace('bash "$PDIR/storageforge-path" run', f'PATH={bin_}:$PATH bash "$PDIR/storageforge-path" run')
        env = {**os.environ, 'PATH': f'{bin_}:{os.environ["PATH"]}', 'FAKE': str(d)}
        p = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60, env=env)
        self.assertIn('STATE-WRITTEN', p.stdout, p.stderr)
        self.assertIn('STOPPED', p.stdout, p.stderr)

    def test_the_link_refuses_a_line_the_probe_would_read_otherwise_than_the_checks(self):
        """The probe splits its lines on blanks and tabs: a paths or second iface line hidden behind a leading blank or a tab is
        refused like a plain one, and the probe never starts."""
        lib = sfcontroller.LINK.rsplit('case ${1:-run} in', 1)[0]
        conf = rp.agent_conf(rp.sfnet_ring(NET, sfcontroller.NAME, link_agent=True), sfcontroller.NAME, 'sf0', sfcontroller.PATH_STATE)
        for extra in (' paths /etc/shadow', '\tpaths /etc/shadow', 'paths\t/etc/shadow', ' iface eth0', 'iface\teth0'):
            d = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, d, True)
            (d / 'want').mkdir()
            (d / 'want' / 'sf0.path').write_text(conf + extra + '\n')
            script = (lib + f'\nSTATE_DIR={d}/state; WANT_DIR={d}/want; PWANT=$WANT_DIR/$IFACE.path; PSTATE=$STATE_DIR/$IFACE.path.json\n'
                      'bash() { echo STARTED; }\nprobe_sync\n[[ -z ${PPID_:-} && -z ${PDIR:-} ]] && echo REFUSED\n')
            p = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True, timeout=30)
            self.assertIn('REFUSED', p.stdout, (extra, p.stdout, p.stderr))
            self.assertNotIn('STARTED', p.stdout, extra)


class Steer(unittest.TestCase):
    """The probe in steer mode with a steer file and a force file, against stand-ins for ping and wg."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.fake = self.d / 'bin', self.d / 'fake'
        self.bin.mkdir()
        self.fake.mkdir()
        for name, text in STANDINS.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        # wg: a set is kept (and the endpoint it gave); show endpoints says that one, or where the peer roamed to ($FAKE/roam)
        (self.bin / 'wg').write_text('#!/bin/bash\nif [[ $1 == set ]]; then echo "$*" >>"$FAKE/set"; printf "%s\\t%s\\n" "$4" "$6" >"$FAKE/ep"; exit 0; fi\n'
                                     'if [[ $3 == endpoints ]]; then if [[ -s $FAKE/roam ]]; then cat "$FAKE/roam"; else cat "$FAKE/ep" 2>/dev/null; fi; exit 0; fi\n'
                                     'case ${3:-} in latest-handshakes) cut -f1,5 "$FAKE/dump" 2>/dev/null; exit 0 ;; transfer) cut -f1,6,7 "$FAKE/dump" 2>/dev/null; exit 0 ;; esac\n'
                                     'printf "priv\\tpub\\t51903\\toff\\n"\ncat "$FAKE/dump" 2>/dev/null\n')
        self.agent = self.d / 'storageforge-path'
        self.agent.write_text(rp.AGENT.replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={self.bin}:', 1))
        self.ring = rp.sfnet_ring(NET, sfcontroller.NAME)
        self.steer_file = self.d / 'steer.conf'
        conf = rp.agent_conf(self.ring, 'pi', 'sf0', str(self.d / 'state.json'), {'probe_every': 1}, steer_file=str(self.steer_file))
        (self.d / 'path.conf').write_text(conf)
        self.env = {**os.environ, 'FAKE': str(self.fake), 'STORAGEFORGE_PATH_CONF': str(self.d / 'path.conf'),
                    'STORAGEFORGE_PATH_FORCE': str(self.d / 'force')}

    def script(self, body):
        lib = self.agent.read_text().rsplit('case ${1:-run} in', 1)[0]
        (self.d / 'lib.sh').write_text(lib)
        p = subprocess.run(['bash', '-c', f'source {self.d}/lib.sh\nWORK=$(mktemp -d)\n{body}\nrm -rf "$WORK"\n'], capture_output=True, text=True,
                           timeout=60, env=self.env)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p

    def test_the_steer_file_is_read_each_round_and_its_seq_reaches_the_state(self):
        steer = {'nas': {'direct': '192.0.2.10:51903', 'underlay': None, 'via': [('relay1', '192.0.2.10:44000')]}}
        self.steer_file.write_text(rp.steer_text(rp.steer_lines(self.ring, steer), 7, NOW + 60))
        p = self.script('load_conf || exit 1\necho "$MODE ${SDIR[' + key(2) + ']} ${#VEP[@]} $PSEQ $PEXP"')
        self.assertEqual(p.stdout.split(), ['steer', '192.0.2.10:51903', '1', '7', str(NOW + 60)])
        self.script('load_conf || exit 1\nround')
        st = rp.parse_state((self.d / 'state.json').read_text())
        self.assertEqual(st['paths'], {'seq': 7, 'expires': NOW + 60})
        # a steer file with a line of another kind keeps the good lines; a missing one is no path
        self.steer_file.write_text('seq 8\nexpires 9\nrun rm -rf /\n' + '\n'.join(rp.steer_lines(self.ring, steer)) + '\n')
        p = self.script('load_conf || exit 1\necho "${#SDIR[@]} $PSEQ"')
        self.assertEqual(p.stdout.split(), ['1', '8'])
        self.steer_file.unlink()
        p = self.script('load_conf || exit 1\necho "${#SDIR[@]} $MODE"')
        self.assertEqual(p.stdout.split(), ['0', 'steer'])

    def test_a_trial_of_the_direct_path_counts_only_while_the_peer_is_still_there(self):
        """While relayed, the callee's packets come through the relay, and WireGuard moves the peer back to the relay by itself the
        moment one arrives: a ping that answers then went through the relay, and says nothing of the direct path."""
        steer = {'nas': {'direct': '192.0.2.10:51903', 'underlay': None, 'via': [('relay1', '192.0.2.10:44000')]}}
        self.steer_file.write_text(rp.steer_text(rp.steer_lines(self.ring, steer), 1, NOW + 60))
        (self.fake / 'answers').write_text('10.203.0.2\n')
        body = ('load_conf || exit 1\nfor ((i = 0; i < NPEERS; i++)); do [[ ${PNAME[i]} == nas ]] && break; done\n'
                'MD[nas]=relay VI[nas]=relay1 VE[nas]=192.0.2.10:44000 NT[nas]=1 BK[nas]=0 HU[nas]=0 ST[nas]=up\n'
                'steer_peer "$i" 100\necho "MODE ${MD[nas]} ${NT[nas]}"')
        (self.fake / 'roam').write_text(f'{key(2)}\t192.0.2.10:44000\n')
        p = self.script(body)
        self.assertIn('MODE relay 220', p.stdout, 'the trial failed, and the next is one step further on the backoff (120 s)')
        self.assertTrue((self.fake / 'set').read_text().splitlines()[-1].endswith('endpoint 192.0.2.10:44000'), 'and the peer is at its relay')
        (self.fake / 'roam').unlink()
        (self.fake / 'set').unlink()
        p = self.script(body)
        self.assertIn('MODE direct', p.stdout, 'with the peer still at its direct endpoint, the answer counts')

    def test_a_direct_pair_is_pointed_back_at_its_direct_endpoint(self):
        """Back from a relay, a packet the callee still sent through it moves WireGuard there by itself: the probe points it back."""
        steer = {'nas': {'direct': '192.0.2.10:51903', 'underlay': None, 'via': [('relay1', '192.0.2.10:44000')]}}
        self.steer_file.write_text(rp.steer_text(rp.steer_lines(self.ring, steer), 1, NOW + 60))
        (self.fake / 'answers').write_text('10.203.0.2\n')
        body = ('load_conf || exit 1\nfor ((i = 0; i < NPEERS; i++)); do [[ ${PNAME[i]} == nas ]] && break; done\n'
                f'MD[nas]=direct ST[nas]=up EPN[{key(2)}]=@EP@\nsteer_peer "$i" 100\necho "MODE ${{MD[nas]}}"')
        p = self.script(body.replace('@EP@', '192.0.2.10:44000'))
        self.assertIn('MODE direct', p.stdout)
        self.assertEqual((self.fake / 'set').read_text().splitlines(), [f'set sf0 peer {key(2)} endpoint 192.0.2.10:51903'])
        (self.fake / 'set').unlink()
        self.script(body.replace('@EP@', '192.0.2.10:51903'))
        self.assertFalse((self.fake / 'set').exists(), 'where it is already, nothing is set')
        # an address of the peer that is none of its relays (a second uplink it roamed to by itself) is left alone, not reset each round
        self.script(body.replace('@EP@', '203.0.113.77:51903'))
        self.assertFalse((self.fake / 'set').exists(), 'only a relay of the pair is taken back from')

    def test_the_state_is_readable_by_others_whatever_the_umask(self):
        """The controller's link runs the probe under umask 077 as root, and the server reads the state as another user."""
        self.script('umask 077\nload_conf || exit 1\nround')
        self.assertEqual(os.stat(self.d / 'state.json').st_mode & 0o777, 0o644)

    def test_the_backoff_of_the_policy_is_taken_with_any_number_of_steps(self):
        """policy_of() takes 1 to 8 steps; the probe once took exactly 4 and kept 60 120 300 900 for anything else."""
        for steps in ([10], [10, 20], [60, 120, 300, 900], [10, 20, 30, 40, 50, 60, 70, 80]):
            conf = rp.agent_conf(self.ring, 'pi', 'sf0', str(self.d / 'state.json'), {'trial_backoff': steps}, steer_file=str(self.steer_file))
            (self.d / 'path.conf').write_text(conf)
            p = self.script('load_conf || exit 1\necho "${BACKOFF[*]}"')
            self.assertEqual(p.stdout.split(), [str(x) for x in steps])

    def test_a_drill_holds_the_pair_on_a_relay_and_gives_it_back_when_it_ends(self):
        steer = {'nas': {'direct': '192.0.2.10:51903', 'underlay': None, 'via': [('relay1', '192.0.2.10:44000')]}}
        self.steer_file.write_text(rp.steer_text(rp.steer_lines(self.ring, steer), 1, NOW + 60))
        (self.fake / 'answers').write_text('10.203.0.2\n')
        (self.d / 'force').write_text(f'force {key(2)} 0 {int(time.time()) + 30}\n')
        self.script('load_conf || exit 1\nround\nrm -f "$STORAGEFORGE_PATH_FORCE"\nround')
        sets = (self.fake / 'set').read_text().splitlines()
        self.assertEqual(sets, [f'set sf0 peer {key(2)} endpoint 192.0.2.10:44000', f'set sf0 peer {key(2)} endpoint 192.0.2.10:51903'])
        sw = rp.parse_state((self.d / 'state.json').read_text())['peers']['nas']['switches']
        self.assertEqual([s['cause'] for s in sw], ['drill-over', 'drill'])
        # a force line past its time is nothing: the peer stays where it is, at its direct endpoint
        (self.fake / 'set').unlink()
        (self.fake / 'dump').write_text(f'{key(2)}\t(none)\t192.0.2.10:51903\t10.203.0.2/32\t0\t0\t0\toff\n')
        (self.d / 'force').write_text(f'force {key(2)} 0 {int(time.time()) - 1}\n')
        self.script('load_conf || exit 1\nround')
        self.assertFalse((self.fake / 'set').exists())


NS_OK = bool(shutil.which('nft') and shutil.which('unshare') and shutil.which('nsenter')) \
    and subprocess.run(['unshare', '-rn', 'true'], capture_output=True).returncode == 0


@unittest.skipUnless(NS_OK, 'needs nft, unshare and nsenter, and a user namespace')
class RelayOnAHost(unittest.TestCase):
    """The sfnet-relay step in bash, with storageforge-fwrules and the real nft of a network namespace, a stand-in systemctl and a
    stand-in socat: the units, the ports and the relay table go in under the rollback timer, the timer takes them all back, a second
    run changes nothing, absent takes them away, and a relay is refused without its timer or with a socat that has no max-children."""

    WORK = [{'port': 44000, 'to': '198.51.100.8:51903', 'pair': 'a\nb', 'gen': 1, 'pin': '198.51.100.7'},
            {'port': 44001, 'to': '198.51.100.9:51903', 'pair': 'c\nd', 'gen': 1, 'pin': None}]

    def setUp(self):
        try:
            from test_fwrules_v2 import STUBS, fwrules_text
            from test_wave_net import Namespace
        except ImportError:
            from tests.test_fwrules_v2 import STUBS, fwrules_text
            from tests.test_wave_net import Namespace
        from storageforge_index import steps_infra
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin = self.d / 'bin'
        self.bin.mkdir()
        for name, body in {**STUBS, 'socat': 'echo "    max-children  groups=CHILD"'}.items():
            (self.bin / name).write_text(f'#!/bin/bash\n{body}\n')
            (self.bin / name).chmod(0o755)
        prog = self.d / 'storageforge-fwrules'
        prog.write_text(fwrules_text(self.bin))
        prog.chmod(0o755)
        (self.d / 'units').mkdir()
        self.env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'LOG': str(self.d / 'log'), 'SF_FW_DIR': str(self.d / 'fw'),
                    'SF_FW_UNDO': str(self.d / 'undo'), 'PROG': str(prog), 'FW': str(prog), 'SF_UNIT_DIR': str(self.d / 'units'),
                    'SF_SYSTEMD_RUN': str(self.d)}
        self.ns = Namespace()
        self.addCleanup(lambda: self.ns.close())
        self.body = (changes.bash_fn(steps_infra.BASH, 'fw_need_nft', 'fw_arm', 'fw_note', 'fw_id') + steps_sfnetpath.RELAY_BASH)

    def sh(self, script, ok=True):
        r = self.ns.run(script, self.env)
        if ok:
            self.assertEqual(r.returncode, 0, f'{r.stdout}{r.stderr}')
        return r.stdout

    def step(self, state='present', roll='10', work=None):
        blob = steps_sfnetpath.relay_blob(self.WORK if work is None else work).encode()
        words = [state, roll, base64.b64encode(blob).decode(), hashlib.sha256(blob).hexdigest(), '2'] if state == 'present' else [state, roll, '', '', '0']
        harness = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { echo "info: $*"; }\n'
                   'act() { echo "doing: $*"; }\npkg_add() { return 1; }\nPROBLEMS=0 APPLY=1\nfw_tool() { FW=$PROG; }\n')
        return self.sh(harness + self.body + '\nt_sfnet_relay ' + ' '.join(f"'{w}'" for w in words) + '\nexit $((PROBLEMS > 0))\n', ok=False)

    def units(self):
        return sorted(p.name for p in (self.d / 'units').iterdir() if not p.name.startswith('.'))

    def has_port(self, port):
        i = hashlib.sha256(f'allow udp {port} - - input'.encode()).hexdigest()[:12]
        return self.ns.run(f'"$FW" has {i} allow udp {port} - - input', self.env).returncode == 0

    def table(self):
        return self.ns.run('nft list table inet storageforge_relay', self.env).stdout

    def test_in_under_the_timer_back_with_it_and_away_with_absent(self):
        out = self.step()
        self.assertNotIn('conflict', out)
        self.assertIn('doing: relay 2 pair(s) of the storage network: UDP 44000 44001', out)
        self.assertEqual(self.units(), ['storageforge-relay@44000.service', 'storageforge-relay@44001.service'])
        self.assertEqual((self.d / 'units' / 'storageforge-relay@44000.service').read_text(), steps_sfnetpath.relay_unit(44000, '198.51.100.8:51903', 'a and b'))
        self.assertTrue(self.has_port(44000) and self.has_port(44001))
        self.assertIn('ip saddr != 198.51.100.7', self.table())
        sha = hashlib.sha256(steps_sfnetpath.relay_blob(self.WORK).encode()).hexdigest()
        self.assertIn(f'RELAY-UNITS {sha} 44000 44001', out)
        self.assertRegex(out, steps_sfnetpath.RELAY_PUT.pattern.replace('^', '(?m)^', 1))
        log = (self.d / 'log').read_text()
        self.assertIn('systemctl restart storageforge-relay@44000.service', log)
        self.assertIn('systemd-run', log, 'the rollback timer is armed')
        # the timer fires: the table, the ports and the units go
        self.assertIn('FW-ROLLBACK reverted', self.sh('"$FW" revert'))
        self.assertEqual(self.table(), '')
        self.assertFalse(self.has_port(44000) or self.has_port(44001))
        self.assertEqual(self.units(), [])
        # in again and confirmed; a second run changes nothing
        self.step()
        self.sh('"$FW" confirm')
        out = self.step()
        self.assertNotIn('doing:', out)
        self.assertIn('ok: this host relays 2 port(s): 44000 44001', out)
        # one pair fewer: its port and unit go, the other stays
        out = self.step(work=self.WORK[:1])
        self.assertIn('doing:', out)
        self.assertEqual(self.units(), ['storageforge-relay@44000.service'])
        self.assertFalse(self.has_port(44001))
        self.assertNotIn('44001', self.table())
        self.sh('"$FW" confirm')
        # absent: everything away, under the timer too
        out = self.step('absent')
        self.assertIn('doing: stop the relay of the storage network on this host', out)
        self.assertEqual((self.units(), self.table(), self.has_port(44000)), ([], '', False))
        self.assertIn('RELAY-UNITS - ', out)
        self.sh('"$FW" revert')
        self.assertEqual(self.units(), ['storageforge-relay@44000.service'], 'the timer brings back what absent took')
        self.assertTrue(self.has_port(44000))

    def test_a_stopped_unit_is_started_again_with_nothing_to_undo(self):
        self.step()
        self.sh('"$FW" confirm')
        # the units are in place and the same, but systemd says they stopped: only a restart is left to do, and nothing to take back
        from test_fwrules_v2 import STUBS
        (self.bin / 'systemctl').write_text('#!/bin/bash\n' + STUBS['systemctl'].replace('case $1 in\n', 'case $1 in\n  is-active) exit 3 ;;\n', 1) + '\n')
        (self.d / 'log').write_text('')
        out = self.step()
        self.assertNotIn('unbound variable', out + (self.d / 'log').read_text())
        self.assertNotIn('conflict', out)
        log = (self.d / 'log').read_text()
        self.assertIn('systemctl restart storageforge-relay@44000.service', log)
        self.assertNotIn('systemd-run', log, 'no timer armed when there is nothing to undo')
        self.assertIn('RELAY-UNITS ', out)

    def test_refused_without_a_timer_or_with_an_old_socat(self):
        self.assertIn('conflict: a relay needs a rollback timer', self.step(roll=''))
        (self.bin / 'socat').write_text('#!/bin/bash\necho "socat version 1.7.3.3"\n')
        self.assertIn('older than 1.7.4', self.step())
        self.assertEqual((self.units(), self.table()), ([], ''))


class Pull(unittest.TestCase):
    """The pull script on both ends of a relayed pair: it leaves the endpoint alone, and the caller's steer file is what
    ringpath.steer_text writes."""

    @unittest.skipUnless(shutil.which('ssh-keygen') and shutil.which('curl') and shutil.which('openssl'), 'needs ssh-keygen, curl and openssl')
    def test_neither_end_resets_a_relayed_endpoint_and_the_caller_writes_its_steer_file(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        ed, pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        n = relayed_net()
        doc = paths_doc(n)
        text = json.dumps(doc, separators=(',', ':'), sort_keys=True)
        sig = pqsign.hybrid(ed, pq, text.encode(), sfnet.DIRECTORY_NS)
        (d / 'dir.json').write_text(json.dumps({'directory_json': text, 'signature': sig, 'namespace': sfnet.DIRECTORY_NS}))
        script = sfnet.mirror_pull_script([f'file://{d}/dir.json'], [ed_line(ed)], mldsa_signers=[pqsign.public_line(pq_raw(pq))])
        (d / 'pull.sh').write_text(script)
        out = {}
        for host, own, peer_ep in (('a', 2, f'{RELAY_EP}:44000'), ('b', 3, f'{RELAY_EP}:40123'), ('b', 3, '192.0.2.66:51903')):
            h = d / f'{host}-{peer_ep.replace(":", "-")}'          # a colon in PATH would split it
            (h / 'bin').mkdir(parents=True)
            other = 3 if own == 2 else 2
            (h / 'bin' / 'wg').write_text(
                f'#!/bin/bash\ncase "$2 $3" in\n  "sf0 public-key") echo "{key(own)}" ;;\n  "sf0 endpoints") printf "%s\\t%s\\n" "{key(other)}" "{peer_ep}" ;;\n'
                f'  *) [[ $1 == set ]] && echo "$*" >>"{h}/set" ;;\nesac\nexit 0\n')
            (h / 'bin' / 'wg').chmod(0o755)
            env = {**os.environ, 'PATH': f'{h / "bin"}:{os.environ["PATH"]}', 'SFNET_STATE': str(h / 'state'), 'SFNET_STEER': str(h / 'steer.conf')}
            # the directory expires an hour after NOW: the script reads the clock, so the payload is made to last
            p = subprocess.run(['bash', str(d / 'pull.sh')], capture_output=True, text=True, env=env, timeout=60)
            out[(host, peer_ep)] = (p, h)
        for k, (p, h) in out.items():
            if 'an expired directory' in p.stderr:
                self.skipTest('the directory signed for the test has expired by the clock here')
        p, h = out[('a', f'{RELAY_EP}:44000')]
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue((h / 'steer.conf').exists(), p.stdout + p.stderr)
        sets = (h / 'set').read_text() if (h / 'set').exists() else ''
        self.assertNotIn(key(3), sets, 'the caller left its relayed peer alone')
        ring = {'nodes': {'b': {'public_key': key(3)}}}
        want = rp.steer_text(rp.steer_lines(ring, {'b': {'direct': '198.51.100.8:51903', 'underlay': None, 'via': [('r1', f'{RELAY_EP}:44000')]}}),
                             doc['seq'], doc['expires'], made_by='storageforge-sfnet-pull')
        self.assertEqual((h / 'steer.conf').read_text(), want)
        p, h = out[('b', f'{RELAY_EP}:40123')]
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn(key(2), (h / 'set').read_text() if (h / 'set').exists() else '', 'the callee left the roamed endpoint alone')
        self.assertIn('left the endpoint of a as it is', p.stdout)
        self.assertEqual([x for x in (h / 'steer.conf').read_text().splitlines() if x.startswith(('path ', 'via '))], [], 'the callee steers nothing')
        p, h = out[('b', '192.0.2.66:51903')]
        self.assertIn(f'set sf0 peer {key(2)} endpoint 198.51.100.7:51903', (h / 'set').read_text(), 'an unknown address is set back')

    def pull(self, d, doc, pq_pinned, host, peer_ep):
        """The pull script on host (a calls b) with wg showing its peer at peer_ep: (the run, what it set)."""
        ed, pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        text = json.dumps(doc, separators=(',', ':'), sort_keys=True)
        sig = pqsign.hybrid(ed, pq, text.encode(), sfnet.DIRECTORY_NS)
        h = d / f'{host}-{len(list(d.iterdir()))}'
        (h / 'bin').mkdir(parents=True)
        (h / 'dir.json').write_text(json.dumps({'directory_json': text, 'signature': sig, 'namespace': sfnet.DIRECTORY_NS}))
        script = sfnet.mirror_pull_script([f'file://{h}/dir.json'], [ed_line(ed)], mldsa_signers=[pqsign.public_line(pq_raw(pq))] if pq_pinned else [])
        own, other = (2, 3) if host == 'a' else (3, 2)
        (h / 'bin' / 'wg').write_text(
            f'#!/bin/bash\ncase "$2 $3" in\n  "sf0 public-key") echo "{key(own)}" ;;\n  "sf0 endpoints") printf "%s\\t%s\\n" "{key(other)}" "{peer_ep}" ;;\n'
            f'  *) [[ $1 == set ]] && echo "$*" >>"{h}/set" ;;\nesac\nexit 0\n')
        (h / 'bin' / 'wg').chmod(0o755)
        env = {**os.environ, 'PATH': f'{h / "bin"}:{os.environ["PATH"]}', 'SFNET_STATE': str(h / 'state'), 'SFNET_STEER': str(h / 'steer.conf')}
        p = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env, timeout=60)
        if 'an expired directory' in p.stderr:
            self.skipTest('the directory signed for the test has expired by the clock here')
        self.assertEqual(p.returncode, 0, p.stderr)
        return p, (h / 'set').read_text() if (h / 'set').exists() else ''

    @unittest.skipUnless(shutil.which('ssh-keygen') and shutil.which('curl') and shutil.which('openssl'), 'needs ssh-keygen, curl and openssl')
    def test_paths_unchecked_by_ml_dsa_steer_nothing_and_a_near_relay_is_followed_at_its_lan_address(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        n = relayed_net()
        doc = paths_doc(n)
        # no ML-DSA-87 key pinned: the paths are not taken, so the relayed endpoint is set back like any other
        p, sets = self.pull(d, doc, False, 'b', f'{RELAY_EP}:40123')
        self.assertIn(f'set sf0 peer {key(2)} endpoint 198.51.100.7:51903', sets, p.stdout + p.stderr)
        self.assertNotIn('left the endpoint', p.stdout)
        # the relay shares b's failure domain: b sees a's packets come from the relay's LAN address
        sfnet.member(n, 'b')['domain'] = 'dc1'
        near = sfnet.directory_payload(n, seq=4, issued=NOW, ttl=3600, paths={**doc['paths'], 'pairs': [
            {**doc['paths']['pairs'][0], 'relays': [{**doc['paths']['pairs'][0]['relays'][0], 'near': True}]}]})
        p, sets = self.pull(d, near, True, 'b', '192.168.7.4:38211')
        self.assertNotIn(key(2), sets, 'the callee left the endpoint at the near relay alone')
        self.assertIn('left the endpoint of a as it is', p.stdout)
        p, sets = self.pull(d, doc, True, 'b', '192.168.7.4:38211')
        self.assertIn(f'set sf0 peer {key(2)} endpoint 198.51.100.7:51903', sets, 'a LAN address with no near relay is set back')


if __name__ == '__main__':
    unittest.main()
