"""The learning relay in the storage network (the ring design, decision 6, phase 9): a pair with both ends behind NAT is no longer
"no relay possible". choose() marks it learn; the plan stages it on a relay member (never the controller's link) with the keys the
relay learns its ends by; the signed paths carry it with no direct endpoint needed; both ends' probes probe and steer it (learn
lines), from the steer file both ends' pull scripts write alike; the sfnet-relay step installs the learning relay's program and unit
beside socat's under the same rollback timer and meters; the lockdown's relay guard counts it. The forwarder itself is test_learnfwd;
the data path with real WireGuard, NATs and relays that fail is test_sfnet_ring_docker (its learning steps)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import alerts, changes, ringpath as rp, sfcontroller, sfnet, sfnetwork, steps_sfnetpath, users, vault
from test_sfnet import key
from test_ringpath import NET, STANDINS, member, net

PW = 'correct horse battery staple 9'
VAULT_SECRET = 'v' * 48
NOW = 1_800_000_000
LINK = sfcontroller.NAME


class Vectors(unittest.TestCase):
    def test_the_python_and_the_bash_learn_decisions_are_the_same(self):
        for name, (mode, cur, state, since, now, n, arrived, anchor), want in rp.LEARN_VECTORS:
            self.assertEqual(rp.learn_decide(mode, cur, state, since, now, n, rp.LEARN_SLOT, arrived, bool(anchor), rp.LEARN_EVERY, rp.LEARN_WINDOW),
                             want, name)
        lines = ''.join(' '.join(str(a) for a in args) + '\n' for _, args, _ in rp.LEARN_VECTORS)
        p = subprocess.run(['bash', '-c', rp.AGENT, 'storageforge-path', 'learn', str(rp.LEARN_SLOT), str(rp.LEARN_EVERY), str(rp.LEARN_WINDOW)], input=lines,
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        got = [tuple(int(x) if x.lstrip('-').isdigit() else x for x in line.split()) for line in p.stdout.splitlines()]
        self.assertEqual(got, [w for _, _, w in rp.LEARN_VECTORS])

    def test_the_python_and_the_bash_trials_of_the_direct_path_are_the_same(self):
        for name, (mode, state, since, now, seen, direct, ent, step, ts, hu), want in rp.LEARN_TRIAL_VECTORS:
            self.assertEqual(rp.learn_trial(mode, state, since, now, bool(seen), bool(direct), ent, step, ts, hu, rp.LEARN_BACKOFF, rp.LEARN_UP,
                                            rp.LEARN_WINDOW, rp.LEARN_SLOT), want, name)
        lines = ''.join(' '.join(str(a) for a in args) + '\n' for _, args, _ in rp.LEARN_TRIAL_VECTORS)
        p = subprocess.run(['bash', '-c', rp.AGENT, 'storageforge-path', 'learntrial', ' '.join(map(str, rp.LEARN_BACKOFF)), str(rp.LEARN_UP),
                            str(rp.LEARN_WINDOW), str(rp.LEARN_SLOT)], input=lines, capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        got = [tuple(int(x) if x.lstrip('-').isdigit() else x for x in line.split()) for line in p.stdout.splitlines()]
        self.assertEqual(got, [w for _, _, w in rp.LEARN_TRIAL_VECTORS])

    def test_the_agent_carries_the_keepalive_and_the_slot(self):
        self.assertIn(f'LKEEP={sfnet.KEEPALIVE}', rp.AGENT)
        self.assertEqual(rp.LEARN_KEEPALIVE, sfnet.KEEPALIVE)
        self.assertIn(f'LSLOT=$(( EVERY * {rp.SLOT_ROUNDS} ))', rp.AGENT)
        self.assertIn(f'(( LSLOT < {rp.LEARN_MIN_SLOT} )) && LSLOT={rp.LEARN_MIN_SLOT}', rp.AGENT)
        self.assertIn(f'(( LWIN < {rp.LEARN_TRIAL} )) && LWIN={rp.LEARN_TRIAL}', rp.AGENT)
        self.assertEqual([rp.learn_slot(e) for e in (1, 2, 3, 5)], [30, 30, 30, 50], 'never shorter than a WireGuard handshake after a move')
        self.assertEqual(rp.learn_slot(10, 20), 260, 'and longer than it takes to call a path down and wait out a trial')
        self.assertEqual(rp.VERSION, 5)


class Ring(unittest.TestCase):
    def test_both_ends_of_a_learning_pair_probe_it_and_are_given_learn_lines(self):
        ring = rp.sfnet_ring(NET, LINK, link_agent=True)
        self.assertTrue(rp.learns(ring, ring['nodes'][LINK], ring['nodes']['pi']))
        self.assertFalse(rp.learns(ring, ring['nodes'][LINK], ring['nodes']['nas']))
        self.assertFalse(rp.learns({**ring, 'network': 'sfedge'}, ring['nodes'][LINK], ring['nodes']['pi']), 'no learning relay on the edge')
        self.assertIn('pi', rp.probes_of(ring, LINK))
        self.assertIn(LINK, rp.probes_of(ring, 'pi'), 'the callee of a learning pair probes it too')
        self.assertNotIn('pi', rp.probes_of(ring, 'nas'), 'nas is reachable: pi calls it, and only pi probes that pair')
        steer = {LINK: {'learn': True, 'via': [('relay1', '192.0.2.10:44001'), ('pi', '1.2.3.4:44002'), ('relay2', 'nonsense')]}}
        conf = rp.agent_conf(ring, 'pi', 'sf0', '/tmp/s.json', None, steer=steer)
        self.assertIn('mode steer', conf.splitlines())
        self.assertEqual([x for x in conf.splitlines() if x.startswith('learn ')], [f'learn {key(1)} 192.0.2.10:44001 relay1'],
                         'an end of the pair, and an endpoint that is none, are left out')
        # a steer file is written for one end from signed paths, which never name an end of a pair as its relay (check_paths)
        steer[LINK]['via'] = [v for v in steer[LINK]['via'] if v[0] != 'pi']
        self.assertEqual(rp.steer_lines(ring, steer), [f'learn {key(1)} 192.0.2.10:44001 relay1'])

    def test_allocations_carry_learn_and_validate_takes_them(self):
        ring = rp.sfnet_ring(NET, LINK)
        m = {rp.pair_key(LINK, 'pi'): {'a': LINK, 'b': 'pi', 'state': 'down', 'since': NOW - 600, 'rtt_ms': None, 'tested_at': NOW, 'stale': False}}
        choice = rp.choose(ring, m, None, None, NOW)
        c = choice[rp.pair_key(LINK, 'pi')]
        self.assertEqual((c['learn'], c['possible'], c['mode'], c['primary']), (True, True, 'relay', 'relay1'))
        self.assertFalse(choice[rp.pair_key(LINK, 'nas')]['learn'])
        allocs = rp.validate(ring, rp.allocations(ring, choice))
        self.assertEqual([(x['pair'], x['relay'], x['port'], x.get('learn')) for x in allocs], [(rp.pair_key(LINK, 'pi'), 'relay1', 44000, True)])


class Planned(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'admin', PW, 'admin')
        for name in ('nas', 'pi', 'relay1', 'relay2'):
            self.conn.execute(f"INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json, last_scanned_at) VALUES (:h, :h, 22, 'scan', '{{}}', {self.db.ts(':t')})",
                              {'h': name, 't': 1600000000})
        n = json.loads(json.dumps(NET))
        n['members'].append(member('relay2', 5, endpoint='203.0.113.12', relay=True, domain='dc2'))
        alerts.set_setting(self.conn, 'sfnet', n, 'test')
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, VAULT_SECRET.encode()).init()
        self.open_vault = lambda: vault.Vault(self.db, self.conn).unlock()
        sfnetwork.set_measure(self.conn, True, 'gabe')

    def learning(self, allocs):
        return [x for x in allocs if x.get('learn')]

    def test_the_plan_stages_the_learning_pair_on_relay_members_with_their_keys(self):
        allocs, why = sfnetwork.staged(self.conn)
        mine = self.learning(allocs)
        self.assertEqual(sorted((x['relay'], x['caller'], x['callee']) for x in mine), [('relay1', LINK, 'pi'), ('relay2', LINK, 'pi')])
        self.assertNotIn(LINK, {x['relay'] for x in allocs}, 'the link never relays')
        sfnetwork.plan(self.conn, 'gabe', self.open_vault)
        work = [x for x in sfnetwork.relay_work(sfnetwork.load(self.conn), 'relay1') if x.get('learn')]
        self.assertEqual(len(work), 1)
        self.assertEqual((work[0]['to'], work[0]['pin'], work[0]['keys']), (None, None, [[key(1)], [key(3)]]))
        # pi in the middle of a rotation: the relay knows it by both keys, and the change of what it carries plans the step again
        before = sfnetwork.relay_sha(sfnetwork.load(self.conn), 'relay1')
        n = sfnetwork.load(self.conn)
        sfnet.member(n, 'pi')['next_public_key'] = key(13)
        alerts.set_setting(self.conn, 'sfnet', {k: v for k, v in n.items() if k != 'devices'}, 'test')
        work = [x for x in sfnetwork.relay_work(sfnetwork.load(self.conn), 'relay1') if x.get('learn')]
        self.assertEqual(work[0]['keys'], [[key(1)], [key(3), key(13)]])
        self.assertNotEqual(sfnetwork.relay_sha(sfnetwork.load(self.conn), 'relay1'), before)
        unit = steps_sfnetpath.learn_unit(work[0]['port'], work[0]['keys'], 'x')
        self.assertIn(f'--key {key(1)} --key {key(3)},{key(13)}', unit)

    def place(self):
        sfnetwork.plan(self.conn, 'gabe', self.open_vault)
        n = sfnetwork.load(self.conn)
        for r in ('relay1', 'relay2'):
            sfnetwork.record_relay(self.conn, r, [x['port'] for x in sfnetwork.relay_work(n, r)], sfnetwork.relay_sha(n, r))

    def test_the_signed_paths_carry_it_on_both_ends_and_the_link_steers_it(self):
        self.place()
        section = sfnetwork.current_paths(self.conn)
        e = next(p for p in section['pairs'] if 'pi' in p['pair'])
        self.assertEqual((e['learn'], e['caller'], e['callee'], e['direct']), (True, LINK, 'pi', '198.51.100.7:40000'))
        self.assertEqual(sorted(r['relay'] for r in e['relays']), ['relay1', 'relay2'])
        sfnet.check_paths(section)
        # both ends steer it: the callee is given learn lines as well as the caller
        both = {h: sfnetwork.steer_of(section, {}, h) for h in (LINK, 'pi', 'nas')}
        self.assertEqual(both['pi'][LINK]['learn'], True)
        self.assertEqual(both[LINK]['pi']['via'], both['pi'][LINK]['via'])
        self.assertNotIn(LINK, both['nas'])
        with mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: self.tmp, sfcontroller.STATE_ENV: self.tmp}):
            link = sfnetwork.link_path_conf(self.conn, sfnetwork.load(self.conn))
        r = next(r for r in e['relays'] if r['relay'] == 'relay1')
        self.assertIn(f'learn {key(3)} 192.0.2.10:{r["port"]} relay1', link.splitlines())

    def test_check_paths_takes_no_direct_endpoint_only_for_a_learning_pair(self):
        relays = [{'relay': 'r1', 'endpoint': '203.0.113.5:44000', 'port': 44000, 'gen': 1}]
        base = {'policy': {}, 'pairs': [{'pair': ['a', 'b'], 'caller': 'a', 'callee': 'b', 'mode': 'relay', 'direct': None, 'underlay': None, 'relays': relays}]}
        with self.assertRaises(sfnet.NetworkError):
            sfnet.check_paths(base)
        sfnet.check_paths({**base, 'pairs': [{**base['pairs'][0], 'learn': True}]})
        with self.assertRaises(sfnet.NetworkError):
            sfnet.check_paths({**base, 'pairs': [{**base['pairs'][0], 'learn': 'yes'}]})

    def test_the_callee_of_a_learning_pair_is_planned_its_steer_file(self):
        self.place()
        doc = {'seq': 5, 'expires': NOW, 'peers': [], 'paths': sfnetwork.current_paths(self.conn)}
        infra = {'pi': ({'path': {'conf': 'x', 'paths': {'seq': 0, 'expires': 0}}}, NOW)}
        with mock.patch.object(sfnetwork, 'signed_paths', return_value=doc), mock.patch.object(sfnetwork, '_infra', return_value=infra), \
                mock.patch.object(sfnetwork, '_verifies_mldsa', return_value=True):
            got = [t for t in sfnetwork.tasks(self.conn) if t['type'] == 'sfnet-directory']
            behind = sfnetwork.steer_behind(self.conn, sfnetwork.load(self.conn), infra)
        self.assertEqual(got, [{'type': 'sfnet-directory', 'host': 'pi', 'params': {'state': 'present'}}], 'pi is the callee, and steers it too')
        self.assertTrue(any(b.startswith('pi:') for b in behind), behind)

    def test_the_pull_script_writes_the_same_learn_lines_on_both_ends(self):
        self.place()
        n = sfnetwork.load(self.conn)
        section = sfnetwork.current_paths(self.conn)
        for e in section['pairs']:
            if e.get('learn'):
                e['mode'] = 'relay'                      # relayed now: both ends' pulls leave the endpoint at the relay
        doc = sfnet.directory_payload(n, seq=9, issued=NOW, ttl=3600, paths=section)
        for host, n_key in ((LINK, 1), ('pi', 3)):
            steer = Path(self.tmp) / f'steer-{n_key}'
            ns = {'os': os, 'pathlib': pathlib, 'sys': __import__('sys'), 'doc': json.loads(json.dumps(doc)), 'pq_checked': True, 'iface': 'sf0',
                  'subprocess': types.SimpleNamespace(run=lambda argv, **kw: types.SimpleNamespace(stdout=key(n_key) + '\n' if argv[3] == 'public-key' else ''))}
            with mock.patch.dict(os.environ, {'SFNET_STEER': str(steer)}):
                exec(sfnet._PULL_PATHS.replace('@STEER@', str(steer)), ns)       # noqa: S102  the script's own text, as the peer runs it
                ns['write_steer']()
            self.assertEqual(steer.read_text().splitlines()[3:], sfnetwork.steer_file_of(doc, host).splitlines()[3:], host)
            self.assertTrue([x for x in steer.read_text().splitlines() if x.startswith('learn ')], host)
            # and the pull leaves the endpoint of the pair alone on both ends while the paths relay it
            other = next(p for p in doc['peers'] if p['host'] == ('pi' if host == LINK else LINK))
            self.assertTrue(ns['relayed'](other), host)

    def test_the_relay_guard_counts_a_learning_pair(self):
        self.place()
        alerts.set_setting(self.conn, sfnetwork.RING_KEY, {'choice': {rp.pair_key(LINK, 'pi'): {'mode': 'relay', 'primary': 'relay1', 'better': None}}, 'at': NOW}, 'test')
        self.conn.execute("UPDATE hosts SET require_sfnet = 1 WHERE hostname = 'pi'")
        from storageforge_index import lockdown
        self.assertEqual(lockdown.ways(sfnetwork.load(self.conn), 'pi', {rp.pair_key(LINK, 'pi')}), 2, 'relayed: two relays in two domains, no direct')
        with self.assertRaises(sfnet.NetworkError):
            sfnetwork.set_relay(self.conn, 'relay2', 'gabe', relay=False)

    def test_the_crypto_inventory_says_mac1_authenticates_nothing(self):
        from storageforge_index import cryptoinventory
        self.place()
        row = {r['id']: r for r in cryptoinventory._wireguard(self.conn)}['sfnet-relays']
        self.assertEqual(row['status'], 'hybrid')
        for words in ('learning relay', 'authenticates no one and nothing', 'holds no key', 'ML-DSA-87'):
            self.assertIn(words, row['detail'])

    def test_the_paths_page_says_learn(self):
        self.place()
        got = sfnetwork.paths(self.conn)
        pi = next(p for p in got['pairs'] if 'pi' in (p['a'], p['b']))
        self.assertTrue(pi['learn'] and pi['possible'])
        self.assertTrue(all(r['learn'] for r in got['relays'] if 'pi' in r['pair']))
        self.assertFalse(any(r['learn'] for r in got['relays'] if 'nas' in r['pair']))


class Unit(unittest.TestCase):
    def test_the_learning_unit_runs_the_program_with_no_capability_and_tight_limits(self):
        u = steps_sfnetpath.learn_unit(44007, [[key(1)], [key(3), key(4)]], 'a and b')
        for line in ('DynamicUser=yes', 'CapabilityBoundingSet=', 'NoNewPrivileges=yes', 'ProtectSystem=strict', 'MemoryDenyWriteExecute=yes',
                     f'TasksMax={steps_sfnetpath.LEARN_TASKS}', 'MemoryMax=32M', 'RestrictAddressFamilies=AF_INET AF_INET6',
                     f'ExecStart=python3 -I -S {steps_sfnetpath.LEARN_PROGRAM} run --port 44007 --key {key(1)} --key {key(3)},{key(4)}'):
            self.assertIn(line, u.splitlines())
        self.assertNotIn('ip_forward', u)
        self.assertNotIn('%', u.split('ExecStart=')[1].splitlines()[0], 'no systemd specifier in the argv')
        with self.assertRaises(ValueError):
            steps_sfnetpath.learn_unit(44007, [[key(1)], ['nonsense']])

    def test_the_blob_carries_the_program_once_and_the_table_meters_both_families(self):
        work = [{'port': 44000, 'to': '198.51.100.8:51903', 'pair': 'a\nb', 'gen': 1, 'pin': None},
                {'port': 44001, 'to': None, 'learn': True, 'keys': [[key(1)], [key(2)]], 'pair': 'c\nd', 'gen': 1, 'pin': None}]
        lines = steps_sfnetpath.relay_blob(work).splitlines()
        self.assertEqual([x.split()[0] for x in lines], ['relay', 'learn', 'prog', 'nft'])
        self.assertEqual(base64.b64decode(lines[2].split()[1]).decode(), steps_sfnetpath.learn_program())
        nft = steps_sfnetpath.relay_nft(work)
        self.assertIn('meta nfproto ipv4 udp dport 44001 update @relay_rate4', nft)
        self.assertIn('meta nfproto ipv6 udp dport 44001 update @relay_rate6', nft)
        self.assertIn('udp dport 44001 limit rate over', nft)
        self.assertNotIn('saddr != ', nft.split('44001', 1)[1], 'no pin: both ends are behind NAT')
        self.assertNotIn('prog ', steps_sfnetpath.relay_blob(work[:1]))


class AgentLearns(unittest.TestCase):
    """The probe in steer mode with learn lines in its steer file, against stand-ins for ping and wg."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.fake = self.d / 'bin', self.d / 'fake'
        self.bin.mkdir()
        self.fake.mkdir()
        for name, text in STANDINS.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        (self.bin / 'wg').write_text('#!/bin/bash\nif [[ $1 == set ]]; then echo "$*" >>"$FAKE/set"; printf "%s\\t%s\\n" "$4" "$6" >"$FAKE/ep"; exit 0; fi\n'
                                     'if [[ $3 == endpoints ]]; then cat "$FAKE/ep" 2>/dev/null; exit 0; fi\nexit 0\n')
        self.agent = self.d / 'storageforge-path'
        self.agent.write_text(rp.AGENT.replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={self.bin}:', 1))
        self.ring = rp.sfnet_ring(NET, LINK)
        self.steer_file = self.d / 'steer.conf'
        conf = rp.agent_conf(self.ring, 'pi', 'sf0', str(self.d / 'state.json'), {'probe_every': 2}, steer_file=str(self.steer_file))
        (self.d / 'path.conf').write_text(conf)
        steer = {LINK: {'learn': True, 'via': [('relay1', '192.0.2.10:44001'), ('relay2', '203.0.113.12:44000')]}}
        self.steer_file.write_text(rp.steer_text(rp.steer_lines(self.ring, steer), 3, NOW + 600))
        self.env = {**os.environ, 'FAKE': str(self.fake), 'STORAGEFORGE_PATH_CONF': str(self.d / 'path.conf'),
                    'STORAGEFORGE_PATH_FORCE': str(self.d / 'force')}

    def script(self, body):
        lib = self.agent.read_text().rsplit('case ${1:-run} in', 1)[0]
        (self.d / 'lib.sh').write_text(lib)
        p = subprocess.run(['bash', '-c', f'source {self.d}/lib.sh\nWORK=$(mktemp -d)\n{body}\nrm -rf "$WORK"\n'], capture_output=True, text=True,
                           timeout=60, env=self.env)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p

    def test_the_callee_points_its_peer_at_the_learning_relay_with_a_keepalive_and_moves_on_after_its_stay(self):
        p = self.script('load_conf || exit 1\necho "$MODE ${#LVIA[@]} $LSLOT"')
        self.assertEqual(p.stdout.split(), ['steer', '1', str(rp.learn_slot(2))])
        find = 'for ((i = 0; i < NPEERS; i++)); do [[ ${PNAME[i]} == "' + LINK + '" ]] && break; done\n'
        # down while direct: the primary, with the keepalive that keeps pi's NAT open towards it
        p = self.script('load_conf || exit 1\n' + find + f'ST["{LINK}"]=down\nsteer_peer "$i" 1000\necho "MD ${{MD["{LINK}"]}} ${{VI["{LINK}"]}}"')
        self.assertIn(f'MD relay relay1', p.stdout)
        self.assertEqual((self.fake / 'set').read_text().split(), ['set', 'sf0', 'peer', key(1), 'endpoint', '192.0.2.10:44001',
                                                                  'persistent-keepalive', str(sfnet.KEEPALIVE)])
        # on relay1 and down: relay2 once it has stayed its time on relay1 (pi anchors: the paths give no role, and the later name
        # anchors, so n + 1 slots), whatever the time of day
        body = ('load_conf || exit 1\n' + find + f'MD["{LINK}"]=relay VI["{LINK}"]=relay1 VE["{LINK}"]=192.0.2.10:44001 ST["{LINK}"]=down '
                f'LAT["{LINK}"]=1000000 SN["{LINK}"]=1000000\nsteer_peer "$i" {{t}}\necho "VI ${{VI["{LINK}"]}}"')
        stay = rp.learn_dwell(True, 2, rp.learn_slot(2), 2)
        self.assertLess(LINK, 'pi')
        self.assertIn('VI relay1', self.script(body.replace('{t}', str(1000000 + stay - 1))).stdout, 'within its stay: it waits')
        self.assertIn('VI relay2', self.script(body.replace('{t}', str(1000000 + stay))).stdout)
        # started again with WireGuard already at relay2: it is there, and it stays while up
        (self.fake / 'ep').write_text(f'{key(1)}\t203.0.113.12:44000\n')
        (self.fake / 'set').unlink()
        p = self.script('load_conf || exit 1\nEPN["' + key(1) + '"]=203.0.113.12:44000\n' + find + f'ST["{LINK}"]=up\nsteer_peer "$i" 1020\necho "MD ${{MD["{LINK}"]}} ${{VI["{LINK}"]}}"')
        self.assertIn('MD relay relay2', p.stdout)
        self.assertFalse((self.fake / 'set').exists(), 'nothing set: it is where it should be')
        # the learn lines gone from the paths: it is no longer steered
        self.steer_file.write_text(rp.steer_text([], 4, NOW + 600))
        p = self.script('load_conf || exit 1\n' + find + f'MD["{LINK}"]=relay VI["{LINK}"]=relay2\nsteer_peer "$i" 1030\necho "MD ${{MD["{LINK}"]}}"')
        self.assertIn('MD direct', p.stdout)


class LearnOnAHost(unittest.TestCase):
    """The sfnet-relay step carrying a learning port, in bash with storageforge-fwrules and the real nft of a network namespace: the
    program and the unit go in beside socat's under the rollback timer, the timer takes them back, absent takes the program away."""

    WORK = [{'port': 44000, 'to': '198.51.100.8:51903', 'pair': 'a\nb', 'gen': 1, 'pin': '198.51.100.7'},
            {'port': 44001, 'to': None, 'learn': True, 'keys': [[key(1)], [key(2)]], 'pair': 'c\nd', 'gen': 1, 'pin': None}]

    def setUp(self):
        try:
            from test_sfnet_relays import RelayOnAHost
        except ImportError:
            from tests.test_sfnet_relays import RelayOnAHost
        if getattr(RelayOnAHost, '__unittest_skip__', False):
            self.skipTest(RelayOnAHost.__unittest_skip_why__)
        self.host = RelayOnAHost('test_in_under_the_timer_back_with_it_and_away_with_absent')
        self.host.setUp()
        for fn, a, kw in self.host._cleanups:
            self.addCleanup(fn, *a, **kw)
        self.host._cleanups = []
        self.host.WORK = self.WORK
        self.host.env['SF_SBIN'] = str(self.host.d / 'sbin')
        self.prog = self.host.d / 'sbin' / 'storageforge-learn'

    def test_the_program_and_the_unit_go_in_under_the_timer_and_come_back_out(self):
        h = self.host
        out = h.step()
        self.assertNotIn('conflict', out)
        self.assertEqual(h.units(), ['storageforge-relay@44000.service', 'storageforge-relay@44001.service'])
        self.assertEqual((h.d / 'units' / 'storageforge-relay@44001.service').read_text(), steps_sfnetpath.learn_unit(44001, [[key(1)], [key(2)]], 'c and d'))
        self.assertEqual(self.prog.read_text(), steps_sfnetpath.learn_program())
        self.assertEqual(oct(self.prog.stat().st_mode & 0o777), '0o755')
        self.assertTrue(h.has_port(44001))
        self.assertIn('udp dport 44001 counter', h.table())
        # the timer fires: the program goes too
        h.sh('"$FW" revert')
        self.assertFalse(self.prog.exists())
        self.assertEqual(h.units(), [])
        # in again, confirmed: nothing to do the second time
        h.step()
        h.sh('"$FW" confirm')
        self.assertNotIn('doing:', h.step())
        # only the static pair left: the learning port and the program go, and the timer would bring them back
        out = h.step(work=self.WORK[:1])
        self.assertIn('doing:', out)
        self.assertFalse(self.prog.exists())
        self.assertEqual(h.units(), ['storageforge-relay@44000.service'])
        h.sh('"$FW" revert')
        self.assertTrue(self.prog.exists(), 'the way back puts the program back')

    def test_refused_with_a_python3_that_cannot_run_it(self):
        h = self.host
        (h.bin / 'python3').write_text('#!/bin/bash\necho "Python 2.7"\n')
        (h.bin / 'python3').chmod(0o755)
        self.assertIn('the learning relay does not run with the python3 here', h.step())
        self.assertFalse(self.prog.exists())


if __name__ == '__main__':
    unittest.main()
