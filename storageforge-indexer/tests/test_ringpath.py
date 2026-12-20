"""Relay paths, measured only (ringpath.py, the ring design's phase 2): the choice of relay for a pair whose direct path is down, its
order (health, failure domain, round trip, load, hash), its hysteresis, the guard on allocations, which end steers; the path probe's
state machine in Python and in the bash text against the same vectors; the probe's state through the reading; the storage network's
side (sfnetwork.paths, the sfnet-path step, its routes); and the probe itself in bash against stand-ins for ping, wg and systemctl."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import dbfactory
from storageforge_index import alerts, changes, inframeasure, ringpath as rp, server, sfcontroller, sfnetwork, steps_sfnetpath, users
from test_sfnet import key
from signin import sign_in

PW = 'correct horse battery staple 9'
NOW = 1_800_000_000


def node(name, kind='member', endpoint='192.0.2.1:51903', nat=False, forwarded=False, relay=True, domain=None, network='sfnet', address=None):
    return {'name': name, 'network': network, 'kind': kind, 'endpoint': endpoint, 'nat': nat, 'forwarded': forwarded, 'relay': relay,
            'domain': domain, 'address': address or '10.203.0.9', 'public_key': key(len(name)), 'agent': True}


def ring(*nodes, pairs=(('a', 'b'),), network='sfnet'):
    ns = {n['name']: n for n in nodes}
    edges = sorted({tuple(sorted((x, y))) for x in ns for y in ns if x != y})
    return {'network': network, 'nodes': ns, 'edges': edges, 'pairs': list(pairs)}


def row(state, since=NOW - 600, rtt=5):
    return {'state': state, 'since': since, 'misses': 0 if state == 'up' else 3, 'rtt_ms': rtt if state == 'up' else None,
            'tested_at': NOW, 'handshake': NOW - 30, 'rx': 1, 'mode': 'direct', 'via': None, 'switches': []}


def seen(legs: dict) -> dict:
    """A matrix from {(x, y): row}, measured by x."""
    states = {}
    for (x, y), r in legs.items():
        states.setdefault(x, {'peers': {}})['peers'][y] = r
    return rp.matrix(states, NOW)


class Choice(unittest.TestCase):
    def test_a_to_b_down_and_c_reaching_both_relays_through_c(self):
        r = ring(node('a', nat=True, endpoint='198.51.100.2:4000'), node('b'), node('c'))
        m = seen({('a', 'b'): row('down', NOW - 90), ('a', 'c'): row('up'), ('b', 'c'): row('up')})
        got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
        self.assertEqual((got['mode'], got['primary'], got['caller'], got['callee'], got['why']), ('relay', 'c', 'a', 'b', 'down'))
        # with a leg to c down too, there is no one to relay through
        m = seen({('a', 'b'): row('down', NOW - 90), ('a', 'c'): row('down'), ('b', 'c'): row('up')})
        got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
        self.assertEqual((got['mode'], got['primary'], got['why']), ('direct', None, 'no-candidate'))

    def test_a_member_without_the_role_does_not_relay_and_the_link_does(self):
        r = ring(node('a'), node('b'), node('m', relay=False), node('l', kind='link', relay=False))
        m = seen({('a', 'b'): row('down', NOW - 90), ('a', 'm'): row('up', rtt=1), ('b', 'm'): row('up', rtt=1),
                  ('a', 'l'): row('up', rtt=50), ('b', 'l'): row('up', rtt=50)})
        got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
        self.assertEqual(got['primary'], 'l')
        self.assertEqual(rp.eligible(r, 'm', 'a', 'b'), 'not a relay: the role is given per host')

    def test_ties_go_by_domain_then_rtt_then_load_then_hash(self):
        legs = lambda names, rtt: {(x, y): row('up', rtt=rtt.get(c, 5)) for c in names for x, y in (('a', c), ('b', c))}  # noqa: E731
        # domain before round trip: c1 is faster, and in a's failure domain
        r = ring(node('a', domain='home'), node('b', domain='dc'), node('c1', domain='home'), node('c2', domain='cloud'))
        m = seen({('a', 'b'): row('down', NOW - 90), **legs(('c1', 'c2'), {'c1': 1, 'c2': 40})})
        got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
        self.assertEqual((got['primary'], got['backups']), ('c2', ['c1']))
        # the backups span distinct domains where they can: c3 shares c2's, c4 has its own and is slower
        r = ring(node('a'), node('b'), node('c2', domain='x'), node('c3', domain='x'), node('c4', domain='y'))
        m = seen({('a', 'b'): row('down', NOW - 90), **legs(('c2', 'c3', 'c4'), {'c2': 1, 'c3': 2, 'c4': 30})})
        self.assertEqual(rp.choose(r, m, None, {'backups': 1}, NOW)[rp.pair_key('a', 'b')]['backups'], ['c4'])
        # then the round trip
        r = ring(node('a'), node('b'), node('c1'), node('c2'))
        m = seen({('a', 'b'): row('down', NOW - 90), **legs(('c1', 'c2'), {'c1': 20, 'c2': 3})})
        self.assertEqual(rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]['primary'], 'c2')
        # then the load: two pairs down, two relays alike; the second pair, taken after the first by name, gets the other relay
        r = ring(node('a'), node('b'), node('d'), node('c1'), node('c2'), pairs=(('a', 'b'), ('a', 'd')))
        m = seen({('a', 'b'): row('down', NOW - 90), ('a', 'd'): row('down', NOW - 90), **legs(('c1', 'c2'), {}),
                  ('d', 'c1'): row('up'), ('d', 'c2'): row('up')})
        got = rp.choose(r, m, None, {'backups': 0}, NOW)
        self.assertEqual({got[rp.pair_key('a', 'b')]['primary'], got[rp.pair_key('a', 'd')]['primary']}, {'c1', 'c2'})
        # then the hash: stable, and the same whatever order the nodes come in
        r = ring(node('a'), node('b'), *[node(f'c{i}') for i in range(6)])
        m = seen({('a', 'b'): row('down', NOW - 90), **legs([f'c{i}' for i in range(6)], {})})
        first = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]['primary']
        want = min((f'c{i}' for i in range(6)), key=lambda c: hashlib.sha256(f'{rp.pair_key("a", "b")}\n{c}'.encode()).hexdigest())
        self.assertEqual(first, want)
        r2 = {**r, 'nodes': dict(reversed(list(r['nodes'].items())))}
        self.assertEqual(rp.choose(r2, m, None, None, NOW)[rp.pair_key('a', 'b')]['primary'], first)

    def test_a_30_s_blip_does_not_switch_and_60_s_does(self):
        r = ring(node('a'), node('b'), node('c'))
        for down_for, mode, why in ((30, 'direct', 'blip'), (59, 'direct', 'blip'), (60, 'relay', 'down')):
            m = seen({('a', 'b'): row('down', NOW - down_for), ('a', 'c'): row('up'), ('b', 'c'): row('up')})
            got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
            self.assertEqual((got['mode'], got['why']), (mode, why), down_for)

    def test_return_needs_180_s_healthy(self):
        r = ring(node('a'), node('b'), node('c'))
        prev = {rp.pair_key('a', 'b'): {'mode': 'relay', 'primary': 'c', 'better': None}}
        for up_for, mode in ((10, 'relay'), (179, 'relay'), (180, 'direct')):
            m = seen({('a', 'b'): row('up', NOW - up_for), ('a', 'c'): row('up'), ('b', 'c'): row('up')})
            got = rp.choose(r, m, prev, None, NOW)[rp.pair_key('a', 'b')]
            self.assertEqual((got['mode'], got['primary']), (mode, 'c' if mode == 'relay' else None), up_for)

    def test_another_relay_wins_only_by_more_than_30_per_cent_held_for_up_after(self):
        r = ring(node('a'), node('b'), node('c'), node('d'))
        key_ = rp.pair_key('a', 'b')
        prev = {key_: {'mode': 'relay', 'primary': 'c', 'better': None}}
        m = seen({('a', 'b'): row('down', NOW - 600), ('a', 'c'): row('up', rtt=10), ('b', 'c'): row('up', rtt=10),
                  ('a', 'd'): row('up', rtt=8), ('b', 'd'): row('up', rtt=8)})
        self.assertEqual(rp.choose(r, m, prev, None, NOW)[key_]['primary'], 'c')         # 20% faster: kept
        m = seen({('a', 'b'): row('down', NOW - 600), ('a', 'c'): row('up', rtt=10), ('b', 'c'): row('up', rtt=10),
                  ('a', 'd'): row('up', rtt=2), ('b', 'd'): row('up', rtt=2)})
        got = rp.choose(r, m, prev, None, NOW)[key_]
        self.assertEqual((got['primary'], got['better']), ('c', {'relay': 'd', 'since': NOW}))
        later = rp.choose(r, m, rp.kept({key_: got}), None, NOW + 180)[key_]
        self.assertEqual((later['primary'], later['better']), ('d', None))

    def test_no_static_relay_when_the_callee_cannot_be_reached_by_one_but_a_learning_one(self):
        r = ring(node('a', endpoint=None), node('b', nat=True, endpoint='198.51.100.9:4000'), node('c'))
        m = seen({('a', 'b'): row('down', NOW - 600), ('a', 'c'): row('up'), ('b', 'c'): row('up')})
        got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
        # the storage network carries it through a learning relay (phase 9): both ends call c
        self.assertEqual((got['caller'], got['callee'], got['possible'], got['learn'], got['mode'], got['primary']), ('a', 'b', True, True, 'relay', 'c'))
        # the edge network has none: no relay possible
        e = ring(node('a', endpoint=None), node('b', nat=True, endpoint='198.51.100.9:4000'), node('c'), network='sfedge')
        got = rp.choose(e, m, None, None, NOW)[rp.pair_key('a', 'b')]
        self.assertEqual((got['caller'], got['callee'], got['possible'], got['learn'], got['mode'], got['why']), ('a', 'b', False, False, 'direct', 'no-relay'))
        # a forwarded port can be reached: a static relay
        r['nodes']['b']['forwarded'] = True
        got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
        self.assertEqual((got['mode'], got['learn']), ('relay', False))


    def test_a_node_clock_that_is_off_moves_nothing_and_a_time_after_written_is_refused(self):
        r = ring(node('a'), node('b'), node('c'))
        legs = {'b': row('up'), 'c': row('up')}

        def state(skew, down_for, **extra):
            """a's state, written now by a clock `skew` seconds off, with a-b down for down_for seconds by that clock."""
            t = NOW + skew
            peers = {'b': {**row('down', t - down_for), 'tested_at': t, 'handshake': t - 30, **extra}}
            return {'a': {'written': t, 'peers': peers}, 'b': {'written': NOW, 'peers': {'c': {**legs['c'], 'tested_at': NOW, 'handshake': NOW - 30}}},
                    'c': {'written': NOW, 'peers': {'a': {**row('up'), 'tested_at': NOW, 'handshake': NOW - 30}}}}
        key_ = rp.pair_key('a', 'b')
        for skew in (-90, 0, 300):
            m = rp.matrix(state(skew, 6), NOW, None, None, {'a': NOW, 'b': NOW, 'c': NOW})
            self.assertEqual(m[key_]['since'], NOW - 6, skew)
            self.assertEqual(rp.choose(r, m, None, None, NOW)[key_]['why'], 'blip', skew)       # 6 s down is a blip, whatever a's clock says
            m = rp.matrix(state(skew, 70), NOW, None, None, {'a': NOW, 'b': NOW, 'c': NOW})
            self.assertEqual(rp.choose(r, m, None, None, NOW)[key_]['mode'], 'relay', skew)
        # a test stamped long after its state was written (a forged one) is no row, and cannot win against the other end
        st = state(0, 6, tested_at=1 << 61)
        st['b']['peers']['a'] = {**row('up'), 'tested_at': NOW, 'handshake': NOW - 30}
        m = rp.matrix(st, NOW, None, None, {'a': NOW, 'b': NOW, 'c': NOW})
        self.assertEqual((m[key_]['by'], m[key_]['state']), ('b', 'up'))

    def test_a_stale_row_neither_switches_nor_takes_a_pair_back(self):
        r = ring(node('a'), node('b'), node('c'))
        key_ = rp.pair_key('a', 'b')
        # a reading caught 5 s into a blip, looked at an hour later: the row is stale, and the pair is not relayed on it
        m = rp.matrix({'a': {'peers': {'b': row('down', NOW - 5), 'c': row('up')}}, 'b': {'peers': {'c': row('up')}}}, NOW + 3600)
        self.assertTrue(m[key_]['stale'])
        got = rp.choose(r, m, None, None, NOW + 3600)[key_]
        self.assertEqual((got['mode'], got['why']), ('direct', 'stale'))
        # a pair relayed stays so on a stale row, and is not taken back
        prev = {key_: {'mode': 'relay', 'primary': 'c', 'better': None}}
        m = rp.matrix({'a': {'peers': {'b': row('up', NOW - 600), 'c': row('up')}}, 'b': {'peers': {'c': row('up')}}}, NOW + 3600)
        got = rp.choose(r, m, prev, None, NOW + 3600)[key_]
        self.assertEqual((got['mode'], got['why']), ('relay', 'stale'))
        # a stale leg is no healthy leg: a relay with fresh legs goes first
        r = ring(node('a'), node('b'), node('c'), node('d'))
        st = {'a': {'peers': {'b': {**row('down', NOW + 3000), 'tested_at': NOW + 3600}, 'c': row('up', rtt=1), 'd': {**row('up', rtt=40), 'tested_at': NOW + 3600}}},
              'b': {'peers': {'c': row('up', rtt=1), 'd': {**row('up', rtt=40), 'tested_at': NOW + 3600}}}}
        got = rp.choose(r, rp.matrix(st, NOW + 3600), None, None, NOW + 3600)[key_]
        self.assertEqual((got['mode'], got['primary']), ('relay', 'd'))

    def test_a_relay_whose_leg_is_relayed_is_no_candidate_and_a_refused_pair_costs_only_its_own(self):
        r = ring(node('a'), node('b'), node('c'), node('d'), pairs=(('a', 'b'), ('a', 'c')))
        prev = {rp.pair_key('a', 'c'): {'mode': 'relay', 'primary': 'd', 'better': None}}
        m = seen({('a', 'b'): row('down', NOW - 100), ('a', 'c'): row('up', NOW - 30), ('a', 'd'): row('up'), ('b', 'c'): row('up'),
                  ('b', 'd'): row('up'), ('c', 'd'): row('up')})
        got = rp.choose(r, m, prev, None, NOW)
        ab, ac = got[rp.pair_key('a', 'b')], got[rp.pair_key('a', 'c')]
        self.assertEqual((ac['mode'], ac['why'], ac['primary']), ('relay', 'returning', 'd'))
        self.assertEqual((ab['mode'], ab['primary']), ('relay', 'd'))
        self.assertNotIn('c', ab['candidates'])
        rp.validate(r, rp.allocations(r, got))
        # a pair refused for itself leaves the others' allocations alone
        allocs = rp.allocations(r, got)
        bad = [{**x, 'port': 41000} if x['pair'] == rp.pair_key('a', 'c') else x for x in allocs]
        kept, why = rp.checked(r, bad)
        self.assertEqual({x['pair'] for x in kept}, {rp.pair_key('a', 'b')})
        self.assertTrue(why and all('for a and c' in w for w in why), why)

    def test_a_node_speaks_only_for_the_pairs_it_probes(self):
        # c relays and reports legs it does not probe (to a, which steers for them, and to b), all up and fast
        r = ring(node('a', endpoint=None), node('b'), node('c'), node('d'), pairs=(('a', 'b'),))
        self.assertEqual(rp.probes_of(r, 'c'), ['d'])
        fake = {**row('up', rtt=0), 'tested_at': NOW}
        st = {'a': {'peers': {'b': row('down', NOW - 600), 'c': {**row('down'), 'tested_at': NOW - 1}, 'd': row('up', rtt=9)}},
              'b': {'peers': {'d': row('up', rtt=9)}}, 'c': {'peers': {'a': fake, 'b': fake, 'd': row('up')}}}
        m = rp.matrix(st, NOW, None, r)
        self.assertEqual((m[rp.pair_key('a', 'c')]['by'], m[rp.pair_key('a', 'c')]['state']), ('a', 'down'))
        self.assertNotIn(rp.pair_key('b', 'c'), m)
        got = rp.choose(r, m, None, None, NOW)[rp.pair_key('a', 'b')]
        self.assertEqual((got['mode'], got['primary']), ('relay', 'd'))
        self.assertNotIn('c', got['candidates'])


class Caller(unittest.TestCase):
    def test_caller_of_picks_the_nat_side(self):
        public, natted, hidden = node('z-pub'), node('m-nat', nat=True, endpoint='198.51.100.2:4000'), node('y-none', endpoint=None)
        self.assertEqual(rp.caller_of(public, natted), 'm-nat')
        self.assertEqual(rp.caller_of(natted, public), 'm-nat')
        self.assertEqual(rp.caller_of(natted, hidden), 'y-none')
        self.assertEqual(rp.caller_of(public, {**natted, 'forwarded': True}), 'm-nat')
        self.assertEqual(rp.caller_of(node('b'), node('a')), 'a')          # alike: by name

    def test_each_pair_is_probed_by_its_caller_or_by_the_end_with_a_probe(self):
        r = ring(node('a', nat=True, endpoint='198.51.100.2:4000'), node('b'), node('l', kind='link', endpoint=None))
        r['nodes']['l']['agent'] = False
        self.assertEqual(rp.probes_of(r, 'a'), ['b', 'l'])          # a is b's caller; l is a's caller but runs no probe
        self.assertEqual(rp.probes_of(r, 'b'), ['l'])
        self.assertEqual(rp.probes_of(r, 'l'), [])


class Allocations(unittest.TestCase):
    def setUp(self):
        self.r = ring(node('a'), node('b'), node('c'), node('d'))
        m = seen({('a', 'b'): row('down', NOW - 90), **{(x, y): row('up') for x in 'ab' for y in 'cd'}})
        self.choice = rp.choose(self.r, m, None, None, NOW)

    def test_ports_from_the_network_range_kept_across_runs(self):
        allocs = rp.validate(self.r, rp.allocations(self.r, self.choice))
        self.assertEqual(sorted((x['relay'], x['port']) for x in allocs), [('c', 44000), ('d', 44000)])
        again = rp.allocations(self.r, self.choice, [{**allocs[0], 'port': 44007, 'gen': 3}])
        self.assertEqual((again[0]['port'], again[0]['gen']), (44007, 3))

    def test_validate_refuses_chains(self):
        al = rp.allocations(self.r, self.choice)[0]
        chain = {'pair': rp.pair_key('a', al['relay']), 'relay': 'b' if al['relay'] != 'b' else 'd', 'port': 44100, 'caller': 'a', 'callee': al['relay'], 'gen': 1}
        with self.assertRaisesRegex(rp.RingError, 'chain'):
            rp.validate(self.r, [al, chain])
        self.r['nodes']['b']['endpoint'] = '192.0.2.1:44000'                  # the target is a relay port
        with self.assertRaisesRegex(rp.RingError, 'the target is a relay port'):
            rp.validate(self.r, [al])
        self.r['nodes']['b']['endpoint'] = '192.0.2.1:51903'
        with self.assertRaisesRegex(rp.RingError, 'never an end of the pair'):
            rp.validate(self.r, [{**al, 'relay': 'a'}])

    def test_validate_refuses_cross_network_allocations(self):
        al = rp.allocations(self.r, self.choice)[0]
        # an edge exit never relays the storage network
        self.r['nodes']['x1'] = node('x1', kind='exit', network='sfedge')
        with self.assertRaisesRegex(rp.RingError, 'the other network'):
            rp.validate(self.r, [{**al, 'relay': 'x1'}])
        with self.assertRaisesRegex(rp.RingError, 'in the sfedge relay range'):
            rp.validate(self.r, [{**al, 'port': 41000}])
        # nor a storage network member the edge network
        e = ring(node('s1', kind='site', network='sfedge', endpoint=None), node('x2', kind='exit', network='sfedge'),
                 node('x3', kind='exit', network='sfedge'), node('m', kind='member'), pairs=(('s1', 'x2'),), network='sfedge')
        em = seen({('s1', 'x2'): row('down', NOW - 90), ('s1', 'x3'): row('up'), ('x2', 'x3'): row('up'), ('s1', 'm'): row('up', rtt=0), ('x2', 'm'): row('up', rtt=0)})
        got = rp.choose(e, em, None, None, NOW)[rp.pair_key('s1', 'x2')]
        self.assertEqual((got['primary'], got['candidates']), ('x3', ['x3']))       # the member is no candidate, however fast
        allocs = rp.validate(e, rp.allocations(e, rp.choose(e, em, None, None, NOW)))
        self.assertEqual([(x['relay'], x['port'], x['caller']) for x in allocs], [('x3', 41000, 's1')])
        with self.assertRaisesRegex(rp.RingError, 'the other network'):
            rp.validate(e, [{**allocs[0], 'relay': 'm'}])
        with self.assertRaisesRegex(rp.RingError, 'in the sfnet relay range'):
            rp.validate(e, [{**allocs[0], 'port': 44001}])


class Vectors(unittest.TestCase):
    """The probe's state machine, in Python (ringpath.judge): the bash text is held to the same vectors in AgentInBash."""

    def test_judge_meets_every_vector(self):
        for name, steps, want in rp.VECTORS:
            state, misses, since, before, got = 'unknown', 0, None, -1, []
            for ok, rx, now in steps:
                since = now if since is None else since
                state, misses, since = rp.judge(state, misses, since, before, bool(ok), rx, now, 3)
                before = rx
                got.append((state, misses, since))
            self.assertEqual(got, want, name)

    def test_the_probe_changes_an_endpoint_only_and_the_storage_network_observes(self):
        # phase 3 lets the edge network's probe steer (test_edge_relays); it never touches a route, a rule or allowed addresses,
        # and its one change to WireGuard is in set_ep. The storage network's configuration is observe mode, which steers nothing.
        for verb in ('ip route', 'nft ', 'iptables', 'allowed-ips', 'wg setconf', 'wg syncconf'):
            self.assertNotIn(verb, rp.AGENT)
        self.assertEqual(rp.AGENT.count('wg set "$IFACE"'), 2, 'set_ep, and set_ep_learn, which adds the keepalive a learning pair needs')
        self.assertEqual(rp.AGENT.count('wg set "$IFACE" peer "$1" endpoint "$2"'), 2)
        conf = rp.agent_conf(rp.sfnet_ring(NET, sfcontroller.NAME), 'pi', 'sf0', '/tmp/s.json')
        self.assertIn('mode observe', conf.splitlines())
        self.assertFalse([line for line in conf.splitlines() if line.split(' ', 1)[0] in ('path', 'via')])


class State(unittest.TestCase):
    GOOD = {'format': 1, 'agent': 1, 'self': 'nas', 'iface': 'sf0', 'mode': 'observe', 'conf': 'a' * 64, 'every': 2, 'written': NOW,
            'peers': {'StorageForge controller': row('up'), 'pi': row('down')}}

    def test_a_state_parses_and_anything_else_does_not(self):
        got = rp.parse_state(json.dumps(self.GOOD))
        self.assertEqual((got['self'], sorted(got['peers'])), ('nas', ['StorageForge controller', 'pi']))
        for bad in ('', 'nope', '[]', json.dumps({**self.GOOD, 'format': 2}), json.dumps({**self.GOOD, 'self': '<b>'}),
                    json.dumps({**self.GOOD, 'peers': {'x"y': row('up')}}), json.dumps({**self.GOOD, 'peers': {'pi': {**row('up'), 'state': 'maybe'}}}),
                    json.dumps({**self.GOOD, 'peers': {'pi': {**row('up'), 'rtt_ms': 'fast'}}}), json.dumps({**self.GOOD, 'iface': 'a' * 20})):
            self.assertIsNone(rp.parse_state(bad), bad)

    def test_the_reading_carries_it(self):
        text = '\n'.join(f'@@{s}' if s != 'path' else f'@@path\n{json.dumps(self.GOOD)}' for s in ('tools', 'fwrules', 'path', 'end'))
        sections = inframeasure._sections(text)
        self.assertEqual(inframeasure.parse_path(sections.get('path', []))['peers']['pi']['state'], 'down')
        self.assertIn('sec path', inframeasure.BODY)
        self.assertIsNone(inframeasure.parse_path([]))

    def test_the_reading_takes_a_state_of_every_peer_the_probe_may_have_and_a_cut_one_is_unreadable_not_absent(self):
        wide = (1 << 62) - 1
        peers = {f'{i:03d}' + 'n' * 60: {'state': 'unknown', 'since': wide, 'misses': 1 << 20, 'rtt_ms': 600000, 'tested_at': wide,
                                         'handshake': wide, 'rx': wide, 'mode': 'direct', 'via': None, 'switches': []} for i in range(rp.MAX_PEERS)}
        text = json.dumps({**self.GOOD, 'written': wide, 'peers': peers}, separators=(',', ':'))
        self.assertIsNotNone(rp.parse_state(text))
        self.assertIn(f'head -c {inframeasure.PATH_CAP} /var/lib/storageforge/sfnet-path.json', inframeasure.BODY)
        self.assertLessEqual(len(text.encode()), inframeasure.PATH_CAP)
        self.assertEqual(inframeasure.parse_path([text[:65536]]), {'unreadable': True})
        self.assertIsNone(inframeasure.parse_path(['']))

    def test_the_reading_says_whether_systemd_runs_the_host(self):
        self.assertIn('sec init', inframeasure.BODY)
        for lines, want in ((['systemd'], 'systemd'), (['other'], 'other'), ([], None)):
            self.assertEqual(inframeasure.parse_init(lines), want)

    def test_the_matrix_takes_the_newer_end(self):
        old, new = {**row('down'), 'tested_at': NOW - 100}, {**row('up'), 'tested_at': NOW}
        m = rp.matrix({'a': {'peers': {'b': old}}, 'b': {'peers': {'a': new}}}, NOW)
        self.assertEqual([(r['a'], r['b'], r['by'], r['state'], r['stale']) for r in rp.rows(m)], [('a', 'b', 'b', 'up', False)])
        m = rp.matrix({'a': {'peers': {'b': old}}}, NOW + 1000)
        self.assertTrue(rp.rows(m)[0]['stale'])


def net(*members):
    return {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh', 'controller': sfcontroller.NAME, 'members': list(members)}


def member(host, n, endpoint='192.0.2.10', **extra):
    return {'host': host, 'address': f'10.203.0.{n}', 'public_key': key(n), 'next_public_key': None, 'endpoint': endpoint, 'hub': False,
            'state': 'active', 'rotation': None, **extra}


NET = net(member(sfcontroller.NAME, 1, endpoint=None), member('nas', 2), member('pi', 3, endpoint='198.51.100.7', nat=True, endpoint_port=40000),
          member('relay1', 4, relay=True, domain='office'))


class StorageNetwork(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'admin', PW, 'admin')
        users.create(self.conn, 'viewer', PW, 'viewer')
        for name in ('nas', 'pi', 'relay1'):
            self.conn.execute(f"INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json, last_scanned_at) VALUES (:h, :h, 22, 'scan', '{{}}', {self.db.ts(':t')})",
                              {'h': name, 't': 1600000000})
        alerts.set_setting(self.conn, 'sfnet', json.loads(json.dumps(NET)), 'test')

    def read(self, host, state):
        self.conn.execute("DELETE FROM security_measurements WHERE host = :h AND kind = 'infra'", {'h': host})
        self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                          {'h': host, 't': int(time.time()), 'd': json.dumps({'access': {'wireguard': []}, 'path': state})})

    def state(self, host, peers, conf='', written=None):
        return {'format': 1, 'agent': rp.VERSION, 'self': host, 'iface': 'sf0', 'mode': 'observe', 'conf': conf, 'every': 2, 'written': written or int(time.time()),
                'peers': peers}

    def test_the_ring_of_the_storage_network(self):
        r = sfnetwork.ring_of(sfnetwork.load(self.conn))
        self.assertEqual(r['nodes'][sfcontroller.NAME]['kind'], 'link')
        self.assertEqual(sorted(r['pairs']), sorted(tuple(sorted((sfcontroller.NAME, h))) for h in ('nas', 'pi', 'relay1')))
        conf = sfnetwork.path_conf(sfnetwork.load(self.conn), 'pi')
        self.assertIn('mode observe', conf)
        # pi is behind NAT: it steers for every pair, and probes the controller's link, which runs no probe yet
        self.assertEqual([line.split(' ', 4)[4] for line in conf.splitlines() if line.startswith('peer ')], [sfcontroller.NAME, 'nas', 'relay1'])
        self.assertEqual(rp.conf_id(conf), rp.conf_sha(conf.rsplit('conf ', 1)[0]))
        self.assertIsNone(sfnetwork.path_conf(sfnetwork.load(self.conn), sfcontroller.NAME))

    def test_measuring_plans_the_probe_until_its_configuration_is_the_one_wanted(self):
        kinds = lambda: sorted((t['host'], t['params']['state']) for t in sfnetwork.tasks(self.conn) if t['type'] == 'sfnet-path')  # noqa: E731
        self.assertEqual(kinds(), [])
        sfnetwork.set_measure(self.conn, True, 'gabe')
        self.assertEqual(kinds(), [('nas', 'present'), ('pi', 'present'), ('relay1', 'present')])
        network = sfnetwork.load(self.conn)
        for h in ('nas', 'pi', 'relay1'):
            self.read(h, self.state(h, {}, rp.conf_id(sfnetwork.path_conf(network, h))))
        self.assertEqual(kinds(), [])
        self.read('pi', self.state('pi', {}, 'b' * 64))                     # an older configuration
        self.assertEqual(kinds(), [('pi', 'present')])
        # the configuration wanted, run by a probe of an earlier release: the step puts this one in place of it
        self.read('pi', {**self.state('pi', {}, rp.conf_id(sfnetwork.path_conf(network, 'pi'))), 'agent': rp.VERSION - 1})
        self.assertEqual(kinds(), [('pi', 'present')])
        self.read('pi', self.state('pi', {}, rp.conf_id(sfnetwork.path_conf(network, 'pi'))))
        self.assertEqual(kinds(), [])
        sfnetwork.set_measure(self.conn, False, 'gabe')
        self.assertEqual(kinds(), [('nas', 'absent'), ('pi', 'absent'), ('relay1', 'absent')])

    def test_paths_show_the_matrix_and_the_would_be_relay_and_switch_nothing(self):
        t = int(time.time())
        down = {**row('down', t - 120), 'tested_at': t, 'handshake': t - 30}
        up = {**row('up', t - 600), 'tested_at': t, 'handshake': t - 30}
        self.read('pi', self.state('pi', {sfcontroller.NAME: down, 'relay1': up, 'nas': up}))
        self.read('relay1', self.state('relay1', {sfcontroller.NAME: up}))
        before = json.dumps(sfnetwork.load(self.conn), sort_keys=True)
        # the link has no endpoint, so it steers for the pair; pi, its callee, is behind a NAT no relay can send through: only a
        # learning relay can carry the pair, and relay1 reaches both
        got = sfnetwork.paths(self.conn)
        pi = next(p for p in got['pairs'] if 'pi' in (p['a'], p['b']))
        self.assertEqual((pi['direct'], pi['caller'], pi['mode'], pi['learn'], pi['primary'], pi['why']), ('down', sfcontroller.NAME, 'relay', True, 'relay1', 'down'))
        # with an endpoint of its own, the link is the callee: pi steers, and relay1 reaches both
        network = sfnetwork.load(self.conn)
        sfnetwork.sfnet.member(network, sfcontroller.NAME)['endpoint'] = '192.0.2.99'
        alerts.set_setting(self.conn, 'sfnet', network, 'test')
        before = json.dumps(sfnetwork.load(self.conn), sort_keys=True)
        got = sfnetwork.paths(self.conn)
        pi = next(p for p in got['pairs'] if 'pi' in (p['a'], p['b']))
        self.assertEqual((pi['caller'], pi['mode'], pi['primary'], pi['why']), ('pi', 'relay', 'relay1', 'down'))
        self.assertEqual([(x['relay'], x['port']) for x in got['allocations']], [('relay1', 44000)])
        self.assertEqual(json.dumps(sfnetwork.load(self.conn), sort_keys=True), before)           # nothing switched, nothing stored on the network
        # looking writes nothing: the minute loop keeps the hysteresis
        self.assertIsNone(alerts.get_setting(self.conn, sfnetwork.RING_KEY))
        self.assertTrue(sfnetwork.keep_paths(self.conn))
        self.assertFalse(sfnetwork.keep_paths(self.conn))
        self.assertEqual(alerts.get_setting(self.conn, sfnetwork.RING_KEY)['choice'][rp.pair_key('pi', sfcontroller.NAME)]['mode'], 'relay')
        self.assertTrue(got['observe'])
        self.assertEqual(len(got['matrix']), 4)

    def test_a_member_named_like_an_address_breaks_neither_the_plan_nor_the_paths(self):
        network = sfnetwork.load(self.conn)
        for name, n in (('fe80::10', 5), ('_db1', 6), ('n' * 70, 7)):
            network['members'].append(member(name, n))
        alerts.set_setting(self.conn, 'sfnet', network, 'test')
        sfnetwork.set_measure(self.conn, True, 'gabe')
        network = sfnetwork.load(self.conn)
        for name in ('fe80::10', '_db1', 'n' * 70):
            self.assertIsNone(sfnetwork.path_conf(network, name))
        planned = sorted(t['host'] for t in sfnetwork.tasks(self.conn) if t['type'] == 'sfnet-path')
        self.assertEqual(planned, ['nas', 'pi', 'relay1'])
        got = sfnetwork.paths(self.conn)
        self.assertEqual(sum('the path probe takes names' in p for p in got['problems']), 3)
        odd = next(n for n in got['nodes'] if n['name'] == 'fe80::10')
        self.assertEqual((odd['probe']['refused'], odd['probes']), (True, []))
        self.assertNotIn('fe80::10', sfnetwork.path_conf(network, 'pi'))

    def test_a_member_whose_rules_drop_echo_is_probed_over_tcp_to_its_ssh_port(self):
        self.conn.execute("UPDATE hosts SET ssh_port = 2222 WHERE hostname = 'relay1'")
        for h, reading in (('relay1', {'fwrules': {'version': 1}}), ('nas', {'firewall': {'readable': True, 'policies': {'input': 'drop'}, 'rules': [
                {'table': 'inet storageforge_sfnet', 'comment': 'sfnet-self-echo', 'packets': 0, 'bytes': 0}], 'chains': []}})):
            self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                              {'h': h, 't': int(time.time()), 'd': json.dumps(reading)})
        conf = sfnetwork.path_conf(sfnetwork.load(self.conn), 'pi', self.conn)
        how = {line.split(' ', 4)[4]: line.split(' ')[3] for line in conf.splitlines() if line.startswith('peer ')}
        self.assertEqual(how, {'relay1': 'tcp:2222', 'nas': 'icmp', sfcontroller.NAME: 'icmp'})
        self.assertEqual(sfnetwork.probe_how(None, 22), 'icmp')
        self.assertEqual(sfnetwork.probe_how({'firewall': {'readable': True, 'policies': {'input': 'accept'}, 'rules': [], 'chains': []}}, 22), 'icmp')
        self.assertEqual(sfnetwork.probe_how({'firewall': {'readable': True, 'policies': {}, 'rules': [], 'chains': [{'table': 'inet storageforge_sfnet'}]}}, 22), 'tcp:22')
        # the step carries what the plan check shows
        plan = changes.normalize({'name': 'probe', 'tasks': [{'type': 'sfnet-path', 'host': 'pi', 'params': {'state': 'present'}}]})
        self.assertIn(base64.b64encode(conf.encode()).decode(), changes.script(self.conn, plan))

    def test_no_probe_is_planned_where_the_reading_says_there_is_no_systemd(self):
        sfnetwork.set_measure(self.conn, True, 'gabe')
        self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES ('pi', 'infra', :t, 'controller', :d)",
                          {'t': int(time.time()), 'd': json.dumps({'init': 'other'})})
        planned = sorted(t['host'] for t in sfnetwork.tasks(self.conn) if t['type'] == 'sfnet-path')
        self.assertEqual(planned, ['nas', 'relay1'])
        self.assertTrue(next(n for n in sfnetwork.paths(self.conn)['nodes'] if n['name'] == 'pi')['probe']['no_systemd'])

    def test_the_plan_settles_once_the_step_ran_until_a_newer_reading_says_otherwise(self):
        kinds = lambda: sorted((t['host'], t['params']['state']) for t in sfnetwork.tasks(self.conn) if t['type'] == 'sfnet-path')  # noqa: E731
        sfnetwork.set_measure(self.conn, True, 'gabe')
        network = sfnetwork.load(self.conn)
        t = int(time.time())
        for h in ('nas', 'pi', 'relay1'):
            self.read(h, None)
            self.conn.execute("UPDATE security_measurements SET measured_at = :t WHERE host = :h", {'t': t - 100, 'h': h})
        # what an apply printed is kept: nothing is planned again before a reading
        steps_sfnetpath._heard(self.db, 'nas', [], f'  ok        the path probe runs, observing 2 peers\nPATH-PROBE {rp.conf_id(sfnetwork.path_conf(network, "nas", self.conn))}\n')
        sfnetwork.record_path(self.conn, 'pi', rp.conf_id(sfnetwork.path_conf(network, 'pi', self.conn)), now=t - 50)
        self.assertEqual(kinds(), [('relay1', 'present')])
        # a reading taken after it, with no state, plans it again
        self.conn.execute("UPDATE security_measurements SET measured_at = :t WHERE host = 'pi'", {'t': t + 10})
        self.assertEqual(kinds(), [('pi', 'present'), ('relay1', 'present')])
        # off: absent where a probe was put, until the removal is heard
        sfnetwork.set_measure(self.conn, False, 'gabe')
        self.assertEqual(kinds(), [('nas', 'absent'), ('pi', 'absent')])
        steps_sfnetpath._heard(self.db, 'nas', [], '  ok        the path probe is removed\nPATH-PROBE \n')
        self.assertEqual(kinds(), [('pi', 'absent')])

    def test_the_step_carries_the_probe_and_its_configuration(self):
        plan = changes.normalize({'name': 'probe', 'tasks': [{'type': 'sfnet-path', 'host': 'pi', 'params': {'state': 'present'}}]})
        script = changes.script(self.conn, plan)
        conf = sfnetwork.path_conf(sfnetwork.load(self.conn), 'pi')
        prog = rp.AGENT.encode()
        self.assertIn(f"present {base64.b64encode(prog).decode()} {hashlib.sha256(prog).hexdigest()} {base64.b64encode(conf.encode()).decode()} "
                      f"{hashlib.sha256(conf.encode()).hexdigest()} 3\n", script)
        notes = [i['text'] for t in changes.check(self.conn, plan)['tasks'] for i in t['items']]
        self.assertTrue(any('observes only' in n for n in notes), notes)
        bad = changes.normalize({'name': 'probe', 'tasks': [{'type': 'sfnet-path', 'host': 'ctl-less', 'params': {'state': 'present'}}]})
        self.assertEqual(steps_sfnetpath._args(self.conn, bad['tasks'][0]), ['', '', '', '', '0'])

    def test_routes(self):
        web = server.create_app(server.App(self.db), 's' * 48)
        c = web.test_client()
        self.assertEqual(sign_in(c, 'admin').status_code, 200)
        self.assertEqual(c.get('/api/ring').status_code, 200)
        self.assertEqual(c.post('/api/ring/measure', json={'on': True}).get_json()['measure'], True)
        got = c.post('/api/ring/member', json={'host': 'nas', 'relay': True, 'domain': 'rack-b'}).get_json()
        self.assertEqual(got, {'host': 'nas', 'relay': True, 'domain': 'rack-b'})
        self.assertEqual(c.post('/api/ring/member', json={'host': 'nas', 'domain': '<x>'}).status_code, 400)
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'sfnet.ring%' ORDER BY audit_id")]
        self.assertEqual(actions, ['sfnet.ring.measure', 'sfnet.ring.member'])
        v = web.test_client()
        self.assertEqual(sign_in(v, 'viewer').status_code, 200)
        self.assertEqual(v.get('/api/ring').status_code, 200)
        self.assertEqual(v.post('/api/ring/measure', json={'on': False}).status_code, 403)


STANDINS = {
    'ping': '#!/bin/bash\naddr=${@: -1}\ngrep -qxF "$addr" "$FAKE/answers" 2>/dev/null || exit 1\necho "64 bytes from $addr: icmp_seq=1 ttl=64 time=4.71 ms"\n',
    # wg show IFACE latest-handshakes, transfer and endpoints, cut from the lines of a dump (key psk endpoint allowed hs rx tx keepalive)
    'wg': ('#!/bin/bash\ncase ${3:-} in\n  latest-handshakes) cut -f1,5 "$FAKE/dump" 2>/dev/null ;;\n  transfer) cut -f1,6,7 "$FAKE/dump" 2>/dev/null ;;\n'
           '  endpoints) cut -f1,3 "$FAKE/dump" 2>/dev/null ;;\n  *) printf "priv\\tpub\\t51903\\toff\\n"; cat "$FAKE/dump" 2>/dev/null ;;\nesac\n'),
    'systemctl': '#!/bin/bash\necho "systemctl $*" >>"$FAKE/log"\ncase $1 in is-active) [[ -e $FAKE/active ]] ;; restart) touch "$FAKE/active" ;; esac\nexit 0\n',
}


class AgentInBash(unittest.TestCase):
    """storageforge-path itself, as bash runs it: the vectors through its judge verb, then rounds against stand-ins for ping and wg,
    and the sfnet-path step that installs it against a stand-in systemctl."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.fake = self.d / 'bin', self.d / 'fake'
        self.bin.mkdir()
        self.fake.mkdir()
        for name, text in STANDINS.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        # the program sets its own PATH: the stand-ins come first in it here
        self.agent = self.d / 'storageforge-path'
        self.agent.write_text(rp.AGENT.replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={self.bin}:', 1))
        self.env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'FAKE': str(self.fake), 'STORAGEFORGE_PATH_CONF': str(self.d / 'path.conf'),
                    'SF_SYSTEMD_RUN': str(self.d)}          # a folder that exists: a host systemd runs

    def run_agent(self, *args, stdin=None):
        return subprocess.run(['bash', str(self.agent), *args], input=stdin, capture_output=True, text=True, timeout=60, env=self.env)

    def test_bash_meets_every_vector(self):
        for name, steps, want in rp.VECTORS:
            p = self.run_agent('judge', '3', stdin=''.join(f'{ok} {rx} {now}\n' for ok, rx, now in steps))
            self.assertEqual(p.returncode, 0, p.stderr)
            got = [tuple(int(x) if x.isdigit() else x for x in line.split()) for line in p.stdout.splitlines()]
            self.assertEqual(got, want, name)

    def conf(self):
        r = rp.sfnet_ring(NET, sfcontroller.NAME)
        text = rp.agent_conf(r, 'pi', 'sf0', str(self.d / 'state.json'))
        (self.d / 'path.conf').write_text(text)
        return text

    def rounds(self, n):
        for _ in range(n):
            p = subprocess.run(['bash', str(self.agent), 'run'], capture_output=True, text=True, timeout=60, env={**self.env, 'STORAGEFORGE_PATH_ONCE': '1'})
            self.assertEqual(p.returncode, 0, p.stderr)
        return rp.parse_state((self.d / 'state.json').read_text())

    def test_rounds_against_stand_ins_write_a_state_the_reading_takes(self):
        conf = self.conf()
        (self.fake / 'answers').write_text('10.203.0.2\n10.203.0.4\n')                    # nas and relay1 answer, the link does not
        st = self.rounds(1)
        self.assertEqual((st['self'], st['mode'], st['conf']), ('pi', 'observe', rp.conf_id(conf)))
        self.assertEqual({k: (v['state'], v['rtt_ms']) for k, v in st['peers'].items()},
                         {'nas': ('up', 4), 'relay1': ('up', 4), sfcontroller.NAME: ('unknown', None)})
        # the state lives across runs only in the process: a one-shot run starts again, so three rounds in one process need the loop.
        # Here each round is its own process: misses stay at 1, never down, which is right for a probe that restarted.
        self.assertEqual(st['peers'][sfcontroller.NAME]['misses'], 1)

    def test_down_after_three_unanswered_rounds_with_nothing_coming_in(self):
        self.conf()
        (self.fake / 'answers').write_text('10.203.0.2\n')
        (self.fake / 'dump').write_text(f'{key(1)}\t(hidden)\t192.0.2.99:51903\t10.203.0.1/32\t{NOW}\t5000\t600\toff\n')
        # three rounds in one process, a second apart
        conf = (self.d / 'path.conf').read_text().replace('every 2', 'every 1')
        (self.d / 'path.conf').write_text(conf)
        proc = subprocess.Popen(['bash', str(self.agent), 'run'], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        deadline = time.time() + 30
        st = None
        while time.time() < deadline:
            time.sleep(0.5)
            try:
                st = rp.parse_state((self.d / 'state.json').read_text())
            except OSError:
                continue
            if st and st['peers'][sfcontroller.NAME]['state'] == 'down':
                break
        proc.terminate()
        proc.wait(10)
        link = st['peers'][sfcontroller.NAME]
        self.assertEqual((link['state'], link['handshake'], link['rx']), ('down', NOW, 5000))
        self.assertGreaterEqual(link['misses'], 3)
        self.assertEqual(st['peers']['nas']['state'], 'up')

    def test_the_reply_to_the_last_answered_ping_is_not_taken_for_traffic(self):
        """The rx bytes are read after the pings: the reply of the last answered round is in them then, so three unanswered rounds
        after it are down at the third, not the fourth."""
        self.conf()
        link = key(1)
        (self.bin / 'ping').write_text('#!/bin/bash\naddr=${@: -1}\ngrep -qxF "$addr" "$FAKE/answers" 2>/dev/null || exit 1\n'
                                       'if [[ $addr == 10.203.0.1 ]]; then n=$(( $(cat "$FAKE/rx" 2>/dev/null || echo 0) + 100 )); echo "$n" >"$FAKE/rx"\n'
                                       f'  printf "{link}\\t(hidden)\\t192.0.2.99:51903\\t10.203.0.1/32\\t{NOW}\\t%s\\t600\\toff\\n" "$n" >"$FAKE/dump"; fi\n'
                                       'echo "64 bytes from $addr: icmp_seq=1 ttl=64 time=1.0 ms"\n')
        (self.fake / 'answers').write_text('10.203.0.1\n')
        lib = rp.AGENT.replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={self.bin}:', 1).rsplit('case ${1:-run} in', 1)[0]
        (self.d / 'lib.sh').write_text(lib)
        script = (f'source {self.d}/lib.sh\nWORK=$(mktemp -d)\nload_conf || exit 1\nround\nround\n: >"$FAKE/answers"\n'
                  'for i in 1 2 3; do round; printf "%s %s\\n" "${ST[StorageForge controller]}" "${MS[StorageForge controller]}"; done\nrm -rf "$WORK"\n')
        p = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60, env=self.env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), ['up 1', 'up 2', 'down 3'])

    def test_without_systemd_the_step_installs_nothing_and_is_no_fault(self):
        conf = self.conf().encode()
        prog = rp.AGENT.encode()
        words = ['present', base64.b64encode(prog).decode(), hashlib.sha256(prog).hexdigest(), base64.b64encode(conf).decode(), hashlib.sha256(conf).hexdigest(), '3']
        self.env['SF_SYSTEMD_RUN'] = str(self.d / 'no-systemd')
        p = self.run_step(*words)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('ok: no systemd here', p.stdout)
        self.assertIn(f'PATH-PROBE {rp.conf_id(conf.decode())}', p.stdout)
        self.assertFalse((self.d / 'sbin').exists())

    def run_step(self, *words, apply=True):
        harness = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { :; }\n'
                   'act() { if ((APPLY)); then echo "doing: $*"; return 0; else echo "would: $*"; return 1; fi; }\nPROBLEMS=0\n')
        script = harness + f'APPLY={int(apply)}\n' + steps_sfnetpath.BASH + '\nt_sfnet_path ' + ' '.join(f"'{w}'" for w in words) + '\nexit $((PROBLEMS > 0))\n'
        env = {**self.env, 'SF_PATH_BIN': str(self.d / 'sbin' / 'storageforge-path'), 'SF_PATH_CONF': str(self.d / 'etc' / 'path.conf'),
               'SF_UNIT_DIR': str(self.d / 'units'), 'SF_PATH_STATE': str(self.d / 'state.json')}
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60, env=env)

    def test_the_step_installs_checks_and_removes_it(self):
        conf = self.conf().encode()
        prog = rp.AGENT.encode()
        words = ['present', base64.b64encode(prog).decode(), hashlib.sha256(prog).hexdigest(), base64.b64encode(conf).decode(), hashlib.sha256(conf).hexdigest(), '3']
        p = self.run_step(*words, apply=False)
        self.assertIn('would: install the path probe', p.stdout)
        self.assertFalse((self.d / 'sbin').exists())
        p = self.run_step(*words)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual((self.d / 'sbin' / 'storageforge-path').read_bytes(), prog)
        self.assertEqual((self.d / 'etc' / 'path.conf').read_bytes(), conf)
        unit = (self.d / 'units' / 'storageforge-path.service').read_text()
        self.assertIn(f'ExecStart={self.d}/sbin/storageforge-path run', unit)
        self.assertIn('CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW', unit)
        p = self.run_step(*words)
        self.assertIn('ok: the path probe is running, observing 3 peers', p.stdout)
        bad = list(words)
        bad[2] = '0' * 64
        p = self.run_step(*bad)
        self.assertIn('did not decode to what the controller wrote', p.stdout)
        self.assertNotEqual(p.returncode, 0)
        p = self.run_step('present', '', '', '', '', '0')
        self.assertIn('it is not an active member', p.stdout)
        p = self.run_step('absent')
        self.assertIn('ok: the path probe is removed', p.stdout)
        self.assertFalse((self.d / 'sbin' / 'storageforge-path').exists())
        self.assertIn('systemctl disable --now storageforge-path.service', (self.fake / 'log').read_text())


if __name__ == '__main__':
    unittest.main()
