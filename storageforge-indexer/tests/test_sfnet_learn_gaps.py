"""The gaps phase 9 left in the learning relay, closed: the count of ways in of a pair with both ends behind NAT (the lockdown's
safety), the controller's link and the members' probes upgraded in place, the clock-free slot rule and the direct retries of a
learning pair, and the path drill of a learning pair. The learning relay itself is test_learnfwd and test_sfnet_learn."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
import base64

from storageforge_index import alerts, lockdown, ringpath as rp, sfcontroller, sfnet, sfnetwork, steps_sfnetpath, users, vault
from test_ringpath import NET, member, net
from test_sfnet import key

PW = 'correct horse battery staple 9'
VAULT_SECRET = 'v' * 48
NOW = 1_800_000_000
LINK = sfcontroller.NAME


def relaying(n: dict) -> dict:
    return {**n, 'relay': {'measure': True}}


class WaysOfABothNatPair(unittest.TestCase):
    """lockdown.ways() and proven(): a pair with both ends behind NAT has no direct way in, so its ways are its relays alone."""

    def test_a_both_nat_pair_with_no_relay_has_no_way_in(self):
        n = net(member(LINK, 1, endpoint=None), member('pi', 3, endpoint='198.51.100.7', nat=True))
        self.assertFalse(lockdown.direct_way(n, 'pi'))
        self.assertEqual(lockdown.ways(n, 'pi'), 0, 'the link has no endpoint and pi only one STUN found: neither can call the other')
        self.assertEqual(lockdown.proven(n, 'pi'), 0)
        self.assertEqual(lockdown.ways(relaying(n), 'pi'), 0, 'relaying, but with no relay member: still none')

    def test_two_stun_endpoints_are_no_direct_way_either(self):
        n = net(member(LINK, 1, endpoint='203.0.113.9', nat=True), member('pi', 3, endpoint='198.51.100.7', nat=True))
        self.assertEqual(lockdown.ways(n, 'pi'), 0)

    def test_a_both_nat_pair_counts_its_relays_and_nothing_more(self):
        n = relaying(net(member(LINK, 1, endpoint=None), member('pi', 3, endpoint='198.51.100.7', nat=True),
                         member('relay1', 4, relay=True, domain='office'), member('relay2', 5, endpoint='203.0.113.12', relay=True, domain='dc2')))
        self.assertEqual(lockdown.ways(n, 'pi'), 2, 'two relays in two domains, and no direct way')
        self.assertEqual(lockdown.ways(n, 'pi', {sfnet.pair_key(LINK, 'pi')}), 2, 'relayed or not, the same two')
        allocs = [{'pair': sfnet.pair_key(LINK, 'pi'), 'relay': 'relay1', 'port': 44000, 'caller': LINK, 'callee': 'pi', 'gen': 1, 'learn': True}]
        self.assertEqual(lockdown.proven({**n, 'allocations': allocs}, 'pi'), 1, 'one relay in place, and no direct path to prove')
        self.assertEqual(lockdown.proven(n, 'pi'), 0)

    def test_one_end_that_can_be_called_keeps_the_direct_way(self):
        for name, ctl, host in (('the controller at a fixed endpoint', member(LINK, 1), member('pi', 3, endpoint='198.51.100.7', nat=True)),
                                ('the host at a fixed endpoint', member(LINK, 1, endpoint=None), member('nas', 2)),
                                ('the host behind NAT with a forwarded port', member(LINK, 1, endpoint=None),
                                 member('pi', 3, endpoint='198.51.100.7', nat=True, forwarded=True))):
            n = net(ctl, host)
            self.assertTrue(lockdown.direct_way(n, host['host']), name)
            self.assertEqual(lockdown.ways(n, host['host']), 1, name)
            self.assertEqual(lockdown.ways(n, host['host'], {sfnet.pair_key(LINK, host['host'])}), 0, f'{name}, relayed now')

    def test_the_count_agrees_with_what_choose_calls_a_learning_pair(self):
        ring = rp.sfnet_ring(NET, LINK)
        for host in ('nas', 'pi'):
            self.assertEqual(lockdown.direct_way(NET, host), not rp.learns(ring, ring['nodes'][LINK], ring['nodes'][host]), host)


class GuardOfABothNatPair(unittest.TestCase):
    """The dependency guard on a locked host whose pair with the controller has both ends behind NAT: with one relay and a single
    path acknowledged, taking the relay role away leaves it no way in at all, and is refused. Before, the guard counted a direct
    way that does not exist and let it through (two ways down to one, which one acknowledged path allows)."""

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
        sfnetwork.set_measure(self.conn, True, 'gabe')
        self.conn.execute("UPDATE hosts SET require_sfnet = 1 WHERE hostname = 'pi'")
        lockdown.acknowledge(self.conn, 'pi', 'single_path', lockdown.ACKS['single_path'].format(host='pi'), 'gabe')

    def test_the_last_relay_of_a_both_nat_pair_is_not_taken_away(self):
        n = sfnetwork.load(self.conn)
        self.assertEqual(lockdown.ways(n, 'pi'), 1, 'relay1 alone: one way in')
        with self.assertRaises(sfnet.NetworkError) as cm:
            sfnetwork.set_relay(self.conn, 'relay1', 'gabe', relay=False)
        self.assertIn('pi would have 0 ways in', str(cm.exception))
        self.assertTrue(sfnet.member(sfnetwork.load(self.conn), 'relay1')['relay'], 'the relay role is still there')

    def test_a_host_with_a_direct_way_may_still_lose_its_relay_with_one_path_acknowledged(self):
        self.conn.execute("UPDATE hosts SET require_sfnet = 0 WHERE hostname = 'pi'")
        self.conn.execute("UPDATE hosts SET require_sfnet = 1 WHERE hostname = 'nas'")
        lockdown.acknowledge(self.conn, 'nas', 'single_path', lockdown.ACKS['single_path'].format(host='nas'), 'gabe')
        self.assertEqual(lockdown.ways(sfnetwork.load(self.conn), 'nas'), 2)
        sfnetwork.set_relay(self.conn, 'relay1', 'gabe', relay=False)
        self.assertEqual(lockdown.ways(sfnetwork.load(self.conn), 'nas'), 1, 'nas has a fixed endpoint: its direct way stays')


class End:
    """One end of a learning pair in the simulation: what its probe holds, and its clock (off from the true time by skew)."""

    def __init__(self, name, skew, phase, anchor, cur=-1, md='direct'):
        self.name, self.skew, self.phase, self.anchor = name, skew, phase, anchor
        self.md, self.cur, self.arrived, self.at = md, cur, 0, 0          # at: the true time it came to the path it points at
        self.st, self.misses, self.since = 'unknown', 0, 0
        self.ent, self.step, self.ts, self.hu, self.met = 0, 0, 0, 0, 0
        self.switches = []

    def points(self):
        return ('direct',) if self.md in ('direct', 'trial') else ('relay', self.cur)


class Pair:
    """Two ends of a learning pair, each its own probe with its own clock, rounds every EVERY s at a phase of its own; relays that
    work or not; a direct path that works or not. A path carries the pair when both ends point at it, it works, and (a relay) both
    have been on it for a WireGuard handshake (HANDSHAKE s), as a learning relay passes nothing before one."""
    EVERY, HANDSHAKE, MISSES = 2, 15, 3
    POLICY = {'trial_backoff': [60, 120, 300, 900], 'up_after': 180}

    def __init__(self, a: End, b: End, relays: list[bool], direct: bool):
        self.a, self.b, self.relays, self.direct = a, b, relays, direct
        self.slot = rp.learn_slot(self.EVERY, self.MISSES)
        self.window = rp.learn_window(self.EVERY)

    def other(self, e):
        return self.b if e is self.a else self.a

    def works(self, e, t) -> bool:
        o, here = self.other(e), e.points()
        if o.points() != here:
            return False
        if here == ('direct',):
            return self.direct
        return self.relays[here[1]] and t - max(e.at, o.at) >= self.HANDSHAKE

    BASE = 1_800_000_000

    def round(self, e, t):
        now = self.BASE + t + e.skew
        ok = self.works(e, t)
        e.st, e.misses, e.since = rp.judge(e.st, e.misses, e.since, -1, ok, -1, now, self.MISSES)
        seen = ok and e.points() == ('direct',)
        md = e.md
        if md == 'relay' and e.st == 'up' and not e.met:
            e.met = now
        act, cause, e.ent, e.step, e.ts, e.hu = rp.learn_trial(md, e.st, e.met, now, seen, True, e.ent or now, e.step, e.ts, e.hu,
                                                                self.POLICY['trial_backoff'], self.POLICY['up_after'], self.window, self.slot)
        if act == 'trial':
            e.md, e.at = 'trial', t
            e.switches.append((t, 'trial'))
            return
        if act == 'direct':
            e.md, e.arrived, e.st, e.misses, e.since, e.met = 'direct', now, 'up', 0, now, 0
            e.switches.append((t, cause))
            return
        if act == 'relay' and md == 'trial':
            e.md, e.arrived, e.at, e.st, e.misses, e.since = 'relay', now, t, 'unknown', 0, now
            e.switches.append((t, cause))
            return
        if e.md == 'trial':
            return
        act, j, cause = rp.learn_decide(e.md, e.cur if e.md == 'relay' else -1, e.st, e.since, now, len(self.relays), self.slot, e.arrived,
                                        e.anchor, self.EVERY, self.window)
        if act == 'relay':
            e.md, e.cur, e.arrived, e.at, e.st, e.misses, e.since, e.met = 'relay', j, now, t, 'unknown', 0, now, 0
            e.switches.append((t, f'relay:{j}'))

    def run(self, start, until, events=None, stop=None):
        """Every round of both ends from start to until (true time); events: {t: callable(pair)}; stop(pair, t) ends it early.
        Returns the true time it stopped."""
        for t in range(start, until):
            for when, ev in list((events or {}).items()):
                if when == t:
                    ev(self)
            for e in (self.a, self.b):
                if (t - e.phase) % self.EVERY == 0:
                    self.round(e, t)
            if stop and stop(self, t):
                return t
        return until

    def together(self, t) -> bool:
        return self.works(self.a, t)


SKEWS = [(0, 0), (3600, 0), (0, -5000), (-7, 23), (86400 * 3 + 11, -301), (29, 0), (15, -15)]


class ClockFreeSlots(unittest.TestCase):
    """The rules of a learning pair with clocks that do not agree: a pair whose ends lost each other on different relays meets again
    within a bound that no skew changes, and the trials of the direct path line up on both ends whatever the clocks say. The old
    rule (the relay of the slot by the clock) is run beside it, to show the skews here are ones it could not take."""

    def lost(self, skew_a, skew_b, phase_a, phase_b, start_a, start_b, relays, anchor_a=True):
        a = End('a', skew_a, phase_a, anchor_a, cur=start_a, md='relay')
        b = End('b', skew_b, phase_b, not anchor_a, cur=start_b, md='relay')
        a.arrived, b.arrived = Pair.BASE + 1000 + skew_a, Pair.BASE + 1000 + skew_b
        a.since, b.since = a.arrived, b.arrived
        a.at = b.at = 1000
        p = Pair(a, b, relays, direct=False)
        return p, p.run(1000, 1000 + 3600, stop=lambda p, t: p.together(t) and a.st == b.st == 'up')

    def test_two_ends_that_lost_each_other_meet_again_whatever_their_clocks(self):
        n = 3
        slot = rp.learn_slot(2)
        worst = 0
        for skew_a, skew_b in SKEWS:
            for start_a, start_b in ((0, 1), (1, 2), (2, 0), (1, 0)):
                for relays in ([True, True, True], [False, True, True], [True, False, True], [False, False, True]):
                    # the anchor may sit out its stay on each relay that is down before it comes to one that works, and the roaming
                    # end then takes at most a round of the relays to come to it, and a handshake
                    bound = (1 + relays.count(False)) * rp.learn_dwell(True, n, slot, 2) + n * (slot + 2) + Pair.HANDSHAKE + 3 * 2
                    for phase in (0, 1):
                        for anchor_a in (True, False):
                            p, met = self.lost(skew_a, skew_b, 0, phase, start_a, start_b, relays, anchor_a)
                            self.assertTrue(p.together(met) and p.a.st == p.b.st == 'up',
                                            f'skews {skew_a} {skew_b}, from {start_a} and {start_b}, relays {relays}: never met')
                            worst = max(worst, met - 1000)
                            self.assertLessEqual(met - 1000, bound, f'skews {skew_a} {skew_b}, from {start_a} and {start_b}, relays {relays}')
        self.assertGreater(worst, slot, 'some cases really had to look for each other')

    def test_the_old_slot_rule_does_not_meet_with_these_clocks(self):
        # the rule phase 9 had: the relay of the current slot by each end's own clock. With a skew of a slot and a half on three
        # relays, the two ends never name the same relay at the same time
        slot, n = rp.learn_slot(2), 3
        skew = slot + slot // 2
        met = any((t // slot) % n == ((t + skew) // slot) % n and (t % slot) < slot - Pair.HANDSHAKE for t in range(0, 3600))
        self.assertFalse(met, 'the old rule with this skew: never on one relay long enough for a handshake')
        p, at = self.lost(0, skew, 0, 1, 0, 1, [True, True, True])
        self.assertTrue(p.together(at), 'the new rule meets with the same skew')

    def test_both_ends_go_to_the_primary_together_when_the_direct_path_fails(self):
        for skew_a, skew_b in SKEWS:
            a, b = End('a', skew_a, 0, True), End('b', skew_b, 1, False)
            p = Pair(a, b, [True, True], direct=True)
            p.run(0, 200)
            self.assertEqual((a.md, b.md), ('direct', 'direct'))
            p.direct = False
            t = p.run(200, 400, stop=lambda p, t: p.together(t) and a.st == b.st == 'up')
            self.assertEqual((a.points(), b.points()), (('relay', 0), ('relay', 0)), (skew_a, skew_b))
            self.assertLess(t - 200, 10 + Pair.HANDSHAKE, 'within a few rounds and a handshake')


class DirectRetries(unittest.TestCase):
    """A learning pair on its relay tries its direct path again on the backoff, both ends together whatever their clocks: back to
    direct when it answers, back to the relay when it does not, and never faster than the backoff."""

    def relayed(self, skew_a, skew_b):
        a, b = End('a', skew_a, 0, True), End('b', skew_b, 1, False)
        p = Pair(a, b, [True, True], direct=True)
        p.run(0, 100)
        p.direct = False
        p.run(100, 200)
        self.assertEqual((a.points(), b.points()), (('relay', 0), ('relay', 0)))
        return p

    def test_the_trials_line_up_on_both_ends_whatever_their_clocks(self):
        for skew_a, skew_b in SKEWS:
            p = self.relayed(skew_a, skew_b)
            p.run(200, 4000)
            ta = [t for t, c in p.a.switches if c == 'trial']
            tb = [t for t, c in p.b.switches if c == 'trial']
            self.assertEqual(len(ta), len(tb), (skew_a, skew_b))
            self.assertTrue(all(abs(x - y) <= Pair.EVERY + 1 for x, y in zip(ta, tb)), (skew_a, skew_b, ta, tb))
            # the backoff: a minute, two, five, then fifteen and fifteen again, from when the pair left the direct path (~106 s)
            gaps = [y - x for x, y in zip(ta, ta[1:])]
            self.assertEqual(len(ta), 6, ta)
            self.assertTrue(all(w - 3 <= g <= w + 3 for g, w in zip(gaps, [120, 300, 900, 900, 900])), gaps)
            self.assertEqual((p.a.points(), p.b.points()), (('relay', 0), ('relay', 0)), 'each failed trial back on the relay')
            self.assertEqual((p.a.step, p.b.step), (6, 6))

    def test_a_direct_path_that_works_again_takes_the_pair_back(self):
        for skew_a, skew_b in SKEWS:
            p = self.relayed(skew_a, skew_b)
            t = p.run(200, 2000, events={500: lambda p: setattr(p, 'direct', True)},
                      stop=lambda p, t: p.a.md == p.b.md == 'direct')
            self.assertEqual((p.a.md, p.b.md), ('direct', 'direct'), (skew_a, skew_b))
            self.assertLess(t, 100 + rp.learn_due(0, 2, Pair.POLICY['trial_backoff']) + 20, 'at the first trial after it works again')
            p.run(t, t + 400)
            self.assertEqual((p.a.step, p.b.step, p.a.hu, p.b.hu), (0, 0, 0, 0), 'it held: the steps start again')

    def test_ends_whose_trials_came_apart_come_together_again(self):
        # one end met its relay late (its probe judged it up later): the other end tries direct alone at the first due time, which
        # takes this end's relay down for a window. The settle counts from the meeting, so that does not put this end off again:
        # from the next due time on both ends try together, and a direct path that works takes the pair there
        for skew_a, skew_b in SKEWS:
            p = self.relayed(skew_a, skew_b)
            ent = next(t for t, c in p.a.switches if c == 'relay:0')
            p.run(200, ent + 50)
            p.b.met = p.BASE + ent + 50 + p.b.skew
            p.direct = True
            t = p.run(ent + 50, ent + 1200, stop=lambda p, t: p.a.md == p.b.md == 'direct' and p.together(t))
            self.assertEqual((p.a.md, p.b.md), ('direct', 'direct'), (skew_a, skew_b, p.a.switches, p.b.switches))
            self.assertLessEqual(t, ent + 180 + 2 * Pair.EVERY + 1, (skew_a, skew_b, p.a.switches, p.b.switches))
            self.assertIn((ent + 60) // 2 * 2, [x for x, c in p.a.switches if c == 'trial'] + [x - 1 for x, c in p.a.switches if c == 'trial'],
                          'a tried alone first')

    def test_a_direct_path_that_fails_again_before_it_held_waits_longer_for_the_next_trial(self):
        for skew_a, skew_b in SKEWS:
            p = self.relayed(skew_a, skew_b)
            ent = next(t for t, c in p.a.switches if c == 'relay:0')
            # the first trial (ent + 60) fails; the direct path works from just before the second (ent + 180), and fails again a
            # minute after the pair went back to it, before it held for up_after (180 s)
            p.run(200, ent + 170)
            p.direct = True
            back = p.run(ent + 170, ent + 400, stop=lambda p, t: p.a.md == p.b.md == 'direct')
            self.assertLessEqual(back, ent + 180 + 3, (skew_a, skew_b))
            p.run(back, back + 60)
            p.direct = False
            down = p.run(back + 60, back + 200, stop=lambda p, t: p.a.md == p.b.md == 'relay' and p.together(t))
            self.assertEqual((p.a.step, p.b.step), (2, 2), 'the return that did not hold counts as a failed trial')
            # from then, the next trial waits three steps of the backoff (60 + 120 + 300 s from when it left), even though the
            # direct path works again a minute later: no flapping
            p.run(down, down + 60)
            p.direct = True
            again = p.run(down + 60, down + 1200, stop=lambda p, t: p.a.md == p.b.md == 'direct')
            self.assertGreaterEqual(again - down, 60 + 120 + 300 - 15, (skew_a, skew_b, down, again))
            self.assertLessEqual(again - down, 60 + 120 + 300 + 15, (skew_a, skew_b, down, again))
            p.run(again, again + 300)
            self.assertEqual((p.a.md, p.b.md, p.a.step, p.b.step), ('direct', 'direct', 0, 0), 'held: the steps start again')
            trials = [t for t, c in p.a.switches if c == 'trial' and down <= t < again]
            self.assertLessEqual(len(trials), 1, p.a.switches)

# stand-ins for wg and ping: wg keeps the one peer's endpoint in $FAKE/ep (what `wg set` gave it last), and a ping is answered only
# while that endpoint is one of the lines of $FAKE/works: the paths that carry the pair
FAKE_WG = ('#!/bin/bash\nif [[ $1 == set ]]; then echo "$*" >>"$FAKE/set"; printf "%s\\t%s\\n" "$4" "$6" >"$FAKE/ep"; exit 0; fi\n'
           'case ${3:-} in endpoints) cat "$FAKE/ep" 2>/dev/null ;; esac\nexit 0\n')
FAKE_PING = ('#!/bin/bash\nep=$(cut -f2 "$FAKE/ep" 2>/dev/null)\n[[ -n $ep ]] && grep -qxF "$ep" "$FAKE/works" 2>/dev/null || exit 1\n'
             'echo "64 bytes from ${@: -1}: icmp_seq=1 ttl=64 time=1.20 ms"\n')
FAKE_SYSTEMCTL = '#!/bin/bash\n[[ $1 == is-active ]] && exit 0\nexit 0\n'
DIRECT, R1, R2 = '203.0.113.50:51903', '192.0.2.10:44001', '203.0.113.12:44000'


class LearningEndInBash(unittest.TestCase):
    """storageforge-path itself on pi, the anchor of its learning pair with the controller's link, against stand-ins for wg and
    ping: its trials of the direct path round by round (the time given, as many rounds as it takes), and the path drill of the
    pair against the probe running for real."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin, self.fake = self.d / 'bin', self.d / 'fake'
        self.bin.mkdir()
        self.fake.mkdir()
        for name, text in (('wg', FAKE_WG), ('ping', FAKE_PING), ('systemctl', FAKE_SYSTEMCTL)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        self.agent = self.d / 'storageforge-path'
        self.agent.write_text(rp.AGENT.replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={self.bin}:', 1))
        ring = rp.sfnet_ring(NET, LINK)
        self.steer_file, self.state = self.d / 'steer.conf', self.d / 'state.json'
        self.policy = {'probe_every': 1, 'misses': 3, 'trial_backoff': [10, 20], 'up_after': 10}
        (self.d / 'path.conf').write_text(rp.agent_conf(ring, 'pi', 'sf0', str(self.state), self.policy, steer_file=str(self.steer_file)))
        steer = {LINK: {'learn': True, 'via': [('relay1', R1), ('relay2', R2)], 'anchor': True, 'direct': DIRECT}}
        self.steer_file.write_text(rp.steer_text(rp.steer_lines(ring, steer), 3, NOW + 600))
        (self.fake / 'ep').write_text(f'{key(1)}\t{DIRECT}\n')            # as the network made it: at the link's own endpoint
        self.works(R1, R2)
        self.env = {**os.environ, 'FAKE': str(self.fake), 'STORAGEFORGE_PATH_CONF': str(self.d / 'path.conf'),
                    'STORAGEFORGE_PATH_FORCE': str(self.d / 'force'), 'PATH': f'{self.bin}:{os.environ["PATH"]}'}

    def works(self, *eps):
        (self.fake / 'works').write_text(''.join(f'{e}\n' for e in eps))

    def rounds(self, start: int, n: int, until: str = '') -> list[tuple[int, str]]:
        """n rounds from start, a second apart, in one probe; until: stop at the first round after which WireGuard points there.
        Returns (time, endpoint) after each."""
        lib = self.agent.read_text().rsplit('case ${1:-run} in', 1)[0]
        (self.d / 'lib.sh').write_text(lib)
        body = (f'source {self.d}/lib.sh\nWORK=$(mktemp -d)\nload_conf && load_learn\n'
                f'for ((t = {start}; t < {start + n}; t++)); do PATH_NOW=$t; load_conf || exit 1; round\n'
                f'  printf "%s %s\\n" "$t" "$(cut -f2 "$FAKE/ep")"\n'
                + (f'  [[ $(cut -f2 "$FAKE/ep") == "{until}" ]] && break\n' if until else '') +
                'done\nrm -rf "$WORK"\n')
        p = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=300, env=self.env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.log = p.stderr
        return [(int(a), b) for a, b in (line.split() for line in p.stdout.splitlines())]

    def test_the_relay_then_a_trial_that_fails_then_one_that_passes(self):
        t0 = NOW
        # trials from a slot after it met its relay, on the backoff's schedule (every 20 s): 190 rounds end between two
        got = self.rounds(t0, 190, until='never')
        eps = [ep for _, ep in got]
        first_relay = next(t for t, ep in got if ep == R1)
        self.assertLessEqual(first_relay - t0, 4, 'the direct path down after three unanswered probes: to the primary')
        # a trial of the direct path: due ten seconds after it left it, once the relay has been up for a slot (both ends saw it up)
        trial = next(t for t, ep in got if ep == DIRECT and t > first_relay)
        slot = rp.learn_slot(1, 3)
        self.assertGreaterEqual(trial - first_relay, slot, 'not before the relay was up for a slot')
        self.assertLessEqual(trial - first_relay, slot + 3)
        back = next(t for t, ep in got if ep == R1 and t > trial)
        self.assertEqual(back - trial, rp.learn_window(1), 'the window over with no answer: back to the relay')
        self.assertIn('the direct path did not answer: back to learning relay relay1', self.log)
        self.assertTrue(all('persistent-keepalive 25' in line for line in (self.fake / 'set').read_text().splitlines()), 'always with the keepalive')
        first = [x['cause'] for x in json.loads(self.state.read_text())['peers'][LINK]['switches']]
        self.assertIn('down', first)
        # the direct path works now: the next trial takes the pair to it, and it stays there
        self.works(R1, R2, DIRECT)
        later = self.rounds(got[-1][0] + 1, 200)
        direct = next(t for t, ep in later if ep == DIRECT)
        self.assertTrue(all(ep == DIRECT for t, ep in later if t >= direct), 'it stays direct')
        st = json.loads(self.state.read_text())['peers'][LINK]
        self.assertEqual((st['mode'], st['state']), ('direct', 'up'))
        self.assertEqual([x['cause'] for x in st['switches']], ['trial'], 'a probe of its own (started again): one switch, the trial')

    def test_a_probe_started_again_keeps_the_count_of_its_trials(self):
        got = self.rounds(NOW, 90)
        self.assertEqual(got[-1][1], R1, 'between two trials')
        starts = [t for (t, ep), (_, before) in zip(got[1:], got) if ep == DIRECT and before == R1]
        # the first waits for the settle, then each on the schedule (every 20 s), never one right after the other
        gaps = [y - x for x, y in zip(starts, starts[1:])]
        self.assertGreaterEqual(len(gaps), 2, starts)
        self.assertTrue(all(19 <= g <= 21 for g in gaps), starts)
        kept = (self.d / 'state.json.learn').read_text().split(None, 2)
        self.assertEqual(kept[2].strip(), LINK)
        self.assertGreaterEqual(int(kept[1]), 1, 'a trial failed')
        ent = int(kept[0])
        self.assertTrue(NOW <= ent <= NOW + 4)
        # a new probe, with WireGuard still at relay1: it is there, and its next trial is due when the other end's is
        again = self.rounds(got[-1][0] + 1, 5)
        self.assertEqual({ep for _, ep in again}, {R1})
        self.assertEqual((self.d / 'state.json.learn').read_text().split()[:2], kept[:2])

    def test_the_drill_holds_the_pair_on_each_path_and_counts_only_its_relays(self):
        for works, domains, want, direct_said in (((R1, R2), ('office', 'dc2'), 'two', 'does not answer'),
                                                  ((R1, R2, DIRECT), ('office', 'dc2'), 'two', 'is not counted'),
                                                  ((R1, R2, DIRECT), ('office', 'office'), 'one', 'is not counted'),
                                                  ((R1,), ('office', 'dc2'), 'one', 'does not answer')):
            with self.subTest(works=works, domains=domains):
                self.works(*works)
                (self.fake / 'ep').write_text(f'{key(1)}\t{DIRECT}\n')
                probe = subprocess.Popen(['bash', str(self.agent), 'run'], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    lines = [f'learn {key(1)} 10.203.0.1 8 {LINK}', f'domain relay1 {domains[0]}', f'domain relay2 {domains[1]}']
                    blob = base64.b64encode(''.join(f'{x}\n' for x in lines).encode()).decode()
                    prelude = ('APPLY=1; ok() { echo "OK $*"; }; conflict() { echo "CONFLICT $*"; }; info() { echo "INFO $*"; }; '
                               'act() { echo "ACT $*"; return 0; }\n')
                    env = {**self.env, 'SF_PATH_STEER': str(self.steer_file), 'SF_PATH_FORCE': str(self.d / 'force'),
                           'SF_PATH_CONF': str(self.d / 'path.conf')}
                    p = subprocess.run(['bash', '-c', prelude + steps_sfnetpath.DRILL_BASH + f'\nt_sfnet_path_drill {blob} 5\n'],
                                       capture_output=True, text=True, timeout=180, env=env)
                finally:
                    probe.terminate()
                    probe.wait(10)
                out = p.stdout
                self.assertIn(f'PATH-DRILL {key(1)} {want}', out, out + p.stderr)
                legs = [x.split()[2:] for x in out.splitlines() if x.startswith('PATH-DRILL-LEG')]
                self.assertEqual([x[0] for x in legs], ['-1', '0', '1'])
                self.assertEqual([x[1] for x in legs], ['1' if DIRECT in works else '0', '1', '1' if R2 in works else '0'])
                self.assertIn(direct_said, out)
                self.assertIn('(learning relay)', out)
                self.assertFalse((self.d / 'force').exists(), 'the drill takes its force file away')

    def test_drill_lines_name_the_learning_pair_on_its_anchor_only(self):
        n = relaying(json.loads(json.dumps(NET)))
        n['members'].append(member('relay2', 5, endpoint='203.0.113.12', relay=True, domain='dc2'))
        n['allocations'] = [{'pair': sfnet.pair_key(LINK, 'pi'), 'relay': r, 'port': 44000 + i, 'caller': LINK, 'callee': 'pi', 'gen': 1, 'learn': True}
                            for i, r in enumerate(('relay1', 'relay2'))]
        hold = rp.learn_hold(2, 2, 3)
        self.assertEqual(sfnetwork.drill_lines(n, 'pi'), [f'learn {key(1)} 10.203.0.1 {hold} {LINK}', 'domain relay1 office', 'domain relay2 dc2'])
        self.assertEqual(sfnetwork.drill_lines(n, LINK), [], 'the link runs no drill, and is never the anchor')
        self.assertEqual(rp.learn_anchor(LINK, 'pi', LINK), 'pi')
        self.assertEqual(rp.learn_anchor('pi', LINK, LINK), 'pi')
        self.assertEqual(rp.learn_anchor('a', 'b', LINK), 'b')


class LinkUpgradesInPlace(unittest.TestCase):
    """The controller's link takes a new program put in place of its own file while it runs: the same process runs the new one, with
    the probe it carries. Without WireGuard here, the link only reports, which is all this needs to see which program runs."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for sub in ('want', 'state', 'keys', 'bin'):
            (self.d / sub).mkdir()
        self.said = open(self.d / 'said', 'w+')
        self.addCleanup(self.said.close)
        # a wg that is not there: the link reports and does nothing, every pass
        self.prog = self.d / 'storageforge-sfnet-link'
        self.put(sfcontroller.LINK)
        env = {**os.environ, 'SF_WG_WANT': str(self.d / 'want'), 'SF_WG_STATE': str(self.d / 'state'), 'SF_WG_DIR': str(self.d / 'keys'),
               'SF_WG_EVERY': '1', 'PATH': f'{self.d / "bin"}:/usr/bin:/bin'}
        self.p = subprocess.Popen(['bash', str(self.prog), 'run'], env=env, stdout=subprocess.DEVNULL, stderr=self.said)
        self.addCleanup(self.stop)

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()

    def put(self, text: str, mode: int = 0o755):
        part = self.d / 'link.part'
        part.write_text(text)
        part.chmod(mode)
        os.replace(part, self.prog)

    def version(self) -> str | None:
        try:
            lines = (self.d / 'state' / 'sf0.state').read_text().splitlines()
        except OSError:
            return None
        return next((x[2:] for x in lines if x.startswith('v\t')), None)

    def wait(self, want: str, within: float = 15) -> bool:
        until = time.monotonic() + within
        while time.monotonic() < until:
            if self.version() == want:
                return True
            time.sleep(0.2)
        return False

    def test_a_new_program_in_place_runs_in_the_same_process(self):
        self.assertTrue(self.wait(str(sfcontroller.LINK_VERSION)), 'the link reports its version')
        self.assertEqual(sfcontroller.LINK_VERSION, 5)
        self.put(sfcontroller.LINK.replace(f'VERSION={sfcontroller.LINK_VERSION}\n', 'VERSION=97\n', 1))
        self.assertTrue(self.wait('97'), 'the new program runs: ' + (self.version() or 'no report'))
        self.assertIsNone(self.p.poll(), 'in the same process, which is still running')

    def test_a_program_bash_cannot_read_or_others_can_write_is_left_alone(self):
        self.assertTrue(self.wait(str(sfcontroller.LINK_VERSION)))
        self.put(sfcontroller.LINK.replace(f'VERSION={sfcontroller.LINK_VERSION}\n', 'VERSION=98\n', 1) + '\nif then fi\n')
        self.refused(1, 'a program bash cannot read')
        self.put(sfcontroller.LINK.replace(f'VERSION={sfcontroller.LINK_VERSION}\n', 'VERSION=96\n', 1), mode=0o777)
        self.refused(2, 'one anybody may write')

    def refused(self, times: int, what: str, within: float = 60):
        """The link has looked at the new program and said it is not taken, and goes on as it was. How soon depends on the machine: it
        looks once a pass, and takes a program that stayed the same for two."""
        until = time.monotonic() + within
        while (self.d / 'said').read_text().count('it is not taken') < times:
            self.assertLess(time.monotonic(), until, f'{what}: the link said nothing of it')
            time.sleep(0.2)
        self.assertFalse(self.wait('98', 3) or self.version() == '96', f'{what} is not run')
        self.assertEqual(self.version(), str(sfcontroller.LINK_VERSION))


if __name__ == '__main__':
    unittest.main()
