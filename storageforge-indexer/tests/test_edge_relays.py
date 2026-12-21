"""Relay paths on the edge network, switching for real (edgepath.py, ringpath.AGENT; phase 3 of the ring, relay and lockdown design):
the probe's steering state machine in Python and in the bash text against the same vectors, then the bash program steering against
stand-ins for ping and wg (walk primary then backups, skip a relay whose own leg is dead, trial-return on the backoff, put the relay
back after a new set, let go when the paths withdraw it, observe only without signed paths); only the caller steers; the signed
paths and forwards files (refused unsigned, without the post-quantum half, forged, for another node; kept and stale past expiry);
a spoofed allocation in an unsigned file steering and forwarding nothing; a relay's DNAT, masquerade and forward chain, and a
caller's egress, as nft text and through nft -c; 9 sites behind one relay exit passing parse_config; the ring-policy plan staging
ports and the publish that signs them; and the Relays page."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import copy
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_edge import compile_nginx as cn, edgenet, edgepath, edgesites, keys, link, plans, publish, store
from storageforge_index import ringpath

import test_edge_mgmt
from test_edge_paths import EdgePaths, FakeProc, T0, peer, probe_state
from test_edge_sites import ALL

K1, K2, K3 = ('A' * 42 + 'E=', 'B' * 42 + 'E=', 'C' * 42 + 'E=')
IFACE = 'sfe-0123abcd'
DIRECT1 = '203.0.113.7:51820'
R2, R3 = '198.51.100.9:41000', '192.0.2.30:41000'


def site_cfg():
    """home's net.json, parsed: three exits with endpoints."""
    return {'version': 1, 'node': 'home', 'iface': IFACE, 'address': '10.99.0.5', 'prefix': 24, 'port': 51820, 'peers': [
        {'name': 'exit1', 'public_key': K1, 'allowed': ['10.99.0.2/32'], 'endpoint': DIRECT1, 'keepalive': 25, 'gen': 1, 'psk': {}},
        {'name': 'exit2', 'public_key': K2, 'allowed': ['10.99.0.3/32'], 'endpoint': '198.51.100.9:51900', 'keepalive': 25, 'gen': 1, 'psk': {}},
        {'name': 'exit3', 'public_key': K3, 'allowed': ['10.99.0.4/32'], 'endpoint': '192.0.2.30:51820', 'keepalive': 25, 'gen': 1, 'psk': {}}]}


def pair_entry(caller='home', callee='exit1', relays=(('exit2', R2), ('exit3', R3))):
    return {'pair': sorted([caller, callee]), 'caller': caller, 'callee': callee, 'mode': 'direct', 'direct': DIRECT1, 'underlay': 'icmp',
            'candidates': [{'relay': r, 'endpoint': ep, 'port': int(ep.rsplit(':', 1)[1]), 'gen': 1} for r, ep in relays]}


POLICY = {'probe_every': 2, 'misses': 3, 'up_after': 180, 'trial_backoff': [60, 120, 300, 900]}


def paths_payload(node='home', pairs=None, seq=1, made=T0, expires=T0 + edgepath.VALID):
    return {'format': 1, 'kind': 'paths', 'node': node, 'seq': seq, 'made': made, 'expires': expires,
            'pairs': [pair_entry()] if pairs is None else pairs, 'policy': POLICY}


def relay_payload(node='exit2', allocs=None, seq=1, made=T0, expires=T0 + edgepath.VALID):
    return {'format': 1, 'kind': 'relay-udp', 'node': node, 'seq': seq, 'made': made, 'expires': expires,
            'allocations': [{'port': 41000, 'to': DIRECT1, 'pair': ['exit1', 'home'], 'caller': 'home', 'callee': 'exit1', 'gen': 1}]
            if allocs is None else allocs}


class Keys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.key = keys.generate(Path(cls.tmp) / 'ctl.key')
        cls.other = keys.generate(Path(cls.tmp) / 'other.key')

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)


# ── the state machine: Python and bash held to the same vectors ──────
def agent_lib(bin_dir: Path) -> str:
    """The program's functions, without its last case: sourced by a test script, with the stand-ins first on its PATH."""
    return ringpath.AGENT.replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={bin_dir}:', 1).rsplit('case ${1:-run} in', 1)[0]


class SteerVectors(unittest.TestCase):
    def test_steer_meets_every_vector(self):
        for name, args, want in ringpath.STEER_VECTORS:
            md, vx, st, now, nt, bk, hu, alive, rr = args
            self.assertEqual(ringpath.steer(md, vx, st, now, nt, bk, hu, alive, bool(rr), ringpath.STEER_BACKOFF, ringpath.STEER_UP),
                             want, name)
        for name, (passed, now, bk), want in ringpath.TRIAL_VECTORS:
            self.assertEqual(ringpath.trial_after(bool(passed), now, bk, ringpath.STEER_BACKOFF, ringpath.STEER_UP), want, name)

    def test_bash_meets_every_vector(self):
        with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
            f.write(ringpath.AGENT)
        self.addCleanup(os.unlink, f.name)
        lines = [' '.join(str(x if x != '' else '-') for x in args) for _, args, _ in ringpath.STEER_VECTORS]
        lines += [f'trial {p} {n} {b}' for _, (p, n, b), _ in ringpath.TRIAL_VECTORS]
        got = subprocess.run(['bash', f.name, 'decide', ' '.join(map(str, ringpath.STEER_BACKOFF)), str(ringpath.STEER_UP)],
                             input='\n'.join(lines) + '\n', capture_output=True, text=True, timeout=60)
        self.assertEqual(got.returncode, 0, got.stderr)
        out = got.stdout.splitlines()
        want = [' '.join(map(str, w)) for _, _, w in ringpath.STEER_VECTORS] + [' '.join(map(str, w)) for _, _, w in ringpath.TRIAL_VECTORS]
        names = [n for n, _, _ in ringpath.STEER_VECTORS] + [n for n, _, _ in ringpath.TRIAL_VECTORS]
        for name, g, w in zip(names, out, want):
            self.assertEqual(g, w, name)
        self.assertEqual(len(out), len(want))


# The stand-ins. ping answers an address listed in $FAKE/answers; an in-tunnel address listed as ADDR@ENDPOINT answers only while
# its peer's endpoint is that one (the direct path, or a relay). wg keeps each peer's endpoint in $FAKE/ep.<n> and logs every set.
STANDINS = {
    'ping': r'''#!/bin/bash
addr=${@: -1}
grep -qxF "$addr" "$FAKE/answers" 2>/dev/null && { echo "64 bytes from $addr: icmp_seq=1 ttl=64 time=3.2 ms"; exit 0; }
while read -r k a n; do
  if [[ $a == "$addr" ]]; then ep=$(cat "$FAKE/ep.$n" 2>/dev/null); grep -qxF "$addr@$ep" "$FAKE/answers" 2>/dev/null && { echo "64 bytes from $addr: time=9.1 ms"; exit 0; }; fi
done <"$FAKE/peers"
exit 1
''',
    'wg': r'''#!/bin/bash
if [[ $1 == show ]]; then
  # the probe reads latest-handshakes, transfer and endpoints one by one; the full listing (dump) is kept for anything else
  [[ ${3:-dump} == dump ]] && printf 'priv\tpub\t51820\toff\n'
  while read -r k a n; do
    ep=$(cat "$FAKE/ep.$n" 2>/dev/null || echo '(none)'); hs=$(cat "$FAKE/hs.$n" 2>/dev/null || echo 0); rx=$(cat "$FAKE/rx.$n" 2>/dev/null || echo 100)
    case ${3:-dump} in
      latest-handshakes) printf '%s\t%s\n' "$k" "$hs" ;;
      transfer) printf '%s\t%s\t0\n' "$k" "$rx" ;;
      endpoints) printf '%s\t%s\n' "$k" "$ep" ;;
      *) printf '%s\t(hidden)\t%s\t%s/32\t%s\t%s\t0\toff\n' "$k" "$ep" "$a" "$hs" "$rx" ;;
    esac
  done <"$FAKE/peers"
  exit 0
fi
if [[ $1 == set && $3 == peer && $5 == endpoint && $# == 6 ]]; then
  echo "set $4 $6" >>"$FAKE/log"
  while read -r k a n; do [[ $k == "$4" ]] && echo "$6" >"$FAKE/ep.$n"; done <"$FAKE/peers"
  exit 0
fi
echo "unexpected: wg $*" >>"$FAKE/log"
exit 1
''',
}


class AgentSteers(unittest.TestCase):
    """The bash program, one process for many rounds, its clock set per round (PATH_NOW), against the stand-ins."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.fake = self.d / 'bin', self.d / 'fake'
        self.bin.mkdir()
        self.fake.mkdir()
        for name, text in STANDINS.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        (self.d / 'lib.sh').write_text(agent_lib(self.bin))
        (self.fake / 'peers').write_text(f'{K1} 10.99.0.2 1\n{K2} 10.99.0.3 2\n{K3} 10.99.0.4 3\n')
        for n, ep in ((1, DIRECT1), (2, '198.51.100.9:51900'), (3, '192.0.2.30:51820')):
            (self.fake / f'ep.{n}').write_text(ep + '\n')
        self.answers('10.99.0.2@' + DIRECT1, '10.99.0.3', '10.99.0.4', '10.99.0.2@' + R2, '10.99.0.2@' + R3)
        self.conf(paths_payload())

    def answers(self, *lines):
        (self.fake / 'answers').write_text(''.join(f'{x}\n' for x in lines))

    def conf(self, paths):
        text = edgepath.conf_for(edgenet.parse_config(json.dumps(site_cfg()), 'home'), 'home', 'site', self.d / 'state.json', paths)
        (self.d / 'path.conf').write_text(text)
        return text

    def run_rounds(self, script: str) -> list[str]:
        """Runs the script in one bash process: `r T` is one round at time T, and prints 'T mode via state' for exit1."""
        head = (f'source {self.d}/lib.sh\nWORK=$(mktemp -d)\nCONF={self.d}/path.conf\n'
                'r() { PATH_NOW=$1; load_conf || exit 1; round; printf "%s %s %s %s\\n" "$1" "${MD[exit1]:-direct}" "${VI[exit1]:--}" "${ST[exit1]}"; }\n')
        p = subprocess.run(['bash', '-c', head + script + '\nrm -rf "$WORK"\n'], capture_output=True, text=True, timeout=120,
                           env={**os.environ, 'FAKE': str(self.fake)})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.stderr = p.stderr
        return p.stdout.splitlines()

    def log(self):
        try:
            return (self.fake / 'log').read_text().splitlines()
        except OSError:
            return []

    def state(self):
        return ringpath.parse_state((self.d / 'state.json').read_text())

    def down_direct(self):
        self.answers('10.99.0.3', '10.99.0.4', '10.99.0.2@' + R2, '10.99.0.2@' + R3)

    def test_down_the_caller_points_the_peer_at_its_primary_and_nothing_else_changes(self):
        self.down_direct()
        got = self.run_rounds('r 1000; r 1002; r 1004; r 1006')
        self.assertEqual(got, ['1000 direct - unknown', '1002 direct - unknown', '1004 relay exit2 unknown', '1006 relay exit2 up'],
                         'down at the third miss (about 6 s), then up through the relay at the next probe')
        self.assertEqual(self.log(), [f'set {K1} {R2}'], 'one endpoint set, for that one peer: no allowed addresses, no route, no rule')
        st = self.state()
        self.assertEqual((st['mode'], st['peers']['exit1']['mode'], st['peers']['exit1']['via']), ('steer', 'relay', 'exit2'))
        self.assertEqual([(s['from'], s['to'], s['cause'], s['at']) for s in st['peers']['exit1']['switches']],
                         [('direct', 'relay:exit2', 'down', 1004)])
        self.assertEqual({k: v['mode'] for k, v in st['peers'].items()}, {'exit1': 'relay', 'exit2': 'direct', 'exit3': 'direct'})
        m = ringpath.matrix({'home': st}, 1006)
        self.assertEqual((m[ringpath.pair_key('home', 'exit1')]['state'], m[ringpath.pair_key('home', 'exit1')]['via']), ('down', 'exit2'),
                         'the controller reads a relayed pair as down direct')

    def test_its_relay_going_down_it_walks_to_the_backup_then_direct_again(self):
        self.down_direct()
        script = 'r 1000; r 1002; r 1004; r 1006\n'
        script += f'echo -e "10.99.0.3\\n10.99.0.4\\n10.99.0.2@{R3}" >"$FAKE/answers"\n'
        script += 'r 1008; r 1010; r 1012; r 1014\n'
        script += 'echo -e "10.99.0.3\\n10.99.0.4" >"$FAKE/answers"\n'
        script += 'r 1016; r 1018; r 1020\n'
        got = self.run_rounds(script)
        self.assertEqual(got[6:8], ['1012 relay exit3 unknown', '1014 relay exit3 up'])
        self.assertEqual(got[-1], '1020 direct - unknown', 'no relay left: direct again, and the walk starts over when it is down')
        self.assertEqual(self.log(), [f'set {K1} {R2}', f'set {K1} {R3}', f'set {K1} {DIRECT1}'])
        self.assertEqual([s['cause'] for s in self.state()['peers']['exit1']['switches']], ['exhausted', 'relay-down', 'down'])

    def test_a_relay_whose_own_leg_is_dead_is_skipped(self):
        # exit2 itself stops answering in the same rounds: its leg is down when the pair is, so the backup is taken at once
        self.answers('10.99.0.4', '10.99.0.2@' + R2, '10.99.0.2@' + R3)
        self.run_rounds('r 1000; r 1002; r 1004')
        self.assertEqual(self.log(), [f'set {K1} {R3}'])
        # a handshake older than LEGDEAD makes it dead too, though its pings were never judged
        shutil.rmtree(self.fake / 'log', ignore_errors=True)
        (self.fake / 'log').unlink(missing_ok=True)
        (self.fake / 'ep.1').write_text(DIRECT1 + '\n')
        self.down_direct()
        (self.fake / 'hs.2').write_text('100\n')
        self.run_rounds('r 1000; r 1002; r 1004')
        self.assertEqual(self.log(), [f'set {K1} {R3}'])

    def test_trial_return_on_the_backoff_after_the_underlay_ping(self):
        self.down_direct()
        with_under = f'echo -e "203.0.113.7\\n10.99.0.3\\n10.99.0.4\\n10.99.0.2@{R2}" >"$FAKE/answers"\n'
        no_under = f'echo -e "10.99.0.3\\n10.99.0.4\\n10.99.0.2@{R2}" >"$FAKE/answers"\n'
        # due at 1064: the exit's own address answers outside the tunnel, the tunnel does not: the relay back, 2 min to the next
        script = 'r 1000; r 1002; r 1004\n' + with_under + 'r 1064; echo "NT ${NT[exit1]} BK ${BK[exit1]}"\n'
        # due at 1184: the address that answered before does not now: no trial and no stall; the next one 5 min on
        script += no_under + 'r 1184; echo "NT ${NT[exit1]} BK ${BK[exit1]}"\n'
        # due at 1484: the address answers, and so does the tunnel at the direct endpoint: the trial passes
        script += f'echo -e "203.0.113.7\\n10.99.0.2@{DIRECT1}\\n10.99.0.3\\n10.99.0.4" >"$FAKE/answers"\n'
        script += 'r 1484; echo "HU ${HU[exit1]}"; r 1486\n'
        got = self.run_rounds(script)
        self.assertIn('NT 1184 BK 1', got)
        self.assertIn('1184 relay exit2 up', got)
        self.assertIn('NT 1484 BK 2', got)
        self.assertIn('1484 direct - up', got)
        self.assertIn('HU 1664', got, 'held for up_after')
        self.assertEqual(got[-1], '1486 direct - up')
        self.assertEqual(self.log(), [f'set {K1} {R2}', f'set {K1} {DIRECT1}', f'set {K1} {R2}', f'set {K1} {DIRECT1}'],
                         'nothing set at the skipped trial')
        self.assertEqual([s['cause'] for s in self.state()['peers']['exit1']['switches']], ['trial', 'down'])

    def test_an_address_that_never_answered_a_ping_is_tried_anyway(self):
        """ICMP filtered on the way, or the callee over its echo limit: the ping says nothing, and the pair is not kept relayed by it."""
        self.down_direct()
        never = f'echo -e "10.99.0.2@{DIRECT1}\\n10.99.0.3\\n10.99.0.4" >"$FAKE/answers"\n'
        got = self.run_rounds('r 1000; r 1002; r 1004\n' + never + 'r 1064; r 1066')
        self.assertIn('1064 direct - up', got)
        self.assertEqual(self.log(), [f'set {K1} {R2}', f'set {K1} {DIRECT1}'])

    def test_at_the_last_step_of_the_backoff_it_tries_whatever_the_ping_says(self):
        self.down_direct()
        with_under = f'echo -e "203.0.113.7\\n10.99.0.3\\n10.99.0.4\\n10.99.0.2@{R2}" >"$FAKE/answers"\n'
        no_under = f'echo -e "10.99.0.3\\n10.99.0.4\\n10.99.0.2@{R2}" >"$FAKE/answers"\n'
        back = f'echo -e "10.99.0.2@{DIRECT1}\\n10.99.0.3\\n10.99.0.4" >"$FAKE/answers"\n'
        # it answered once (1064), then not: skipped at 1184 (step 1 -> 2) and 1484 (2 -> 3); at step 3 it is tried anyway
        got = self.run_rounds('r 1000; r 1002; r 1004\n' + with_under + 'r 1064\n' + no_under + 'r 1184; r 1484; echo "BK ${BK[exit1]} NT ${NT[exit1]}"\n'
                              + back + 'r 2384')
        self.assertIn('BK 3 NT 2384', got)
        self.assertEqual(got[-1], '2384 direct - up')

    def test_a_callee_that_is_off_costs_a_few_switches_not_one_every_few_seconds(self):
        """exit1 powered off, both relays healthy: through each relay in turn, then direct, resting there on the backoff."""
        self.answers('10.99.0.3', '10.99.0.4')
        got = self.run_rounds('for ((t = 1000; t < 1600; t += 2)); do r $t >/dev/null; done; echo "BK ${BK[exit1]} NT ${NT[exit1]}"')
        sets = self.log()
        self.assertLessEqual(len(sets), 12, f'{len(sets)} endpoint changes in 10 minutes: {sets}')
        self.assertEqual(sets[:3], [f'set {K1} {R2}', f'set {K1} {R3}', f'set {K1} {DIRECT1}'], 'each relay once, then direct')
        self.assertRegex(got[-1], r'^BK [23] ', 'the rest grows with the backoff')

    def test_a_trial_that_fails_puts_the_relay_back_and_waits_longer(self):
        self.down_direct()
        with_under = f'echo -e "203.0.113.7\\n10.99.0.3\\n10.99.0.4\\n10.99.0.2@{R2}" >"$FAKE/answers"\n'
        got = self.run_rounds('r 1000; r 1002; r 1004\n' + with_under + 'r 1064; echo "NT ${NT[exit1]} BK ${BK[exit1]}"; r 1066')
        self.assertEqual(self.log(), [f'set {K1} {R2}', f'set {K1} {DIRECT1}', f'set {K1} {R2}'],
                         'pointed at the direct endpoint for three probes, then back at the relay')
        self.assertIn('NT 1184 BK 1', got)
        self.assertEqual(got[-1], '1066 relay exit2 up')

    def test_a_new_set_puts_the_direct_endpoint_back_and_the_probe_puts_the_relay_back(self):
        self.down_direct()
        got = self.run_rounds(f'r 1000; r 1002; r 1004; echo {DIRECT1} >"$FAKE/ep.1"; r 1006; r 1008')
        self.assertEqual(self.log(), [f'set {K1} {R2}', f'set {K1} {R2}'])
        self.assertEqual(got[-1], '1008 relay exit2 up')

    def test_paths_that_no_longer_name_the_pair_put_it_back_direct(self):
        self.down_direct()
        observe = self.conf(None)
        self.conf(paths_payload())
        script = f'r 1000; r 1002; r 1004; cat >{self.d}/path.conf <<\'EOF\'\n{observe}EOF\nr 1006'
        got = self.run_rounds(script)
        self.assertEqual(got[-1], '1006 direct - unknown')
        self.assertEqual(self.log(), [f'set {K1} {R2}', f'set {K1} {DIRECT1}'])
        self.assertEqual(self.state()['peers']['exit1']['switches'][0]['cause'], 'withdrawn')

    def test_without_signed_paths_it_observes_and_sets_nothing(self):
        conf = self.conf(None)
        self.assertIn('mode observe', conf.splitlines())
        self.down_direct()
        got = self.run_rounds('r 1000; r 1002; r 1004; r 1006')
        self.assertEqual(got[-1], '1006 direct - down')
        self.assertEqual(self.log(), [])
        self.assertEqual(self.state()['mode'], 'observe')


class OnlyTheCaller(unittest.TestCase):
    def test_only_the_caller_gets_path_lines(self):
        cfg = edgenet.parse_config(json.dumps(site_cfg()), 'home')
        conf = edgepath.conf_for(cfg, 'home', 'site', Path('/run/x/path.json'), paths_payload())
        self.assertEqual([line for line in conf.splitlines() if line.split(' ')[0] in ('mode', 'path', 'via')],
                         ['mode steer', f'path {K1} {DIRECT1} icmp', f'via {K1} {R2} exit2', f'via {K1} {R3} exit3'])
        # the same pair, the file naming exit1 the caller: home is the callee and steers nothing
        callee = edgepath.conf_for(cfg, 'home', 'site', Path('/run/x/path.json'), paths_payload(pairs=[pair_entry(caller='exit1', callee='home')]))
        self.assertIn('mode observe', callee.splitlines())
        self.assertFalse([line for line in callee.splitlines() if line.startswith(('path ', 'via '))])
        # exit1's own view of the pair: it is the callee
        ex_cfg = {'version': 1, 'node': 'exit1', 'iface': IFACE, 'address': '10.99.0.2', 'prefix': 24, 'port': 51820, 'peers': [
            {'name': 'home', 'public_key': 'H' * 42 + 'E=', 'allowed': ['10.99.0.5/32'], 'endpoint': None, 'keepalive': None, 'gen': 1, 'psk': {}}]}
        ex = edgepath.conf_for(edgenet.parse_config(json.dumps(ex_cfg), 'exit1'), 'exit1', 'exit', Path('/run/x/p.json'), paths_payload('exit1'))
        self.assertIn('mode observe', ex.splitlines())

    def test_the_direct_endpoint_is_the_nodes_own_and_a_relay_never_one_of_the_pair(self):
        cfg = edgenet.parse_config(json.dumps(site_cfg()), 'home')
        e = pair_entry()
        e['direct'] = '192.0.2.99:1'
        conf = edgepath.conf_for(cfg, 'home', 'site', Path('/run/x/p.json'), paths_payload(pairs=[e]))
        self.assertIn(f'path {K1} {DIRECT1} icmp', conf.splitlines(), 'net.json\'s endpoint, not one the file names')

    def test_the_controller_designates_the_site_as_the_caller_even_with_a_relay_endpoint(self):
        site = {'name': 'home', 'kind': 'site', 'endpoint': '203.0.113.50:51820', 'nat': False, 'dials': True}
        ex = {'name': 'aexit', 'kind': 'exit', 'endpoint': '203.0.113.7:51820', 'nat': False}
        self.assertEqual(ringpath.caller_of(site, ex), 'home')
        self.assertTrue(ringpath.callable_(site), 'its endpoint still lets it relay')


# ── the signed files ────────────────────────────────────────────────
class SignedFiles(Keys):
    def test_a_signed_file_is_taken_and_anything_else_is_not(self):
        good = edgepath.sign_doc(self.key, paths_payload())
        got = edgepath.verify_doc(good, self.key.public, 'home', 'paths', T0 + 10)
        self.assertEqual((got['seq'], got['stale'], got['pairs'][0]['callee']), (1, False, 'exit1'))
        doc = json.loads(good)
        cases = {
            'unsigned': json.dumps({'payload': doc['payload']}),
            'no signature at all, the payload alone': json.dumps(doc['payload']),
            'the classical half only': json.dumps({**doc, 'signature': {'ed25519': doc['signature']['ed25519']}}),
            'the post-quantum half emptied': json.dumps({**doc, 'signature': {**doc['signature'], 'mldsa87': ''}}),
            'another key': edgepath.sign_doc(self.other, paths_payload()),
            'changed after signing': json.dumps({**doc, 'payload': {**doc['payload'], 'pairs': [pair_entry(relays=(('evil', '192.0.2.66:41000'),))]}}),
            'another node\'s': edgepath.sign_doc(self.key, paths_payload('exit2')),
            'not JSON': '{',
        }
        for why, text in cases.items():
            with self.assertRaises(edgepath.PathsError, msg=why):
                edgepath.verify_doc(text, self.key.public, 'home', 'paths', T0)
        with self.assertRaises(edgepath.PathsError):
            edgepath.verify_doc(edgepath.sign_doc(self.key, relay_payload('home')), self.key.public, 'home', 'paths', T0)
        with self.assertRaises(edgepath.PathsError, msg='no key pinned: nothing can be checked'):
            edgepath.verify_doc(good, None, 'home', 'paths', T0)

    def test_values_out_of_shape_are_refused_even_signed(self):
        bad = [
            paths_payload(pairs=[pair_entry(relays=(('exit2', '198.51.100.9:44000'),))]),     # the storage network's range
            paths_payload(pairs=[pair_entry(relays=(('exit1', '198.51.100.9:41000'),))]),     # a relay that is an end of the pair
            paths_payload(pairs=[{**pair_entry(), 'pair': ['exit1', 'exit2']}]),              # a pair home is no end of
            paths_payload(expires=T0 - 1),                                                     # expires before it was made
        ]
        for p in bad:
            with self.assertRaises(edgepath.PathsError, msg=json.dumps(p)[:200]):
                edgepath.verify_doc(edgepath.sign_doc(self.key, p), self.key.public, 'home', 'paths', T0)
        for allocs in ([{**relay_payload()['allocations'][0], 'to': '203.0.113.7:41005'}],          # a target that is a relay port: a chain
                       [{**relay_payload()['allocations'][0], 'pair': ['exit2', 'home']}],         # a relay that is an end of the pair
                       relay_payload()['allocations'] * 2,                                          # one port twice
                       [{**relay_payload()['allocations'][0], 'port': 52000}]):                     # outside 41000-41999
            with self.assertRaises(edgepath.PathsError, msg=json.dumps(allocs)[:200]):
                edgepath.verify_doc(edgepath.sign_doc(self.key, relay_payload(allocs=allocs)), self.key.public, 'exit2', 'relay-udp', T0)

    def test_past_its_expiry_it_is_kept_and_said_stale_not_torn_down(self):
        text = edgepath.sign_doc(self.key, paths_payload())
        got = edgepath.verify_doc(text, self.key.public, 'home', 'paths', T0 + edgepath.VALID + 1)
        self.assertTrue(got['stale'])
        self.assertEqual(len(got['pairs']), 1)
        conf = edgepath.conf_for(edgenet.parse_config(json.dumps(site_cfg()), 'home'), 'home', 'site', Path('/run/x/p.json'), got)
        self.assertIn('mode steer', conf.splitlines(), 'a stale file still steers')

    def set_folder(self, paths_text=None):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        (folder / 'sfedge').mkdir()
        (folder / edgenet.NET_FILE).write_text(json.dumps(site_cfg()))
        if paths_text is not None:
            (folder / edgepath.PATHS_FILE).write_text(paths_text)
        return folder

    def test_the_agent_steers_only_by_a_file_that_verifies_and_keeps_the_last_one(self):
        run = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, run)
        good = edgepath.sign_doc(self.key, paths_payload())
        folder = self.set_folder(good)
        started = []
        agent = edgepath.Agent(run, popen=lambda argv, **kw: started.append(FakeProc(argv, **kw)) or started[-1])
        self.assertEqual(agent.sync(folder, 'home', 'site', self.key.public, T0), 'steering 1 of 3 peers')
        conf = (run / edgepath.CONF).read_text()
        st = edgepath.read_file_status(run)
        self.assertEqual((st['seq'], st['stale'], st['error'], st['steers']), (1, False, None, 1))
        # a file that does not verify (here: one claiming a relay of its own, unsigned): the last good one stays in use
        doc = json.loads(good)
        spoof = json.dumps({'payload': {**doc['payload'], 'pairs': [pair_entry(relays=(('exit3', '192.0.2.66:41000'),))]}})
        (folder / edgepath.PATHS_FILE).write_text(spoof)
        agent.sync(folder, 'home', 'site', self.key.public, T0 + 5)
        self.assertEqual((run / edgepath.CONF).read_text(), conf)
        self.assertNotIn('192.0.2.66', (run / edgepath.CONF).read_text())
        self.assertIn('not signed', edgepath.read_file_status(run)['error'])
        # past the expiry: still the same file, said stale
        (folder / edgepath.PATHS_FILE).write_text(good)
        agent.sync(folder, 'home', 'site', self.key.public, T0 + edgepath.VALID + 60)
        self.assertTrue(edgepath.read_file_status(run)['stale'])
        self.assertIn('mode steer', (run / edgepath.CONF).read_text().splitlines())
        # a probe that never had a good one: the spoofed file steers nothing
        fresh = edgepath.Agent(Path(tempfile.mkdtemp()), popen=lambda argv, **kw: FakeProc(argv, **kw))
        self.addCleanup(shutil.rmtree, fresh.run)
        (folder / edgepath.PATHS_FILE).write_text(spoof)
        self.assertEqual(fresh.sync(folder, 'home', 'site', self.key.public, T0), 'observing 3 peers')
        self.assertNotIn('192.0.2.66', (fresh.run / edgepath.CONF).read_text())

    def node_state(self, name):
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state)
        keys.write_private(state / 'node.json', json.dumps({'name': name, 'controller_public': self.key.public}).encode())
        return state

    def test_a_spoofed_allocation_in_an_unsigned_file_forwards_nothing_on_an_exit(self):
        from storageforge_edge import exit as edgeexit
        state = self.node_state('exit2')
        os.environ['STORAGEFORGE_EDGE_RELAY_PORTS'] = '16'
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_RELAY_PORTS', None)
        good = edgepath.sign_doc(self.key, relay_payload())
        forwards, why = edgeexit.relay_udp({'relay-udp.json': good}, state)
        self.assertEqual(([x['port'] for x in forwards], why), ([41000], None))
        spoof = json.dumps({'payload': relay_payload(allocs=[{'port': 41001, 'to': '192.0.2.66:22', 'pair': ['exit1', 'home'], 'caller': 'home',
                                                               'callee': 'exit1', 'gen': 1}])})
        forwards, why = edgeexit.relay_udp({'relay-udp.json': spoof}, state)
        self.assertEqual(forwards, [])
        self.assertIn('not signed', why)
        forwards, why = edgeexit.relay_udp({'relay-udp.json': edgepath.sign_doc(self.other, relay_payload())}, state)
        self.assertEqual(forwards, [], 'signed, but not by the pinned controller')
        old = edgepath.sign_doc(self.key, relay_payload(made=0, expires=1))
        forwards, why = edgeexit.relay_udp({'relay-udp.json': old}, state)
        self.assertEqual(len(forwards), 1, 'past its expiry it still forwards')
        self.assertIn('stale', why)

    def test_a_spoofed_file_on_a_site_opens_nothing(self):
        from storageforge_edge import site as edgesite
        state = self.node_state('home')
        os.environ['STORAGEFORGE_EDGE_SITE_RUN'] = tempfile.mkdtemp()
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_SITE_RUN', None)
        folder = self.set_folder(json.dumps({'payload': paths_payload(pairs=[pair_entry(relays=(('exit2', '192.0.2.66:41000'),))])}))
        paths, relay = edgesite.ring_of(folder, state, 'home')
        self.assertEqual((paths, relay), (None, []))
        (folder / edgepath.PATHS_FILE).write_text(edgepath.sign_doc(self.key, paths_payload()))
        paths, _ = edgesite.ring_of(folder, state, 'home')
        self.assertEqual(paths['pairs'][0]['callee'], 'exit1')


# ── the firewalls ───────────────────────────────────────────────────
ALLOC = {'port': 41000, 'to': DIRECT1, 'pair': ['exit1', 'home'], 'caller': 'home', 'callee': 'exit1', 'gen': 2}


class RelayFirewall(unittest.TestCase):
    IFACE = test_edge_mgmt.Firewalls.IFACE

    def exit_rules(self, relay=None):
        fw = {'iface': self.IFACE, 'wg_port': 53311, 'gate': None, 'stream': [], 'targets': [], 'banned': [], 'clients': None,
              'controller': [], 'relay_udp': relay}
        return cn.nft_ruleset(fw)

    def test_the_relay_nat_and_forward_text(self):
        r = edgepath.relay_nft([ALLOC], self.IFACE)
        what = 'relay 41000: exit1 and home, generation 2'
        self.assertIn(f'\t\tiifname != "{self.IFACE}" meta nfproto ipv4 udp dport 41000 counter dnat ip to 203.0.113.7:51820 comment "{what}"',
                      r['chains'])
        self.assertIn(f'\t\tct status dnat ct original proto-dst 41000 ip daddr 203.0.113.7 udp dport 51820 counter masquerade comment "{what}"',
                      r['chains'])
        self.assertEqual(r['forward'], [
            '\t\tct status dnat ct original proto-dst 41000 ct direction original ip daddr 203.0.113.7 udp dport 51820 update @relay_rate4 '
            f'{{ ip saddr limit rate over {edgepath.RELAY_RATE} burst {edgepath.RELAY_BURST} packets }} counter name "relay_dropped" drop '
            f'comment "{what}: over the rate"',
            '\t\tct status dnat ct original proto-dst 41000 ct direction original ip daddr 203.0.113.7 udp dport 51820 limit rate over '
            f'{edgepath.RELAY_TOTAL} burst {edgepath.RELAY_TOTAL_BURST} packets counter name "relay_dropped" drop comment "{what}: over the rate of all sources"',
            f'\t\tct status dnat ct original proto-dst 41000 ct direction original ip daddr 203.0.113.7 udp dport 51820 counter accept comment "{what}"',
            f'\t\tct status dnat ct original proto-dst 41000 ct direction reply ip saddr 203.0.113.7 udp sport 51820 counter accept comment "{what}: its replies"'])
        self.assertIn('type nat hook prerouting priority dstnat; policy accept;', '\n'.join(r['chains']))
        self.assertIn('type nat hook postrouting priority srcnat; policy accept;', '\n'.join(r['chains']))
        v6 = edgepath.relay_nft([{**ALLOC, 'to': '[2001:db8::7]:51820'}], self.IFACE)
        self.assertIn('dnat ip6 to [2001:db8::7]:51820', '\n'.join(v6['chains']))
        self.assertEqual(edgepath.relay_nft([], self.IFACE), {'decl': [], 'chains': [], 'forward': []})

    def test_the_exits_forward_chain_passes_only_the_allocated_flow(self):
        plain, relayed = self.exit_rules(), self.exit_rules([ALLOC])
        self.assertNotIn('relay_dnat', plain)
        self.assertNotIn('masquerade', plain)
        fwd = relayed.split('\tchain forward {', 1)[1].split('\n\t}', 1)[0].splitlines()
        accepts = [line for line in fwd if line.rstrip().endswith('"') and ' accept ' in line]
        self.assertTrue(accepts and all('ct status dnat ct original proto-dst 41000' in a for a in accepts), accepts)
        self.assertTrue(fwd[-1].strip().startswith('counter name "dropped_forward" drop'), 'everything else still dropped')
        self.assertIn('policy drop;', fwd[1])
        self.assertLess(relayed.index('chain relay_dnat'), relayed.index('chain forward'))

    def site_rules(self, paths=None, relay=None):
        t = {'site': 'home', 'iface': self.IFACE, 'address': '10.77.0.9', 'listen': 53311, 'off': False,
             'exits': {'exit1': {'address': '10.77.0.2', 'endpoint': ('203.0.113.7', 53311)}}, 'forwards': []}
        return edgesites.nft_ruleset(t, [], ['192.0.2.53'], ('10.77.0.1', 8470), (), None, paths, relay)

    def test_a_caller_may_send_to_its_relays_ports_and_ping_the_direct_address(self):
        plain = self.site_rules()
        self.assertNotIn('41000-41999', plain)
        rules = self.site_rules(paths_payload())
        self.assertIn('\t\tip daddr { 192.0.2.30, 198.51.100.9 } udp sport 53311 udp dport 41000-41999 counter accept '
                      'comment "WireGuard through a relay of the signed paths"', rules)
        self.assertIn('\t\tip daddr { 203.0.113.7 } icmp type echo-request counter accept', rules)
        out = rules.split('\tchain output {', 1)[1].split('\n\t}', 1)[0]
        self.assertIn('41000-41999', out, 'in the output chain')
        # a pair the file names another node the caller of opens nothing here
        other = self.site_rules(paths_payload(pairs=[pair_entry(caller='exit1', callee='home')]))
        self.assertNotIn('41000-41999', other)
        link_s = {'node': 'controller', 'iface': self.IFACE, 'address': '10.77.0.1', 'port': 53311, 'peers': [('exit1', '203.0.113.7', 53311)],
                  'api': ('10.77.0.1', 8470), 'paths': paths_payload('controller', pairs=[pair_entry(caller='controller', callee='exit1')])}
        self.assertIn('udp sport 53311 udp dport 41000-41999', link.nft_ruleset(link_s, ('172.18.0.2', 8471), ['192.0.2.53']))

    def test_a_site_given_relay_forwards_like_an_exit(self):
        rules = self.site_rules(relay=[{**ALLOC, 'pair': ['exit1', 'exit2'], 'caller': 'exit1', 'callee': 'exit2'}])
        self.assertIn('chain relay_dnat', rules)
        fwd = rules.split('\tchain forward {', 1)[1].split('\n\t}', 1)[0]
        self.assertIn('ct status dnat ct original proto-dst 41000', fwd)

    @unittest.skipUnless(test_edge_mgmt._unshare_ok(), 'needs unshare and nft (a user namespace)')
    def test_nft_takes_every_ruleset(self):
        for name, text in (('exit', self.exit_rules([ALLOC, {**ALLOC, 'port': 41001, 'to': '[2001:db8::7]:51820'}])),
                           ('site', self.site_rules(paths_payload(), [ALLOC])),
                           ('exit, no relay', self.exit_rules())):
            got = subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', '-'], input=text, capture_output=True, text=True, timeout=60)
            self.assertEqual(got.returncode, 0, f'{name}: {got.stderr}')


class RelayFirewallLimits(RelayFirewall):
    CLIENTS = {'iface': 'sfc-0123abcd', 'address': '10.88.0.1', 'range': '10.88.0.0/24', 'port': 51821, 'tcp': [], 'udp': []}

    def exit_rules(self, relay=None, clients=None, workers=None):
        fw = {'iface': self.IFACE, 'wg_port': 53311, 'gate': None, 'stream': [], 'targets': [], 'banned': ['198.51.100.66'],
              'clients': clients, 'controller': [], 'relay_udp': relay, 'workers': workers}
        return cn.nft_ruleset(fw)

    def test_remote_devices_and_the_worker_never_reach_the_relay_ports_and_bans_hold(self):
        rules = self.exit_rules([ALLOC], self.CLIENTS, {'worker': '10.255.255.251', 'exit': '10.255.255.250'})
        dnat = [line for line in rules.splitlines() if ' dnat ' in line and 'dport 41000' in line]
        self.assertEqual(len(dnat), 1)
        self.assertIn(f'iifname != {{ "{self.IFACE}", "sfc-0123abcd" }} ip saddr != 10.255.255.251 meta nfproto ipv4 udp dport 41000', dnat[0])
        fwd = rules.split('\tchain forward {', 1)[1].split('\n\t}', 1)[0].splitlines()
        bans = [i for i, line in enumerate(fwd) if 'relayed: a banned source' in line]
        first_accept = next(i for i, line in enumerate(fwd) if 'proto-dst 41000' in line and ' accept ' in line)
        self.assertEqual(len(bans), 4, 'the operator\'s and CrowdSec\'s, both families')
        self.assertLess(max(bans), first_accept, 'a banned source is dropped before the relay accepts it')
        self.assertTrue(any('saddr @crowdsec_v4' in fwd[i] for i in bans))
        # without devices, still never from the worker container
        self.assertIn('ip saddr != 10.255.255.251 meta nfproto ipv4 udp dport 41000', self.exit_rules([ALLOC]))

    def test_one_allocation_is_held_to_a_total_rate_when_the_per_source_set_is_full(self):
        fwd = edgepath.relay_nft([ALLOC], self.IFACE)['forward']
        per_source = next(i for i, line in enumerate(fwd) if 'update @relay_rate4' in line)
        total = next(i for i, line in enumerate(fwd) if f'limit rate over {edgepath.RELAY_TOTAL}' in line)
        accept = next(i for i, line in enumerate(fwd) if line.rstrip().endswith(f'counter accept comment "relay 41000: exit1 and home, generation 2"'))
        self.assertLess(per_source, total)
        self.assertLess(total, accept, 'what passes the full set unmetered meets the total limit before the accept')

    def test_echo_on_the_public_side_is_limited_per_source(self):
        rules = self.exit_rules()
        self.assertIn(f'icmp type echo-request update @{edgepath.PUB_ECHO_SET} {{ ip saddr limit rate {edgepath.ECHO_RATE} }} counter accept', rules)
        self.assertNotIn('icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 10/second', rules)
        self.assertIn(f'set {edgepath.PUB_ECHO_SET} {{', rules)

    def test_the_caller_pings_and_lets_out_the_same_direct_address(self):
        """The link reaches an exit at its controller-side endpoint (net.json), which may not be the signed public one."""
        paths = paths_payload('controller', pairs=[pair_entry(caller='controller', callee='exit1')])
        signed_only = edgepath.egress_lines(paths, 53311, 'controller')
        self.assertTrue(any('203.0.113.7' in line and 'echo-request' in line for line in signed_only))
        own = edgepath.egress_lines(paths, 53311, 'controller', {'exit1': '10.20.0.7'})
        echo = [line for line in own if 'echo-request' in line]
        self.assertEqual(len(echo), 1)
        self.assertIn('ip daddr { 10.20.0.7 }', echo[0])
        link_s = {'node': 'controller', 'iface': self.IFACE, 'address': '10.77.0.1', 'port': 53311, 'peers': [('exit1', '10.20.0.7', 53311)],
                  'api': ('10.77.0.1', 8470), 'paths': paths}
        rules = link.nft_ruleset(link_s, ('172.18.0.2', 8471), ['192.0.2.53'])
        self.assertIn('ip daddr { 10.20.0.7 } icmp type echo-request', rules)
        steer = edgepath.steer_of(paths, {'peers': [{'name': 'exit1', 'endpoint': '10.20.0.7:53311'}]}, 'controller')
        self.assertEqual(steer['exit1']['direct'], '10.20.0.7:53311', 'the probe tries and pings that same address')

    @unittest.skipUnless(test_edge_mgmt._unshare_ok(), 'needs unshare and nft (a user namespace)')
    def test_nft_takes_them(self):
        for name, text in (('exit with devices and workers', self.exit_rules([ALLOC], self.CLIENTS, True)),
                           ('exit', self.exit_rules([ALLOC]))):
            got = subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', '-'], input=text, capture_output=True, text=True, timeout=60)
            self.assertEqual(got.returncode, 0, f'{name}: {got.stderr}')


class SignedFileShapes(Keys):
    def test_a_generation_that_is_not_a_whole_number_is_refused(self):
        for gen in ('x', 0, -1, 1.5, True, [1]):
            with self.assertRaises(edgepath.PathsError, msg=repr(gen)):
                edgepath.verify_doc(edgepath.sign_doc(self.key, relay_payload(allocs=[{**ALLOC, 'gen': gen}])), self.key.public, 'exit2', 'relay-udp', T0)
            bad = pair_entry()
            bad['candidates'][0]['gen'] = gen
            with self.assertRaises(edgepath.PathsError, msg=repr(gen)):
                edgepath.verify_doc(edgepath.sign_doc(self.key, paths_payload(pairs=[bad])), self.key.public, 'home', 'paths', T0)
        got = edgepath.verify_doc(edgepath.sign_doc(self.key, relay_payload(allocs=[{**ALLOC, 'gen': 3}])), self.key.public, 'exit2', 'relay-udp', T0)
        self.assertIn('generation 3', '\n'.join(edgepath.relay_nft(got['allocations'], IFACE)['chains']))

    def test_the_probe_and_the_firewall_take_the_same_file(self):
        """A new paths file that does not verify: the probe keeps the last good one, and so does the site's egress, from one keeper."""
        from storageforge_edge import site as edgesite
        run = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, run)
        os.environ['STORAGEFORGE_EDGE_SITE_RUN'] = str(run)
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_SITE_RUN', None)
        state = SignedFiles.node_state(self, 'home')
        good = edgepath.sign_doc(self.key, paths_payload())
        folder = SignedFiles.set_folder(self, good)
        agent = edgepath.Agent(run, popen=lambda argv, **kw: FakeProc(argv, **kw))
        agent.sync(folder, 'home', 'site', self.key.public, T0)
        self.assertEqual(edgesite.ring_of(folder, state, 'home')[0]['seq'], 1)
        (folder / edgepath.PATHS_FILE).write_text(json.dumps({'payload': json.loads(good)['payload']}))
        agent.sync(folder, 'home', 'site', self.key.public, T0 + 5)
        self.assertIn('mode steer', (run / edgepath.CONF).read_text())
        paths, _ = edgesite.ring_of(folder, state, 'home')
        self.assertIsNotNone(paths, 'the firewall keeps the file the probe still steers by')
        self.assertEqual(paths['pairs'], agent.paths['pairs'])
        # the set without a paths file: both let go
        (folder / edgepath.PATHS_FILE).unlink()
        agent.sync(folder, 'home', 'site', self.key.public, T0 + 10)
        self.assertEqual((edgesite.ring_of(folder, state, 'home')[0], agent.paths), (None, None))

    def test_the_link_checks_its_paths_with_its_own_state(self):
        run = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, run)
        os.environ['STORAGEFORGE_EDGE_SITE_RUN'] = str(run)
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_SITE_RUN', None)
        os.environ['STORAGEFORGE_EDGE_NODE_STATE'] = str(run / 'nowhere')      # what _site().state_path() would give
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_NODE_STATE', None)
        state = SignedFiles.node_state(self, 'controller')
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        (folder / 'sfedge').mkdir()
        cfg = {**site_cfg(), 'node': 'controller', 'address': '10.99.0.1'}
        (folder / edgenet.NET_FILE).write_text(json.dumps(cfg))
        (folder / edgenet.CTL_FILE).write_text(json.dumps({'version': 1, 'address': '10.99.0.1', 'port': 8470}))
        (folder / edgepath.PATHS_FILE).write_text(edgepath.sign_doc(self.key, paths_payload('controller', pairs=[
            pair_entry(caller='controller', callee='exit1')])))
        got = link.read_set(folder, state)
        self.assertIsNotNone(got['paths'], 'verified with the key in the link\'s own state')
        self.assertIsNone(link.read_set(folder)['paths'], 'and not with another state\'s')


class RelayTargets(unittest.TestCase):
    def ring(self, callee_ep, relay_ep='198.51.100.9:51820', same_domain=False):
        d = 'lan' if same_domain else None
        return {'network': 'sfedge', 'nodes': {
            'exit1': {'name': 'exit1', 'kind': 'exit', 'endpoint': callee_ep, 'domain': d},
            'exit2': {'name': 'exit2', 'kind': 'exit', 'endpoint': relay_ep, 'domain': d}}}

    def test_a_relay_forwards_only_to_a_public_address_of_its_own_family(self):
        self.assertIsNone(edgepath.target_refusal(self.ring('203.0.113.7:51820'), 'exit2', 'exit1'))
        for ep in ('192.168.1.10:51820', '10.0.0.5:51820', '172.16.3.4:51820', '100.64.1.1:51820', '127.0.0.1:51820', '169.254.1.1:51820'):
            self.assertIn('not a public address', edgepath.target_refusal(self.ring(ep), 'exit2', 'exit1') or '', ep)
        for ep in ('[fd00::5]:51820', '[fe80::1]:51820'):
            self.assertIn('not a public address', edgepath.target_refusal(self.ring(ep, '[2001:db8::9]:51820'), 'exit2', 'exit1') or '', ep)
        self.assertIsNone(edgepath.target_refusal(self.ring('[2001:db8::7]:51820', '[2001:db8::9]:51820'), 'exit2', 'exit1'))
        self.assertIsNone(edgepath.target_refusal(self.ring('192.168.1.10:51820', same_domain=True), 'exit2', 'exit1'),
                          'the same failure domain: the same LAN')
        self.assertIn('IPv4', edgepath.target_refusal(self.ring('[2001:db8::7]:51820'), 'exit2', 'exit1'))
        self.assertIn('IPv6', edgepath.target_refusal(self.ring('203.0.113.7:51820', '[2001:db8::9]:51820'), 'exit2', 'exit1'))


class LearntEndpoints(unittest.TestCase):
    """A new net.json is set with wg setconf, which forgets every endpoint WireGuard learnt: apply() puts those back."""

    def test_a_roamed_endpoint_survives_a_new_configuration(self):
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state)
        calls = []
        live = {K1: '198.51.100.9:61234', K2: '198.51.100.9:51900', K3: '(none)'}

        def run(argv, cwd, env):
            calls.append(argv)
            if argv[:2] == ['wg', 'show']:
                return 0, ''.join(f'{k}\t{v}\n' for k, v in live.items())
            return 0, ''
        had = site_cfg()
        want = copy.deepcopy(had)
        want['peers'][1]['endpoint'] = '198.51.100.10:51900'           # exit2 moved: its new endpoint is taken, not the old one
        want['peers'][0]['allowed'] = ['10.99.0.2/32', '10.99.1.0/24']   # something else changed, so the set is applied
        from unittest import mock
        with mock.patch.object(edgenet, '_up', lambda cfg, st, r: None):
            ok, why = edgenet.apply(edgenet.config_text(want), edgenet.config_text(had), state, 'home', run)
        self.assertTrue(ok, why)
        sets = [a for a in calls if a[:2] == ['wg', 'set']]
        self.assertEqual(sets, [['wg', 'set', IFACE, 'peer', K1, 'endpoint', '198.51.100.9:61234']],
                         'exit1 roamed (to a relay): put back; exit2 moved, so its new endpoint stands; exit3 learnt nothing')


class ParseConfigCap(unittest.TestCase):
    def network(self, sites=9):
        members = [{'host': 'controller', 'kind': 'controller', 'state': 'active', 'public_key': 'L' * 42 + 'E=', 'address': '10.99.0.1'},
                   {'host': 'exit1', 'kind': 'exit', 'state': 'active', 'public_key': K1, 'address': '10.99.0.2', 'endpoint': '203.0.113.7'}]
        for i in range(sites):
            members.append({'host': f'site{i}', 'kind': 'site', 'state': 'active', 'public_key': chr(ord('a') + i) * 42 + 'E=',
                            'address': f'10.99.0.{10 + i}', 'via': 'exit1'})
        return {'range': '10.99.0.0/24', 'port': 51820, 'iface': IFACE, 'members': members}

    def test_nine_sites_behind_one_relay_exit_pass(self):
        network = self.network(9)
        psks = {k: {'gen': 1, 'sealed': {'exit1': {'sealed': 'x'}}} for k in edgenet.pairs(network, set())}
        psks = {k: {'gen': 1, 'sealed': {n: {'sealed': 'x'} for n in k.split('\n')}} for k in psks}
        cfg = edgenet.node_config(network, set(), psks, 'controller')
        ex = next(p for p in cfg['peers'] if p['name'] == 'exit1')
        self.assertEqual(len(ex['allowed']), 10, 'its own /32 and one per site it relays to the controller')
        got = edgenet.parse_config(edgenet.config_text(cfg), 'controller')
        self.assertEqual(len(next(p for p in got['peers'] if p['name'] == 'exit1')['allowed']), 10)
        too_many = json.loads(edgenet.config_text(cfg))
        next(p for p in too_many['peers'] if p['name'] == 'exit1')['allowed'] = [f'10.{i // 250}.{i % 250}.1/32' for i in range(2 + edgenet.MAX_PEERS)]
        with self.assertRaisesRegex(edgenet.NetError, f'1 to {1 + edgenet.MAX_PEERS} networks'):
            edgenet.parse_config(json.dumps(too_many), 'controller')


# ── the controller: the ring-policy plan and the signed files it publishes ──
class RingPolicy(EdgePaths):
    def setUp(self):
        super().setUp()
        self.e.join('exit3', 'exit')
        self.plan('exit-endpoint', name='exit3', endpoint='192.0.2.30')
        self.publishes('exit3')

    def bundle_file(self, node, path):
        m = self.files_of(node)
        f = next((f for f in m['files'] if f['path'] == path), None) if m else None
        return f['content'] if f else None

    def test_the_plan_stages_ports_shows_them_and_publishes_signed_paths(self):
        self.assertIsNone(self.bundle_file('home', edgepath.PATHS_FILE), 'nothing staged: no paths file')
        with self.e.ctl.connect() as conn:
            made = plans.make(self.e.ctl, conn, 'ring-policy', {'nodes': {'exit3': {'domain': 'rack-b'}}}, 'authelia:alice', ALL)
        relays = next(c for c in made['changes'] if c['object'] == 'ring:relays')
        self.assertEqual(relays['before'], {'staged': '(none)'})
        staged = relays['after']['staged']
        self.assertTrue(any(re.fullmatch(r'exit1 and home: exit2 port 410\d\d \(steered by home\)', x) for x in staged), staged)
        self.assertIn('exit1 and exit2: exit3 port 41000 (steered by exit1)', staged, 'of two exits the first by name steers')
        self.assertTrue(all(re.search(r'port 41\d\d\d', s) for s in staged))
        with self.e.ctl.connect() as conn:
            done = plans.apply(self.e.ctl, conn, made['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')
        self.assertTrue(done['published'])
        self.assertIn(('authelia:alice', 'ring-policy', 'ok'), self.e.audit())
        pub = self.e.ctl.key.public
        home = edgepath.verify_doc(self.bundle_file('home', edgepath.PATHS_FILE), pub, 'home', 'paths')
        self.assertEqual({e['callee']: sorted(c['relay'] for c in e['candidates']) for e in home['pairs'] if e['caller'] == 'home'},
                         {'exit1': ['exit2', 'exit3'], 'exit2': ['exit1', 'exit3']}, 'a primary and a backup each, never an end of the pair')
        self.assertEqual(home['policy']['trial_backoff'], [60, 120, 300, 900])
        # the callee is told too, and an exit gets its forwards, each to the callee's own endpoint from the directory
        ex1 = edgepath.verify_doc(self.bundle_file('exit1', edgepath.PATHS_FILE), pub, 'exit1', 'paths')
        self.assertIn(['exit1', 'home'], [e['pair'] for e in ex1['pairs']])
        fw = edgepath.verify_doc(self.bundle_file('exit2', edgepath.RELAY_FILE['exit']), pub, 'exit2', 'relay-udp')
        mine = [x for x in fw['allocations'] if x['pair'] == ['exit1', 'home']]
        self.assertEqual([(x['to'], x['caller'], x['callee']) for x in mine], [('203.0.113.7:' + str(self.net_port()), 'home', 'exit1')])
        self.assertIsNone(self.bundle_file('home', edgepath.RELAY_FILE['site']), 'a site relays only when made one')
        # the allowed addresses of every peer stay as they were
        with self.e.ctl.connect() as conn:
            net = edgenet.load(conn)
        self.assertEqual(net['members'][[m['host'] for m in net['members']].index('exit3')].get('domain'), 'rack-b')
        # publishing again changes nothing: the same signed text, no new bundle
        serial = self.files_of('home')['serial']
        with self.e.ctl.connect() as conn:
            publish.publish(self.e.ctl, conn, 'test')
        self.assertEqual(self.files_of('home')['serial'], serial)

    def net_port(self):
        with self.e.ctl.connect() as conn:
            return edgenet.load(conn)['port']

    def test_exits_out_of_relaying_and_a_site_relay_needs_an_endpoint(self):
        self.refused('ring-policy', 'a site relays only at a reachable endpoint', nodes={'home': {'relay': True}})
        self.refused('ring-policy', 'is a whole number', policy={'misses': 0})
        self.refused('ring-policy', 'no such policy setting', policy={'chain': 1})
        self.refused('ring-policy', 'not an exit or a site', nodes={'nobody': {'relay': True}})
        self.refused('ring-policy', 'relays at its own endpoint', nodes={'exit1': {'endpoint': '192.0.2.1:1'}})
        done = self.plan('ring-policy', exits_eligible=False)
        self.assertEqual(done['plan']['changes'][1]['after']['staged'], '(none)')
        self.plan('ring-policy', nodes={'home': {'relay': True, 'endpoint': '203.0.113.50:51820'}}, exits_eligible=True)
        with self.e.ctl.connect() as conn:
            staged = edgepath.staged(conn)
        self.assertIn(('exit1\nexit2', 'home'), {(x['pair'], x['relay']) for x in staged}, 'the site relays between two exits')
        fw = edgepath.verify_doc(self.bundle_file('home', edgepath.RELAY_FILE['site']), self.e.ctl.key.public, 'home', 'relay-udp')
        self.assertTrue(fw['allocations'])
        self.assertTrue(all('home' not in x['pair'] and x['callee'].startswith('exit') for x in fw['allocations']))

    def test_only_settings_may_plan_it_and_a_changed_staging_makes_it_stale(self):
        with self.e.ctl.connect() as conn:
            with self.assertRaisesRegex(plans.PlanError, 'may not plan'):
                plans.make(self.e.ctl, conn, 'ring-policy', {'exits_eligible': False}, 'authelia:op', {'view', 'change'})
            first = plans.make(self.e.ctl, conn, 'ring-policy', {'nodes': {'exit1': {'domain': 'a'}}}, 'authelia:alice', ALL)
        self.plan('ring-policy', nodes={'exit2': {'domain': 'b'}})
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'stale'):
            plans.apply(self.e.ctl, conn, first['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')

    def test_the_minute_loop_journals_switches_and_publishes_when_the_choice_moves(self):
        from storageforge_edge import monitor
        self.plan('ring-policy', nodes={})
        sw = [{'at': T0 - 5, 'from': 'direct', 'to': 'relay:exit2', 'cause': 'down'}]
        st = probe_state('home', {'exit1': {**peer('up', T0 - 5), 'mode': 'relay', 'via': 'exit2', 'switches': sw},
                                  'exit2': peer('up', T0 - 900), 'exit3': peer('up', T0 - 900)})
        self.report('home', st)
        serial = self.files_of('home')['serial']
        monitor.tick(self.e.ctl, T0)
        self.assertIn(('system', 'path-switch', 'ok'), self.e.audit())
        n = sum(1 for a in self.e.audit() if a[1] == 'path-switch')
        monitor.tick(self.e.ctl, T0 + 60)
        self.assertEqual(sum(1 for a in self.e.audit() if a[1] == 'path-switch'), n, 'each switch once')
        # the controller follows the node: the pair is relayed, through the relay the node took (exit2 first in the paths)
        home = edgepath.verify_doc(self.bundle_file('home', edgepath.PATHS_FILE), self.e.ctl.key.public, 'home', 'paths')
        e1 = next(e for e in home['pairs'] if e['callee'] == 'exit1')
        self.assertEqual((e1['mode'], e1['candidates'][0]['relay']), ('relay', 'exit2'))
        self.assertGreater(self.files_of('home')['serial'], serial)

    def test_an_exit_relays_only_the_ports_it_publishes(self):
        self.publishes('exit3', ports=0)                                   # exit3's compose publishes none
        self.publishes('exit2', ports=1)                                   # exit2's one port
        self.plan('ring-policy', nodes={})
        with self.e.ctl.connect() as conn:
            staged = edgepath.staged(conn)
        self.assertNotIn('exit3', {x['relay'] for x in staged}, 'an exit that publishes no relay port is given none')
        self.assertEqual(sorted(x['port'] for x in staged if x['relay'] == 'exit2'), [41000], 'and one that publishes one, that one')
        self.assertTrue(all(x['port'] <= 41015 for x in staged))
        for node in ('home', 'exit1', 'exit2'):
            f = self.bundle_file(node, edgepath.PATHS_FILE)
            if f:
                p = edgepath.verify_doc(f, self.e.ctl.key.public, node, 'paths')
                self.assertNotIn('exit3', {c['relay'] for e in p['pairs'] for c in e['candidates']})

    def test_a_relay_never_forwards_to_a_private_address_outside_its_domain(self):
        self.plan('exit-endpoint', name='exit1', endpoint='192.168.1.10')
        self.plan('ring-policy', nodes={})
        with self.e.ctl.connect() as conn:
            staged = edgepath.staged(conn)
            allocs, why = edgepath.proposal(conn, edgenet.load(conn), T0)
        self.assertFalse([x for x in staged if x['callee'] == 'exit1'], staged)
        self.assertTrue(any('not a public address' in w for w in why), why)
        self.plan('ring-policy', nodes={'exit1': {'domain': 'lan'}, 'exit2': {'domain': 'lan'}})
        with self.e.ctl.connect() as conn:
            staged = edgepath.staged(conn)
        self.assertEqual({x['relay'] for x in staged if x['callee'] == 'exit1'}, {'exit2'}, 'only a relay in its failure domain')

    def test_a_udp_resource_never_takes_a_relay_port(self):
        self.refused('resource-add', 'relay ports', name='game', domain='game.example.org', protocol='udp', port=41005)

    def test_a_pair_that_keeps_switching_is_one_audit_row_a_minute(self):
        from storageforge_edge import monitor
        self.plan('ring-policy', nodes={})
        sw = [{'at': T0 - 50 + i * 6, 'from': 'direct' if i % 3 == 0 else f'relay:exit{2 + i % 2}', 'to': f'relay:exit{2 + i % 2}', 'cause': 'down'}
              for i in range(8)]
        st = probe_state('home', {'exit1': {**peer('up', T0 - 5), 'mode': 'relay', 'via': 'exit2', 'switches': list(reversed(sw))}})
        self.report('home', st)
        monitor.tick(self.e.ctl, T0)
        rows = [a for a in self.e.audit() if a[1] == 'path-switch']
        self.assertEqual(len(rows), 1, rows)
        with self.e.ctl.connect() as conn:
            detail = json.loads(conn.execute("SELECT detail_json FROM edge_audit WHERE action = 'path-switch'").fetchone()[0])
        self.assertEqual((detail['switches'], len(detail['each'])), (8, 5))

    def test_the_page_shows_relays_to_a_viewer_and_names_no_product(self):
        self.plan('ring-policy', nodes={})
        self.report('home', {**probe_state('home', {'exit1': {**peer('up', T0 - 5), 'mode': 'relay', 'via': 'exit2', 'switches': [
            {'at': T0 - 5, 'from': 'direct', 'to': 'relay:exit2', 'cause': 'down'}]}}),
            'paths_file_ignored': True})
        with self.e.ctl.connect() as conn, store.tx(conn):
            raw = json.loads(conn.execute("SELECT status_json FROM edge_nodes WHERE name = 'home'").fetchone()[0])
            raw['paths_file'] = {'seq': 1, 'made': T0, 'expires': T0 + 9, 'stale': False, 'error': None, 'steers': 2}
            conn.execute("UPDATE edge_nodes SET status_json = ? WHERE name = 'home'", (json.dumps(raw),))
        viewer = self.e.browser('bob', 'viewer')
        data = viewer.get('/api/net/paths').get_json()
        self.assertFalse(data['observe'])
        self.assertTrue(data['staged'])
        home = next(n for n in data['nodes'] if n['name'] == 'home')
        self.assertEqual((home['paths']['made'], home['paths']['in_use'], home['paths']['steers']), (1, 1, 2))
        self.assertEqual(data['switches'][0]['to'], 'relay:exit2')
        pair = next(p for p in data['pairs'] if {p['a'], p['b']} == {'exit1', 'home'})
        self.assertEqual(pair['now'], {'by': 'home', 'mode': 'relay', 'via': 'exit2'})
        page = viewer.get('/').get_data(as_text=True)
        self.assertIn('data-tab="relays"', page)
        for table in ('ringnodes', 'ringstaged', 'ringsigned', 'ringswitches', 'netrelays', 'netprobes', 'netmatrix'):
            self.assertIn(f'id="{table}"', page)
        section = page.split('id="tab-relays"', 1)[1].split('</section>', 1)[0]
        self.assertNotRegex(section, r'(?i)storageforge|sf ?edge|sf ?proxy|sf ?net\b')
        self.assertNotRegex(json.dumps(data), r'(?i)storageforge|sf ?edge')


if __name__ == '__main__':
    unittest.main()
