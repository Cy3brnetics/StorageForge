"""Relay paths between the members of one network (the ring, relay and lockdown design, section 3): the arithmetic, and the path probe.

If A cannot reach B but a third node C reaches both, A's traffic to B can go through C, which copies sealed WireGuard datagrams and
nothing else: one hop, no chains, AllowedIPs never change. This module is pure, with no database, no host and no clock but the `now`
a caller gives, so both controllers use it: the main one for the storage network (sfnetwork.paths), the edge one for the edge
network (storageforge_edge/edgepath.py).

    caller_of(a, b)                    the end of a pair that steers: the less reachable one, ties by name
    eligible(ring, relay, a, b)        None when the node may relay the pair, else why not
    matrix(states, now, policy, ring, at)   what the probes saw, one row per pair: up, down or unknown, since when, the round trip
    choose(ring, matrix, prev, policy, now)   per pair that matters: direct or relay, the caller, the primary relay, the backups, and
                                       whether only a learning relay can carry it (learn: both ends behind NAT, storage network)
    allocations(ring, choice)          a port on each relay for each relayed pair it would carry
    validate(ring, allocations)        refuses chains, cross-network relays and ports from the other network's range
    checked(ring, allocations)         the allocations validate() takes, pair by pair, and why the others are refused
    agent_conf(ring, node, iface, …)   the path probe's configuration for one node
    parse_state(text)                  a probe's state file, checked
    AGENT                              the probe itself, storageforge-path, in bash

A ring is a plain dict: {'network': 'sfnet' | 'sfedge', 'nodes': {name: node}, 'edges': [(a, b)], 'pairs': [(a, b)]}. edges are the
pairs that are WireGuard peers (the probe measures them); pairs are those choose() decides for. A node is
{'name', 'kind', 'endpoint', 'nat', 'forwarded', 'relay', 'domain', 'address', 'public_key', 'agent'}: kind is member or link on
the storage network, exit, site or controller on the edge network; agent False for a node that runs no probe (its peers measure the
pair instead).

**Measurement only (phase 2).** The probe runs in observe mode: it pings, reads `wg show`, writes its state file and changes nothing.
choose() says what it would do; nothing is shipped to a node and no endpoint moves.

**Hysteresis.** The probe calls a path down after `misses` probes in a row unanswered with nothing coming in from the peer either
(about 6 s). choose() relays a pair only once its direct path has been down for down_after (60 s), and takes it back to direct only
after up_after (180 s) up; another relay replaces a working primary only when it is more than better_by per cent faster for up_after.
A row older than stale_after says nothing: choose() neither switches on it nor takes a pair back on it.

**Both ends behind NAT (phase 9).** A static relay sends to the callee's own endpoint, so a pair neither of whose ends a relay can
reach cannot use one. On the storage network such a pair is carried by a learning relay instead (learnfwd.py, storageforge-learn): both
ends point the other's endpoint at the relay's port, with a keepalive, and the relay learns which source is which end from their
handshakes. choose() marks such a pair `learn`; both its ends probe it, and both steer it (learn lines, and a learnhow line with the
end's role and the other end's own endpoint): to the primary when the direct path is down, and while relayed and down on to the next
relay, the two ends at different paces so that they meet again with no clock in common (learn_decide): the roaming end moves on
after a slot of SLOT_ROUNDS probe rounds (at least LEARN_MIN_SLOT seconds, and longer than it takes to call a path down), the anchor
only after n + 1 of them, so in any stay of the anchor the roaming end spends a whole slot on every relay. The slot is that long
because WireGuard keeps its session when its endpoint moves and makes a new handshake only after about 15 seconds of hearing nothing,
and a relay the pair is new to passes nothing before that handshake. The controller makes the end that is a member the anchor (the
path drill runs there), and the callee when both are. While relayed and up, a learning pair tries its direct path again
(learn_trial) on the backoff, counted on each end from when it left the direct path: both ends left it within a probe round of each
other, so both try within a round of each other, again with no clock in common, and point at each other's own endpoint for a window
(LEARN_TRIAL seconds at least), which is what two NATs need to let each other in. An answer from the other end's own endpoint takes
the pair direct, and so does WireGuard finding the other end there by itself; a window with none takes it back to its relay, one
step further on. A direct path that does not hold for up_after counts as a failed trial, so a pair never flaps faster than the
backoff. The edge network has no learning relay: there such a pair has none.

**Clocks.** No rule of a probe needs its clock to agree with another's: every time it compares is one of its own (how long it
has been on a relay, since it left the direct path, since a trial began). A probe stamps its times with its own clock. matrix() takes each state's times as ages from its `written` and counts them
back from when the controller got the state (`at`), so a node's clock that is off moves nothing, and a time after `written` is refused.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re

from . import sfnet

DEFAULTS = {'probe_every': 2, 'misses': 3, 'down_after': 60, 'up_after': 180, 'trial_backoff': [60, 120, 300, 900], 'better_by': 30,
            'backups': 2, 'stale_after': 120}
LIMITS = {'probe_every': (1, 60), 'misses': (1, 20), 'down_after': (0, 3600), 'up_after': (0, 86400), 'better_by': (0, 100),
          'backups': (0, 4), 'stale_after': (10, 86400)}
RELAY_PORTS = {'sfnet': (44000, 44999), 'sfedge': (41000, 41999)}
RELAY_KINDS = {'sfnet': ('member', 'link'), 'sfedge': ('exit', 'site')}
NETWORKS = tuple(RELAY_PORTS)
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}')
IFACE = re.compile(r'[A-Za-z0-9_.-]{1,15}')
STATES = ('up', 'down', 'unknown')
HOW = re.compile(r'icmp|tcp:[1-9][0-9]{0,4}')
SKEW = 5                          # seconds a probe's time may be after its own `written`: the round it was taken in
MAX_PEERS = 600
STATE_FILE = '/var/lib/storageforge/sfnet-path.json'
CONF_FILE = '/etc/storageforge/path.conf'
STEER_FILE = '/var/lib/storageforge/sfnet-steer.conf'   # the path and via lines a node took from a signed paths file it verified
FORCE_FILE = '/run/storageforge/path.force'             # a drill's: one pair held on one path for a while (it expires by itself)
PROGRAM = '/usr/local/sbin/storageforge-path'
UNIT = 'storageforge-path.service'
VERSION = 5                        # 4: learn lines, for a pair with both ends behind NAT (a learning relay); 5: learnhow lines, the
                                   # slots of a learning pair counted without a clock, its direct path tried again, its drill
MAX_STEER = 256 * 1024
SLOT_ROUNDS = 10                   # a learning pair down on its relay: the roaming end moves on after a slot of this many probe rounds
LEARN_MIN_SLOT = 30                # seconds, the shortest slot: a new relay carries the pair after WireGuard's next handshake (~15 s)
LEARN_TRIAL = 12                   # seconds, the shortest trial of a learning pair's direct path: both ends point at each other this long
LEARN_MAX_STEP = 64                # the most backoff steps a learning pair counts (each past the last is the last again)
LEARN_ROLES = ('anchor', 'roam')
LEARN_KEEPALIVE = 25               # seconds: the keepalive an end of a learning pair keeps towards its relay (sfnet.KEEPALIVE)
LEARN_NETWORKS = ('sfnet',)        # the networks with a learning relay


class RingError(ValueError):
    pass


def policy_of(given: dict | None) -> dict:
    """DEFAULTS with what a setting gives that is an int within LIMITS (trial_backoff a list of 1 to 8 of them)."""
    out = {**DEFAULTS, 'trial_backoff': list(DEFAULTS['trial_backoff'])}
    for k, (lo, hi) in LIMITS.items():
        v = (given or {}).get(k)
        if type(v) is int and lo <= v <= hi:
            out[k] = v
    tb = (given or {}).get('trial_backoff')
    if isinstance(tb, list) and 1 <= len(tb) <= 8 and all(type(x) is int and 10 <= x <= 86400 for x in tb):
        out['trial_backoff'] = list(tb)
    return out


def pair_key(a: str, b: str) -> str:
    return sfnet.pair_key(a, b)


# ── who steers, who may relay ───────────────────────────────────────
def _reach(node: dict) -> int:
    if not node.get('endpoint'):
        return 0
    if node.get('nat'):
        return 2 if node.get('forwarded') else 1
    return 3


def reach(node: dict) -> int:
    """How reachable a node is for its pairs: 3 a fixed endpoint, 2 behind NAT with a forwarded port, 1 behind NAT (STUN), 0 no
    endpoint, or a node that always dials its peers (`dials`: an edge site, whose endpoint, when it has one, is for relaying only)."""
    return 0 if node.get('dials') else _reach(node)


def callable_(node: dict) -> bool:
    """Whether a relay can send to this node, or a caller to it as a relay: a fixed endpoint, or a forwarded one. A NAT that only
    STUN found is not."""
    return _reach(node) >= 2


def learns(ring: dict, a: dict, b: dict) -> bool:
    """Whether a pair can be relayed only by a learning relay: neither end has an endpoint a relay can send to, on a network that
    has one (the storage network)."""
    return ring.get('network') in LEARN_NETWORKS and not callable_(a) and not callable_(b)


def caller_of(a: dict, b: dict) -> str:
    """The end of the pair that steers: the less reachable one (behind NAT, no endpoint), ties by name. Only the caller ever sets its
    peer's endpoint, so two ends cannot pick different relays."""
    ra, rb = reach(a), reach(b)
    if ra != rb:
        return a['name'] if ra < rb else b['name']
    return min(a['name'], b['name'])


def eligible(ring: dict, name: str, a: str, b: str) -> str | None:
    """None when this node may relay the pair (a, b), else why not. Storage network: a member with the relay role, or the controller's
    link (decision 5). Edge network: an exit, or a site with relay set. Either way an endpoint both ends can reach, and the same network."""
    net, n = ring['network'], ring['nodes'].get(name)
    if n is None:
        return 'not a node of this network'
    if name in (a, b):
        return 'an end of the pair'
    if n.get('network', net) != net or n.get('kind') not in RELAY_KINDS[net]:
        return 'a node of the other network'
    if n.get('active') is False:
        return 'not active'
    if net == 'sfnet' and n['kind'] == 'member' and not n.get('relay'):
        return 'not a relay: the role is given per host'
    if net == 'sfedge' and n['kind'] == 'site' and not n.get('relay'):
        return 'a site relays only when it is given a reachable endpoint and relay on'
    if net == 'sfedge' and n['kind'] == 'exit' and n.get('relay') is False:
        return 'an exit taken out of relaying'
    if not callable_(n):
        return 'no endpoint both ends can reach'
    return None


# ── what the probes saw ──────────────────────────────────────────────
def matrix(states: dict, now: int | None = None, policy: dict | None = None, ring: dict | None = None, at: dict | None = None) -> dict:
    """{pair_key: row} from the probes' states ({the node that measured: parse_state()}). A row: {'a', 'b', 'by', 'state', 'since',
    'misses', 'rtt_ms', 'tested_at', 'handshake', 'stale'}. With the ring, a node's rows are only those of the peers it probes
    (probes_of), so no node speaks for a pair it is not the prober of. at: {node: when the controller got its state} (default now);
    since, tested_at and handshake are counted back from it by their age at the state's `written`, and a row stamped after `written`
    is refused. A pair both ends measured takes the newer test."""
    stale_after = policy_of(policy)['stale_after']
    out: dict = {}
    for by, st in sorted((states or {}).items()):
        if not isinstance(st, dict):
            continue
        mine = set(probes_of(ring, by)) if ring is not None else None
        written = st.get('written') if type(st.get('written')) is int else None
        got = (at or {}).get(by)
        got = got if type(got) is int else now
        for peer, p in sorted((st.get('peers') or {}).items()):
            if peer == by or (mine is not None and peer not in mine):
                continue
            since, tested, hs = p['since'], p['tested_at'], p['handshake']
            if written is not None:
                if since > written + SKEW or tested > written + SKEW or hs > written + SKEW:
                    continue
                if got is not None:
                    since, tested = got - max(0, written - since), got - max(0, written - tested)
                    hs = got - max(0, written - hs) if hs else 0
            key = pair_key(by, peer)
            a, b = key.split('\n')
            # a pair its caller steers through a relay: the probe measures the tunnel through the relay, and the direct path is down
            # since the switch (the probe goes back to direct only when a trial passes, which it then reports as direct)
            relayed = p.get('mode') == 'relay'
            row = {'a': a, 'b': b, 'by': by, 'state': 'down' if relayed else p['state'], 'since': since, 'misses': p['misses'],
                   'rtt_ms': None if relayed else p['rtt_ms'], 'tested_at': tested, 'handshake': hs,
                   'stale': bool(now is not None and now - tested > stale_after), 'mode': p.get('mode') or 'direct', 'via': p.get('via'),
                   'tunnel': p['state'] if relayed else None}
            if key not in out or row['tested_at'] > out[key]['tested_at']:
                out[key] = row
    return out


def leg(m: dict, x: str, y: str) -> dict:
    return m.get(pair_key(x, y)) or {'state': 'unknown', 'since': None, 'rtt_ms': None}


def fresh(m: dict, x: str, y: str) -> dict:
    """leg(), with a stale row read as unknown: what it said is too old to act on."""
    r = leg(m, x, y)
    return {**r, 'state': 'unknown', 'since': None, 'rtt_ms': None} if r.get('stale') else r


def rows(m: dict) -> list[dict]:
    return [m[k] for k in sorted(m)]


# ── choosing ─────────────────────────────────────────────────────────
def _hash(key: str, relay: str) -> str:
    return hashlib.sha256(f'{key}\n{relay}'.encode()).hexdigest()


def _domain(node: dict) -> str:
    """A node's failure domain: its tag, or itself when it has none (then it shares a domain with nobody)."""
    return str(node.get('domain') or f'node:{node["name"]}')


def candidates(ring: dict, m: dict, a: str, b: str, relayed=()) -> list[dict]:
    """Every node that may relay (a, b) and has no leg known down: [{'relay', 'tier', 'rtt', 'domain'}]. Tier 0 both legs up,
    1 a leg not measured yet or stale. relayed: pairs that are or may be relayed in this run; a node whose leg is one of them would
    make a chain, so it is none."""
    out = []
    for name in sorted(ring['nodes']):
        if eligible(ring, name, a, b) or pair_key(a, name) in relayed or pair_key(name, b) in relayed:
            continue
        la, lb = fresh(m, a, name), fresh(m, name, b)
        if 'down' in (la['state'], lb['state']):
            continue
        tier = 0 if la['state'] == lb['state'] == 'up' else 1
        rtt = la['rtt_ms'] + lb['rtt_ms'] if la.get('rtt_ms') is not None and lb.get('rtt_ms') is not None else None
        out.append({'relay': name, 'tier': tier, 'rtt': rtt, 'domain': _domain(ring['nodes'][name])})
    return out


def _pick(key: str, cands: list[dict], n: int, used: set, load: dict, first: str | None = None) -> list[dict]:
    """Up to n candidates, one at a time: healthy legs first, then a failure domain no pick (nor an end of the pair) has, then the
    lowest summed round trip, then the fewest pairs already given to the relay, then a stable hash."""
    pool, out, used = list(cands), [], set(used)
    if first is not None:
        c = next((c for c in pool if c['relay'] == first), None)
        if c:
            pool.remove(c)
            out.append(c)
            used.add(c['domain'])
    while pool and len(out) < n:
        c = min(pool, key=lambda c: (c['tier'], c['domain'] in used, c['rtt'] if c['rtt'] is not None else 1 << 30,
                                     load.get(c['relay'], 0), _hash(key, c['relay'])))
        pool.remove(c)
        out.append(c)
        used.add(c['domain'])
    return out


def choose(ring: dict, m: dict, prev: dict | None = None, policy: dict | None = None, now: int = 0) -> dict:
    """{pair_key: choice} for every pair that matters. A choice: {'a', 'b', 'caller', 'callee', 'mode': direct | relay, 'primary',
    'backups', 'candidates', 'direct', 'direct_since', 'possible', 'why', 'better'}. prev is the last choose() (or what was kept of
    it): its mode, primary and better make the hysteresis. Pairs are taken in name order, so the load each relay is given is the
    same on every run."""
    pol, prev, load, out = policy_of(policy), prev or {}, {}, {}
    nodes = ring['nodes']
    pairs = sorted({tuple(sorted(p)) for p in ring.get('pairs') or [] if p[0] in nodes and p[1] in nodes and p[0] != p[1]})

    def may_relay(a, b):
        d = fresh(m, a, b)
        return (prev.get(pair_key(a, b)) or {}).get('mode') == 'relay' or (
            d['state'] == 'down' and d.get('since') is not None and now - d['since'] >= pol['down_after'])
    # a pair that is relayed, or may be in this run, is no leg to a relay: that would be a chain, which validate() refuses
    relayed = {pair_key(a, b) for a, b in pairs if may_relay(a, b)}
    for a, b in pairs:
        key = pair_key(a, b)
        caller = caller_of(nodes[a], nodes[b])
        callee = b if caller == a else a
        stale = bool(leg(m, a, b).get('stale'))
        direct = fresh(m, a, b)
        before = prev.get(key) or {}
        was = before.get('mode') == 'relay'
        cands = candidates(ring, m, a, b, relayed - {key})
        learn = learns(ring, nodes[a], nodes[b])
        possible = callable_(nodes[callee]) or learn
        age = now - direct['since'] if direct.get('since') is not None else 0
        if not possible:
            mode, why = 'direct', 'no-relay'
        elif stale:
            mode, why = ('relay', 'stale') if was and cands else ('direct', 'stale' if not was else 'no-candidate')
        elif not was:
            if direct['state'] == 'down' and age >= pol['down_after']:
                mode, why = ('relay', 'down') if cands else ('direct', 'no-candidate')
            else:
                mode, why = 'direct', 'blip' if direct['state'] == 'down' else direct['state']
        elif direct['state'] == 'up' and age >= pol['up_after']:
            mode, why = 'direct', 'back'
        elif not cands:
            mode, why = 'direct', 'no-candidate'
        else:
            mode, why = 'relay', 'returning' if direct['state'] == 'up' else 'down'
        used = {_domain(nodes[a]), _domain(nodes[b])}
        picks = _pick(key, cands, 1 + pol['backups'], used, load) if possible else []
        better = None
        if mode == 'relay' and was and before.get('primary') in {c['relay'] for c in cands}:
            keep = next(c for c in cands if c['relay'] == before['primary'])
            best = picks[0]
            if best['relay'] != keep['relay'] and best['tier'] <= keep['tier'] and (keep['tier'] > best['tier'] or (
                    best['rtt'] is not None and keep['rtt'] is not None and best['rtt'] * 100 < keep['rtt'] * (100 - pol['better_by']))):
                old = before.get('better') or {}
                since = old['since'] if old.get('relay') == best['relay'] and type(old.get('since')) is int else now
                if now - since < pol['up_after']:
                    better = {'relay': best['relay'], 'since': since}
                    picks = _pick(key, cands, 1 + pol['backups'], used, load, first=keep['relay'])
            else:
                picks = _pick(key, cands, 1 + pol['backups'], used, load, first=keep['relay'])
        names = [c['relay'] for c in picks]
        primary, backups = (names[0], names[1:]) if mode == 'relay' else (None, [])
        for r in ([primary] if primary else []) + backups:
            load[r] = load.get(r, 0) + 1
        out[key] = {'a': a, 'b': b, 'caller': caller, 'callee': callee, 'mode': mode, 'primary': primary, 'backups': backups,
                    'candidates': names, 'direct': direct['state'], 'direct_since': direct.get('since'), 'possible': possible,
                    'learn': learn, 'why': why, 'better': better}
    return out


def kept(choice: dict) -> dict:
    """What of a choose() is kept for the next one: mode, primary and better, per pair."""
    return {k: {'mode': c['mode'], 'primary': c['primary'], 'better': c['better']} for k, c in sorted(choice.items())}


# ── allocations and the guard on them ────────────────────────────────
def _ports_of(ring: dict, relay: str) -> int:
    """The last port of the network's range this relay can be given: a node with relay_ports N (an edge exit that publishes only
    the first N ports of the range) has the first N; any other the whole range."""
    lo, hi = RELAY_PORTS[ring['network']]
    n = (ring['nodes'].get(relay) or {}).get('relay_ports')
    return min(hi, lo + n - 1) if type(n) is int and n >= 0 else hi


def allocations(ring: dict, choice: dict, existing=()) -> list[dict]:
    """[{'pair', 'relay', 'port', 'caller', 'callee', 'gen'}, and 'learn': True for a pair only a learning relay can carry]: a port
    on each relay of each relayed pair, from the network's range.
    An allocation that already exists for the same pair and relay keeps its port and generation. A relay that publishes only part of
    the range (relay_ports) is given ports from that part, and none past it: once it is full it is left out of further pairs."""
    lo, hi = RELAY_PORTS[ring['network']]
    had = {(x['pair'], x['relay']): x for x in existing or [] if isinstance(x, dict)}
    taken: dict = {}
    for x in had.values():
        taken.setdefault(x['relay'], set()).add(x['port'])
    out = []
    for key in sorted(choice):
        c = choice[key]
        if c['mode'] != 'relay':
            continue
        for r in [c['primary'], *c['backups']]:
            old = had.get((key, r))
            if old:
                port, gen = old['port'], old.get('gen', 1)
            else:
                cap = _ports_of(ring, r)
                port = next((p for p in range(lo, cap + 1) if p not in taken.setdefault(r, set())), None)
                if port is None:
                    if cap < hi:
                        continue           # every port this relay publishes is given: it carries no more pairs
                    raise RingError(f'{r} has no relay port left in {lo}-{hi}')
                gen = 1
            taken.setdefault(r, set()).add(port)
            out.append({'pair': key, 'relay': r, 'port': port, 'caller': c['caller'], 'callee': c['callee'], 'gen': gen,
                        **({'learn': True} if c.get('learn') else {})})
    return out


def _endpoint(text) -> tuple[str, int | None] | None:
    s = str(text or '').strip()
    if not s:
        return None
    host, port = s, None
    if s.startswith('['):
        host, _, rest = s[1:].partition(']')
        port = int(rest[1:]) if rest.startswith(':') and rest[1:].isdigit() else None
    elif s.count(':') == 1:
        host, _, p = s.partition(':')
        port = int(p) if p.isdigit() else None
    try:
        return str(ipaddress.ip_address(host)), port
    except ValueError:
        return host, port


def _refusals(ring: dict, allocs: list[dict], relayed=None) -> list[tuple[str, str]]:
    """[(pair, why)] for every reason validate() refuses an allocation. relayed: the pairs that are relayed now (default: every pair
    with an allocation); allocations staged ahead of need for a pair that is direct do not make its legs relayed."""
    net = ring['network']
    lo, hi = RELAY_PORTS[net]
    nodes, errs, seen = ring['nodes'], [], set()
    relayed = {x['pair'] for x in allocs} if relayed is None else set(relayed)
    listens = {(str((_endpoint(nodes[x['relay']].get('endpoint')) or ('',))[0]), x['port']) for x in allocs if x['relay'] in nodes}
    for x in allocs:
        r, pair, port = x['relay'], x['pair'], x['port']
        n = nodes.get(r)
        where = f'{r} for {" and ".join(pair.split(chr(10)))}'

        def err(text, pair=pair):
            errs.append((pair, text))
        if n is None:
            err(f'{where}: not a node of this network')
            continue
        if n.get('network', net) != net or n.get('kind') not in RELAY_KINDS[net]:
            err(f'{where}: a node of the other network never relays this one')
        if r in (x['caller'], x['callee']):
            err(f'{where}: a relay is never an end of the pair it relays')
        if sorted((x['caller'], x['callee'])) != pair.split('\n'):
            err(f'{where}: the caller and callee are not the pair')
        if pair_key(x['caller'], r) in relayed or pair_key(r, x['callee']) in relayed:
            err(f'{where}: a leg to the relay is itself relayed, which would make a chain')
        callee = nodes.get(x['callee']) or {}
        target = _endpoint(callee.get('endpoint'))
        if target:
            tport = target[1] if target[1] is not None else callee.get('port')
            if tport is not None and any(a <= int(tport) <= b for a, b in RELAY_PORTS.values()):
                err(f'{where}: the target is a relay port, which would make a chain')
            if (target[0], tport) in listens:
                err(f'{where}: the target is another allocation, which would make a chain')
        if type(port) is not int or not lo <= port <= hi:
            other = [k for k, (a, b) in RELAY_PORTS.items() if k != net and type(port) is int and a <= port <= b]
            err(f'{where}: port {port} is in the {other[0]} relay range' if other else f'{where}: port {port} is outside {lo}-{hi}')
        elif type(port) is int and port > _ports_of(ring, r):
            err(f'{where}: port {port} is not one {r} publishes')
        if (r, port) in seen:
            err(f'{where}: port {port} is given twice on {r}')
        seen.add((r, port))
    return errs


def validate(ring: dict, allocs: list[dict], relayed=None) -> list[dict]:
    """The allocations, or RingError with every reason they are refused: a relay that is not of this network (an edge exit never
    relays the storage network, nor a storage network member the edge network), a relay that is an end of its pair, a pair whose
    leg to its relay is itself relayed (a chain), a target that is a relay port or a relay's own allocation, a port from the other
    network's range or outside its own, two allocations on one port."""
    errs = _refusals(ring, allocs, relayed)
    if errs:
        raise RingError('; '.join(e for _, e in errs))
    return allocs


def checked(ring: dict, allocs: list[dict], relayed=None) -> tuple[list[dict], list[str]]:
    """(the allocations of every pair validate() finds nothing against, why the others are refused): one refused pair costs only
    its own allocations."""
    errs = _refusals(ring, allocs, relayed)
    bad = {p for p, _ in errs}
    return [x for x in allocs if x['pair'] not in bad], [e for _, e in errs]


# ── the storage network as a ring ────────────────────────────────────
def sfnet_ring(network: dict, link: str, agents=None, how=None, link_agent: bool = False) -> dict:
    """The storage network as a ring: every active member with a key, its peers (sfnet.pairs) as the edges, and as the pairs that
    matter the controller with each of its peers. link: the name of the controller's own member (sfcontroller.NAME), which runs a
    probe only with link_agent (a link of version 3 or later); agents: the members that do (None: every other member); how: {member:
    how its peers probe it, 'tcp:PORT' where its rules drop echo}, icmp for the rest."""
    nodes = {}
    for m in network.get('members') or []:
        if m.get('state') != 'active' or not m.get('public_key'):
            continue
        kind = 'link' if m['host'] == link else 'member'
        nodes[m['host']] = {'name': m['host'], 'network': 'sfnet', 'kind': kind,
                            'endpoint': sfnet.format_endpoint(m.get('endpoint'), m.get('endpoint_port') or network['port']),
                            'nat': bool(m.get('nat')), 'forwarded': bool(m.get('forwarded')), 'relay': bool(m.get('relay')) or kind == 'link',
                            'domain': m.get('domain') or None, 'address': m['address'], 'public_key': m['public_key'],
                            'agent': link_agent if kind == 'link' else (agents is None or m['host'] in agents),
                            'probe': (how or {}).get(m['host'], 'icmp')}
    edges = sorted({tuple(p.split('\n')) for p in sfnet.pairs(network)} & {tuple(sorted((a, b))) for a in nodes for b in nodes if a < b})
    ctl = network.get('controller')
    pairs = [e for e in edges if ctl in e]
    return {'network': 'sfnet', 'nodes': nodes, 'edges': edges, 'pairs': pairs}


def probes_of(ring: dict, name: str) -> list[str]:
    """The peers this node's probe measures: those it is the caller for, those whose other end runs no probe, and those it shares a
    pair with that only a learning relay can carry (both ends steer such a pair, so both probe it)."""
    nodes, out = ring['nodes'], []
    me = nodes.get(name)
    if me is None or me.get('agent') is False:
        return []
    for a, b in ring.get('edges') or []:
        if name not in (a, b):
            continue
        other = b if a == name else a
        if other not in nodes:
            continue
        if caller_of(me, nodes[other]) == name or nodes[other].get('agent') is False or learns(ring, me, nodes[other]):
            out.append(other)
    return sorted(out)


ENDPOINT = re.compile(r'(?:\[([0-9a-fA-F:.]{2,45})\]|([0-9]{1,3}(?:\.[0-9]{1,3}){3})):([0-9]{1,5})')


def endpoint_ok(text) -> bool:
    """address:port or [address]:port, an IP address and a port 1 to 65535: what `wg set ... endpoint` is given."""
    m = ENDPOINT.fullmatch(str(text or ''))
    if not m or not 1 <= int(m[3]) <= 65535:
        return False
    try:
        ipaddress.ip_address(m[1] or m[2])
    except ValueError:
        return False
    return True


def agent_conf(ring: dict, name: str, iface: str, state: str = STATE_FILE, policy: dict | None = None, steer: dict | None = None,
               steer_file: str | None = None) -> str:
    """storageforge-path's configuration for this node: who it is, its interface, its mode, how often and after how many misses,
    where its state goes, and one line per peer it probes (key, address, how, name). How is the peer's 'probe': icmp, or tcp:PORT
    for a peer whose rules drop echo. The last line is the SHA-256 of the lines before it; the probe writes it into its state, so a
    reading tells whether the configuration in use is the one wanted. A peer whose name the probe cannot carry is left out
    (unprobed(): the controller says so).

    steer: {peer: {'direct': 'address:port', 'underlay': 'icmp' | None, 'via': [(relay, 'address:port'), ...]}}, from a signed
    paths file, for the pairs this node is the caller of: with it the mode is steer, and per peer a path line (its direct endpoint,
    whether its underlay address answers a ping) and one via line per relay, primary first. Without it, observe: nothing switches.
    A pair only a learning relay can carry is {'learn': True, 'via': [...]}, for either end: one learn line per relay, primary first;
    with 'anchor' (this end's role) and 'direct' (the other end's own endpoint, None when either end has none), a learnhow line too.

    steer_file: where the node itself keeps those lines (steer_text()), written by whatever took the signed paths on the node and
    verified them (the storage network's pull script), read again each round. With it the mode is steer too, and the probe steers
    for the pairs that file names; while it is missing or names none, nothing switches."""
    pol = policy_of(policy)
    if not IFACE.fullmatch(iface) or not NAME.fullmatch(name) or not state.startswith('/'):
        raise RingError('the probe needs a node name, an interface name and an absolute state path')
    if steer_file is not None and not (steer_file.startswith('/') and '..' not in steer_file and re.fullmatch(r'[A-Za-z0-9_./-]{2,200}', steer_file)):
        raise RingError('the steer file is an absolute path')
    nodes, keyed = ring['nodes'], []
    probed = probes_of(ring, name)
    for peer in sorted(steer or {}):
        if peer not in probed and peer in nodes and peer != name:
            probed.append(peer)            # the signed paths name this node the caller: it probes the peer it steers for
    for peer in sorted(probed):
        p = nodes[peer]
        if not (NAME.fullmatch(peer) and p.get('address') and sfnet.WGKEY.fullmatch(p.get('public_key') or '')):
            continue
        how = p.get('probe') if isinstance(p.get('probe'), str) and HOW.fullmatch(p['probe']) else 'icmp'
        keyed.append((peer, p['public_key'], f'peer {p["public_key"]} {ipaddress.ip_address(p["address"])} {how} {peer}'))
    paths = []
    for peer, key, _ in keyed:
        want = (steer or {}).get(peer)
        if isinstance(want, dict) and want.get('learn'):
            paths += _learn_lines(key, peer, name, want)
            continue
        if not isinstance(want, dict) or not endpoint_ok(want.get('direct')):
            continue
        vias = [(r, ep) for r, ep in want.get('via') or [] if r != peer and r != name and NAME.fullmatch(str(r)) and endpoint_ok(ep)]
        if not vias:
            continue
        paths.append(f'path {key} {want["direct"]} {"icmp" if want.get("underlay") == "icmp" else "none"}')
        paths += [f'via {key} {ep} {r}' for r, ep in vias]
    mode = 'steer' if paths or steer_file else 'observe'
    head = ('# storageforge-path: written from the signed paths. It probes, and steers the peers it is the caller of through '
            'their relays when the direct path is down' if paths else
            '# storageforge-path: written by the controller. It probes, and steers the peers it is the caller of through their relays '
            'when the direct path is down, as the signed paths it took last say' if steer_file else
            '# storageforge-path: written by the controller. Observe only: it probes and writes what it saw, and switches nothing')
    lines = [head, f'self {name}', f'iface {iface}', f'mode {mode}', f'every {pol["probe_every"]}', f'misses {pol["misses"]}',
             f'state {state}']
    if mode == 'steer':
        lines += [f'backoff {" ".join(str(x) for x in pol["trial_backoff"])}', f'upafter {pol["up_after"]}']
    if steer_file:
        lines.append(f'paths {steer_file}')
    lines += [line for _, _, line in keyed] + paths
    text = '\n'.join(lines) + '\n'
    return text + f'conf {conf_sha(text)}\n'


def learn_direct_ok(ep) -> bool:
    """Whether an endpoint may be tried as a learning pair's direct path: an endpoint_ok() on no relay port of either network."""
    return endpoint_ok(ep) and not any(lo <= int(str(ep).rsplit(':', 1)[1]) <= hi for lo, hi in RELAY_PORTS.values())


def _learn_lines(key: str, peer: str, me: str | None, want: dict) -> list[str]:
    """The learn lines of a pair only a learning relay can carry: one per relay, primary first; then, when the paths give this end
    its role, its learnhow line: the role, and the other end's own endpoint to try the direct path at (- for none)."""
    out = [f'learn {key} {ep} {r}' for r, ep in want.get('via') or []
           if r != peer and r != me and NAME.fullmatch(str(r)) and endpoint_ok(ep)]
    if out and 'anchor' in want:
        d = want.get('direct')
        out.append(f'learnhow {key} {"anchor" if want["anchor"] else "roam"} {d if learn_direct_ok(d) else "-"}')
    return out


def steer_lines(ring: dict, steer: dict | None) -> list[str]:
    """The path and via lines of a steer (as agent_conf takes it), by the callee's key from the ring, and the learn lines of a pair
    only a learning relay can carry, by the other end's key: what a steer file holds."""
    out = []
    for peer in sorted(steer or {}):
        p, want = ring['nodes'].get(peer) or {}, steer[peer]
        key = p.get('public_key') or ''
        if sfnet.WGKEY.fullmatch(key) and isinstance(want, dict) and want.get('learn'):
            out += _learn_lines(key, peer, None, want)
            continue
        if not (sfnet.WGKEY.fullmatch(key) and isinstance(want, dict) and endpoint_ok(want.get('direct'))):
            continue
        vias = [(r, ep) for r, ep in want.get('via') or [] if r != peer and NAME.fullmatch(str(r)) and endpoint_ok(ep)]
        if vias:
            out.append(f'path {key} {want["direct"]} {"icmp" if want.get("underlay") == "icmp" else "none"}')
            out += [f'via {key} {ep} {r}' for r, ep in vias]
    return out


def steer_text(lines: list[str], seq: int, expires: int, made_by: str = 'the controller') -> str:
    """A steer file: the signed paths' seq and expiry, then the path and via lines the probe reads (agent_conf steer_file)."""
    return (f'# storageforge-path steer file, written by {made_by} from signed paths it verified. Read by the path probe each round\n'
            f'seq {int(seq)}\nexpires {int(expires)}\n' + ''.join(f'{line}\n' for line in lines))


def unprobed(ring: dict) -> list[str]:
    """The nodes whose name the probe cannot carry (NAME): they run no probe and no peer probes them, so their pairs stay unknown."""
    return sorted(n for n in ring['nodes'] if not NAME.fullmatch(n))


def conf_sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def conf_id(conf: str) -> str | None:
    """The SHA-256 an agent_conf() ends with, which the probe writes into its state."""
    last = conf.rstrip('\n').rsplit('\n', 1)[-1]
    return last[5:] if last.startswith('conf ') and re.fullmatch(r'[0-9a-f]{64}', last[5:]) else None


# ── the probe's state ────────────────────────────────────────────────
def _int(v, lo: int = 0, hi: int = 1 << 62) -> int | None:
    return v if type(v) is int and lo <= v <= hi else None


def parse_state(raw) -> dict | None:
    """A probe's state file (text or already parsed), checked: None when it is not one. Every value is checked, so a reading that
    carries it cannot put anything else in a page."""
    if isinstance(raw, (str, bytes)):
        try:
            raw = json.loads(raw or b'')
        except ValueError:
            return None
    if not isinstance(raw, dict) or raw.get('format') != 1 or not isinstance(raw.get('peers'), dict) or len(raw['peers']) > MAX_PEERS:
        return None
    me, iface, mode, conf = raw.get('self'), raw.get('iface'), raw.get('mode'), raw.get('conf')
    written, every = _int(raw.get('written')), _int(raw.get('every'), 1, 3600)
    if not (isinstance(me, str) and NAME.fullmatch(me) and isinstance(iface, str) and IFACE.fullmatch(iface) and mode in ('observe', 'steer')
            and isinstance(conf, str) and re.fullmatch(r'[0-9a-f]{64}|', conf) and written is not None and every is not None):
        return None
    peers = {}
    for name, p in raw['peers'].items():
        if not (isinstance(name, str) and NAME.fullmatch(name) and isinstance(p, dict)):
            return None
        st, since, misses, tested = p.get('state'), _int(p.get('since')), _int(p.get('misses'), 0, 1 << 20), _int(p.get('tested_at'))
        rtt, hs, rx = p.get('rtt_ms'), _int(p.get('handshake')), p.get('rx')
        via = p.get('via')
        if st not in STATES or since is None or misses is None or tested is None or hs is None \
                or not (rtt is None or _int(rtt, 0, 600000) is not None) or not (rx is None or _int(rx) is not None) \
                or p.get('mode') not in ('direct', 'relay') or not (via is None or (isinstance(via, str) and len(via) <= 80)) \
                or not isinstance(p.get('switches', []), list):
            return None
        peers[name] = {'state': st, 'since': since, 'misses': misses, 'rtt_ms': rtt, 'tested_at': tested, 'handshake': hs, 'rx': rx,
                       'mode': p['mode'], 'via': via, 'switches': [s for s in p.get('switches', [])[:20] if isinstance(s, dict)]}
    out = {'format': 1, 'agent': _int(raw.get('agent'), 1, 999) or 1, 'self': me, 'iface': iface, 'mode': mode, 'conf': conf,
           'written': written, 'every': every, 'peers': peers}
    sp = raw.get('paths')
    if isinstance(sp, dict):
        # the signed paths the probe steers by: their seq and expiry (0 for none taken yet)
        out['paths'] = {'seq': _int(sp.get('seq')) or 0, 'expires': _int(sp.get('expires')) or 0}
    return out


def judge(state: str, misses: int, since: int, rx_before: int, ok: bool, rx: int, now: int, most: int) -> tuple[str, int, int]:
    """One probe's verdict on one peer, as AGENT's judge() gives it (the two are held to the same VECTORS): up at any answer; down
    after `most` probes in a row unanswered while nothing came in from the peer either (its rx bytes did not grow); else as it was.
    rx is -1 when wg gave none."""
    if ok:
        return 'up', 0, since if state == 'up' else now
    if 0 <= rx_before < rx:
        return state, 0, since
    misses += 1
    if misses >= most and state != 'down':
        return 'down', misses, now
    return state, misses, since


# (name, the probes: (answered, rx bytes, now), and what judge() gives after each: (state, misses, since)). From unknown, 0 misses,
# since the first probe's time, no rx before; 3 misses at most.
VECTORS = (
    ('an answer: up', [(1, 100, 10)], [('up', 0, 10)]),
    ('three unanswered with nothing in: down at the third', [(1, 100, 10), (0, 100, 12), (0, 100, 14), (0, 100, 16), (0, 100, 18)],
     [('up', 0, 10), ('up', 1, 10), ('up', 2, 10), ('down', 3, 16), ('down', 4, 16)]),
    ('two unanswered, then an answer: never down', [(1, 100, 10), (0, 100, 12), (0, 100, 14), (1, 200, 16)],
     [('up', 0, 10), ('up', 1, 10), ('up', 2, 10), ('up', 0, 10)]),
    ('unanswered but its bytes come in: not down', [(1, 100, 10), (0, 150, 12), (0, 200, 14), (0, 250, 16), (0, 300, 18)],
     [('up', 0, 10), ('up', 0, 10), ('up', 0, 10), ('up', 0, 10), ('up', 0, 10)]),
    ('bytes stop coming in: down three probes later', [(1, 100, 10), (0, 150, 12), (0, 150, 14), (0, 150, 16), (0, 150, 18)],
     [('up', 0, 10), ('up', 0, 10), ('up', 1, 10), ('up', 2, 10), ('down', 3, 18)]),
    ('down, then an answer: up again since then', [(0, 0, 10), (0, 0, 12), (0, 0, 14), (1, 50, 16)],
     [('unknown', 1, 10), ('unknown', 2, 10), ('down', 3, 14), ('up', 0, 16)]),
    ('no wg reading (rx -1): only answers count', [(0, -1, 10), (0, -1, 12), (0, -1, 14)],
     [('unknown', 1, 10), ('unknown', 2, 10), ('down', 3, 14)]),
)



def steer(mode: str, via: int, state: str, now: int, next_trial: int, backoff_i: int, hold_until: int, alive: str, rerank: bool,
          backoff: list[int], up_after: int) -> tuple[str, int, str, int, int, int]:
    """One round's decision for a pair its caller steers, as AGENT's decide() gives it (both held to STEER_VECTORS). mode direct or
    relay; via the index of the relay in use among the pair's relays (primary first), -1 when direct or when its relay was taken out;
    state what judge() says of the path in use; alive one 0 or 1 per relay, 0 for one whose own leg is known dead here; rerank the
    signed paths put another relay first since the last round. Returns (action, relay index, cause, next_trial, backoff_i,
    hold_until): action stay, relay (to that index), direct, or trial (try the direct path now, trial_after says what then).

    Direct and down: the first relay not known dead, the trial-return due after the backoff (one step further when direct had not
    held up_after since the last return). Relayed and down: the next relay not known dead after this one; none left (the callee
    itself is down, most likely): direct again, and it rests there for the backoff before it tries a relay again, one step further
    on each time, so a callee that is off costs a switch every 15 minutes at most rather than one every few seconds. Relayed and up:
    the signed paths' new primary when they put another first, else a trial once it is due."""
    last = len(backoff) - 1
    n = len(alive)
    if mode == 'direct':
        if state == 'down' and next_trial > now:
            return 'stay', -1, 'resting', next_trial, backoff_i, hold_until
        if state == 'down':
            j = next((j for j in range(n) if alive[j] == '1'), None)
            if j is None:
                return 'stay', -1, 'no-candidate', next_trial, backoff_i, hold_until
            if hold_until > 0:
                backoff_i = min(backoff_i + 1, last)
            return 'relay', j, 'down', now + backoff[backoff_i], backoff_i, 0
        if hold_until > 0 and now >= hold_until:
            return 'stay', -1, 'held', 0, 0, 0
        return 'stay', -1, '-', next_trial, backoff_i, hold_until
    if state == 'down':
        j = next((j for j in range(max(via + 1, 0), n) if alive[j] == '1'), None)
        if j is not None:
            return 'relay', j, 'relay-down', next_trial, backoff_i, hold_until
        return 'direct', -1, 'exhausted', now + backoff[backoff_i], backoff_i, now + up_after
    if rerank and via != 0 and n and alive[0] == '1':
        return 'relay', 0, 'rerank', next_trial, backoff_i, hold_until
    if now >= next_trial:
        return 'trial', via, 'due', next_trial, backoff_i, hold_until
    return 'stay', via, '-', next_trial, backoff_i, hold_until


def learn_slot(every: int, misses: int = DEFAULTS['misses']) -> int:
    """The seconds of a learning pair's slot for a probe that measures every `every` seconds and calls a path down after `misses`
    unanswered probes, as AGENT's LSLOT: SLOT_ROUNDS rounds, never less than LEARN_MIN_SLOT, and longer than it takes to call a path
    down after a move and wait out a trial of the other end's (learn_decide), so the roaming end moves on at the end of each slot."""
    return max(every * SLOT_ROUNDS, every * (misses + 2) + learn_window(every), LEARN_MIN_SLOT)


def learn_dwell(anchor: bool, n: int, slot: int, every: int) -> int:
    """How long an end of a learning pair stays on a relay that is down before it moves on: a slot for the roaming end, n + 1 of
    them (each a round longer, for the rounds the roaming end may take to see its slot end) for the anchor. Any stay of the anchor
    then holds n whole stays of the roaming end, one on each relay, so the two meet on the anchor's relay if it works, whatever the
    time on either end."""
    return (n + 1) * (slot + every) if anchor else slot


def learn_window(every: int) -> int:
    """The seconds a trial of a learning pair's direct path lasts on each end: at least LEARN_TRIAL, and four probe rounds."""
    return max(LEARN_TRIAL, 4 * every)


def learn_due(ent: int, step: int, backoff: list[int]) -> int:
    """When a learning pair that left its direct path at ent (its own clock) tries it again for the step-th time (0 first): the
    backoff's steps summed, the last one again for every step past it. Both ends left the path within a probe round of each other,
    so both reach this within a round of each other."""
    t, last = ent, len(backoff) - 1
    for i in range(min(step, LEARN_MAX_STEP) + 1):
        t += backoff[min(i, last)]
    return t


def learn_next(ent: int, step: int, now: int, backoff: list[int]) -> int:
    """The step after a failed trial: one on, and past every due time already gone by (a trial held up, by a relay down or one of
    the ends coming late, is not made up for by trials one after the other). Both ends count from their own ent, so both skip
    alike."""
    k = min(step + 1, LEARN_MAX_STEP)
    while k < LEARN_MAX_STEP and learn_due(ent, k, backoff) <= now:
        k += 1
    return k


def learn_hold(n: int, every: int, misses: int = DEFAULTS['misses']) -> int:
    """The seconds a path drill holds a learning pair on one of its paths: long enough for the roaming end to come round to it
    (n slots and a round each), and a slot and a WireGuard handshake more."""
    slot = learn_slot(every, misses)
    return n * (slot + every) + slot + 15


def learn_anchor(caller: str, callee: str, link: str | None = None) -> str:
    """The anchor of a learning pair: the callee, unless that is the controller's link (which runs no path drill), then the caller."""
    return caller if callee == link else callee


def learn_decide(mode: str, cur: int, state: str, since: int, now: int, n: int, slot: int, arrived: int, anchor: bool, every: int,
                 window: int) -> tuple[str, int, str]:
    """One round's choice of relay for a pair only a learning relay can carry, on either end, as AGENT's learn_decide() gives it (both
    held to LEARN_VECTORS). mode direct or relay; cur the index of its relay among the pair's relays (-1 when direct, or when its relay
    was taken out); state what judge() says of the path in use, and since when; n how many relays; arrived when it came to the path it
    is on (its own clock); anchor its role. Returns (action, relay index, cause): stay, or relay (to that index). Direct and down: the
    primary, on both ends at once. On a relay and down for a trial's window (the other end may be trying the direct path alone, and
    is back within it): the next relay once it has stayed learn_dwell() there, the roaming end after a slot and the anchor after
    n + 1, so two ends that lost each other meet again with no clock in common. A time before arrived or since (the clock was set
    back) counts as a wait over."""
    if n <= 0:
        return 'stay', -1, 'no-candidate'
    if mode != 'relay':
        return ('relay', 0, 'down') if state == 'down' else ('stay', -1, '-')
    if cur < 0:
        return 'relay', 0, 'withdrawn'
    if state == 'down':
        stayed, gone = now - arrived, now - since
        if (stayed < 0 or stayed >= learn_dwell(anchor, n, slot, every)) and (gone < 0 or gone >= window) and (cur + 1) % n != cur:
            return 'relay', (cur + 1) % n, 'relay-down'
    return 'stay', cur, '-'


def learn_trial(mode: str, state: str, met: int, now: int, seen: bool, direct: bool, ent: int, step: int, ts: int, hu: int,
                backoff: list[int], up_after: int, window: int, settle: int) -> tuple[str, str, int, int, int, int]:
    """One round's trial of a learning pair's direct path, on either end, as AGENT's learn_trial() gives it (both held to
    LEARN_TRIAL_VECTORS). mode direct, relay or trial (pointed at the other end's own endpoint for a trial); state what judge() says
    of the path in use, and since when; seen a probe of this round was answered while WireGuard had the other end at its own
    endpoint; met when the pair first worked on the relay it is on (0: not yet), whichever ups and downs came after; direct whether that endpoint is known (with none, no trial); ent when the pair left its direct path, step how many
    trials since then failed, ts when the trial under way began, hu until when a direct path it went back to must hold (0: it held).
    Returns (action, cause, ent, step, ts, hu): stay, trial (point at the other end's endpoint now), direct, or relay (back to the
    relay it was on, or for a direct path down, to the primary).

    In a trial: seen, direct, and it must hold up_after; window seconds with nothing seen, back to the relay and a step further on.
    Relayed: seen (WireGuard found the other end at its own endpoint by itself), direct; up, met settle seconds ago (both ends see
    their relay come up within a round of each other) and due (learn_due), a trial. The settle counts from the meeting, not from the
    last up: a trial of the other end alone takes this end's relay down for a window, and a settle counted from the up after it would
    put this end's trial off again and again, the two ends' trials never together. Direct and down: to the relay, ent now, and a step
    further on when it had not held; up and held, the steps start again."""
    if mode == 'trial':
        if seen:
            return 'direct', 'trial', ent, step, 0, now + up_after
        if now < ts or now - ts >= window:
            return 'relay', 'trial-failed', ent, learn_next(ent, step, now, backoff), 0, 0
        return 'stay', '-', ent, step, ts, hu
    if mode == 'relay':
        if seen and direct:
            return 'direct', 'roamed', ent, step, 0, now + up_after
        if state == 'up' and direct and met > 0 and now - met >= settle and now >= learn_due(ent, step, backoff):
            return 'trial', 'due', ent, step, now, hu
        return 'stay', '-', ent, step, ts, hu
    if state == 'down':
        return 'relay', 'down', now, min(step + 1, LEARN_MAX_STEP) if hu > 0 else step, 0, 0
    if hu > 0 and now >= hu and state == 'up':
        return 'stay', 'held', ent, 0, 0, 0
    return 'stay', '-', ent, step, ts, hu


# (name, (mode, cur, state, since, now, n, arrived, anchor), what learn_decide() gives) with a slot of LEARN_SLOT s, a round of
# LEARN_EVERY s and a trial window of LEARN_WINDOW s
LEARN_SLOT, LEARN_EVERY, LEARN_WINDOW = 30, 2, 12
LEARN_VECTORS = (
    ('direct and up: nothing', ('direct', -1, 'up', 900, 1000, 2, 0, 0), ('stay', -1, '-')),
    ('direct, not measured yet: nothing', ('direct', -1, 'unknown', 1000, 1000, 2, 0, 1), ('stay', -1, '-')),
    ('direct and down: the primary', ('direct', -1, 'down', 1010, 1010, 2, 0, 0), ('relay', 0, 'down')),
    ('direct and down, the anchor too: the primary at once', ('direct', -1, 'down', 1010, 1010, 2, 1005, 1), ('relay', 0, 'down')),
    ('direct and down, no relay: it stays', ('direct', -1, 'down', 1010, 1010, 0, 0, 0), ('stay', -1, 'no-candidate')),
    ('on the primary and up: it stays', ('relay', 0, 'up', 1010, 1030, 2, 0, 0), ('stay', 0, '-')),
    ('the roaming end, down within its slot: it waits', ('relay', 0, 'down', 1008, 1029, 2, 1000, 0), ('stay', 0, '-')),
    ('the roaming end, down at the end of its slot: the next relay', ('relay', 0, 'down', 1008, 1030, 2, 1000, 0), ('relay', 1, 'relay-down')),
    ('the roaming end on the last relay: round to the first', ('relay', 2, 'down', 1008, 1030, 3, 1000, 0), ('relay', 0, 'relay-down')),
    ('the anchor, down a slot on: it stays', ('relay', 0, 'down', 1008, 1030, 2, 1000, 1), ('stay', 0, '-')),
    ('the anchor, down just short of n + 1 slots: it stays', ('relay', 0, 'down', 1008, 1095, 2, 1000, 1), ('stay', 0, '-')),
    ('the anchor, down n + 1 slots on: the next relay', ('relay', 0, 'down', 1008, 1096, 2, 1000, 1), ('relay', 1, 'relay-down')),
    ('a relay it has long been on, just down: it waits out a trial of the other end', ('relay', 1, 'down', 8995, 9000, 2, 1000, 1),
     ('stay', 1, '-')),
    ('down for a trial window: the next relay, either end', ('relay', 1, 'down', 8988, 9000, 2, 1000, 1), ('relay', 0, 'relay-down')),
    ('the clock set back past its arrival: a wait over', ('relay', 0, 'down', 1008, 900, 2, 1000, 1), ('relay', 1, 'relay-down')),
    ('its relay taken out of the paths: the primary', ('relay', -1, 'up', 1010, 1020, 2, 1000, 0), ('relay', 0, 'withdrawn')),
    ('one relay, down: it stays there', ('relay', 0, 'down', 1008, 5000, 1, 1000, 0), ('stay', 0, '-')),
)

# (name, (mode, state, met, now, seen, direct, ent, step, ts, hu), what learn_trial() gives), with LEARN_BACKOFF, LEARN_UP, a window
# of LEARN_WINDOW s and a settle of LEARN_SLOT s
LEARN_BACKOFF, LEARN_UP = [60, 120, 300, 900], 180
LEARN_TRIAL_VECTORS = (
    ('direct and up: nothing', ('direct', 'up', 900, 1000, 0, 1, 0, 0, 0, 0), ('stay', '-', 0, 0, 0, 0)),
    ('direct and down: to the relay, counted from now', ('direct', 'down', 994, 1000, 0, 1, 0, 0, 0, 0), ('relay', 'down', 1000, 0, 0, 0)),
    ('relayed and up, before the first trial is due', ('relay', 'up', 1010, 1059, 0, 1, 1000, 0, 0, 0), ('stay', '-', 1000, 0, 0, 0)),
    ('relayed and up, the first trial due a minute on', ('relay', 'up', 1010, 1060, 0, 1, 1000, 0, 0, 0), ('trial', 'due', 1000, 0, 1060, 0)),
    ('due, but met on the relay only just: it waits until both ends have seen it up', ('relay', 'up', 1040, 1060, 0, 1, 1000, 0, 0, 0),
     ('stay', '-', 1000, 0, 0, 0)),
    ('due, not met on the relay yet: no trial', ('relay', 'up', 0, 5000, 0, 1, 1000, 0, 0, 0), ('stay', '-', 1000, 0, 0, 0)),
    ('due, met long ago and up again after a trial of the other end alone: a trial', ('relay', 'up', 1010, 1300, 0, 1, 1000, 1, 0, 0),
     ('trial', 'due', 1000, 1, 1300, 0)),
    ('relayed but down: no trial, whatever is due', ('relay', 'down', 1100, 1200, 0, 1, 1000, 0, 0, 0), ('stay', '-', 1000, 0, 0, 0)),
    ('relayed, no endpoint of the other end known: no trial', ('relay', 'up', 1010, 5000, 0, 0, 1000, 0, 0, 0), ('stay', '-', 1000, 0, 0, 0)),
    ('in a trial, nothing seen yet: it goes on', ('trial', 'unknown', 1060, 1070, 0, 1, 1000, 0, 1060, 0), ('stay', '-', 1000, 0, 1060, 0)),
    ('in a trial, an answer from the other end itself: direct, to hold', ('trial', 'unknown', 1060, 1064, 1, 1, 1000, 0, 1060, 0),
     ('direct', 'trial', 1000, 0, 0, 1244)),
    ('in a trial, the window over with nothing: back, a step on', ('trial', 'down', 1066, 1072, 0, 1, 1000, 0, 1060, 0),
     ('relay', 'trial-failed', 1000, 1, 0, 0)),
    ('the second trial: two minutes after the first was due', ('relay', 'up', 1100, 1180, 0, 1, 1000, 1, 0, 0), ('trial', 'due', 1000, 1, 1180, 0)),
    ('the fifth and every one after: 15 minutes apart', ('relay', 'up', 1100, 3280, 0, 1, 1000, 4, 0, 0), ('trial', 'due', 1000, 4, 3280, 0)),
    ('not before then', ('relay', 'up', 1100, 3279, 0, 1, 1000, 4, 0, 0), ('stay', '-', 1000, 4, 0, 0)),
    ('relayed, WireGuard found the other end at its own endpoint: direct', ('relay', 'up', 1010, 1030, 1, 1, 1000, 2, 0, 0),
     ('direct', 'roamed', 1000, 2, 0, 1210)),
    ('direct, held long enough: the steps start again', ('direct', 'up', 1064, 1244, 0, 1, 1000, 3, 0, 1244), ('stay', 'held', 1000, 0, 0, 0)),
    ('direct, down before it held: to the relay, a step further on', ('direct', 'down', 1094, 1100, 0, 1, 1000, 1, 0, 1244),
     ('relay', 'down', 1100, 2, 0, 0)),
    ('a trial held up past the next due time: its step skips that one, no trial after trial',
     ('trial', 'down', 1300, 1312, 0, 1, 1000, 0, 1300, 0), ('relay', 'trial-failed', 1000, 2, 0, 0)),
    ('a trial whose clock went back: over', ('trial', 'unknown', 1060, 1000, 0, 1, 900, 0, 1060, 0), ('relay', 'trial-failed', 900, 1, 0, 0)),
)


def trial_after(passed: bool, now: int, backoff_i: int, backoff: list[int], up_after: int) -> tuple[str, int, int, int]:
    """(mode, next_trial, backoff_i, hold_until) after a trial of the direct path (or its underlay ping, which failed): passed, the
    pair is direct and held for up_after; failed, it stays relayed and the next trial is one backoff step further on."""
    if passed:
        return 'direct', 0, backoff_i, now + up_after
    backoff_i = min(backoff_i + 1, len(backoff) - 1)
    return 'relay', now + backoff[backoff_i], backoff_i, 0


# (name, one decision's input: (mode, via, state, now, next_trial, backoff_i, hold_until, alive, rerank), what steer() gives), with
# trial_backoff [60, 120, 300, 900] and up_after 180; and (name, (passed, now, backoff_i), what trial_after() gives).
STEER_BACKOFF, STEER_UP = [60, 120, 300, 900], 180
STEER_VECTORS = (
    ('direct and up: nothing', ('direct', -1, 'up', 1000, 0, 0, 0, '11', 0), ('stay', -1, '-', 0, 0, 0)),
    ('direct and down: the primary, a trial in a minute', ('direct', -1, 'down', 1000, 0, 0, 0, '11', 0), ('relay', 0, 'down', 1060, 0, 0)),
    ('direct and down, the primary\'s own leg dead: the backup', ('direct', -1, 'down', 1000, 0, 0, 0, '01', 0), ('relay', 1, 'down', 1060, 0, 0)),
    ('direct and down, every relay dead: it stays', ('direct', -1, 'down', 1000, 0, 0, 0, '00', 0), ('stay', -1, 'no-candidate', 0, 0, 0)),
    ('direct and down, no relay at all: it stays', ('direct', -1, 'down', 1000, 0, 0, 0, '', 0), ('stay', -1, 'no-candidate', 0, 0, 0)),
    ('down again before the return held: the backoff steps on', ('direct', -1, 'down', 1000, 0, 1, 1100, '11', 0), ('relay', 0, 'down', 1300, 2, 0)),
    ('the return held: the backoff starts again', ('direct', -1, 'up', 1200, 0, 2, 1100, '11', 0), ('stay', -1, 'held', 0, 0, 0)),
    ('relayed and the relay goes down: the backup', ('relay', 0, 'down', 1000, 1060, 0, 0, '11', 0), ('relay', 1, 'relay-down', 1060, 0, 0)),
    ('relayed, down, the next relay dead: the one after', ('relay', 0, 'down', 1000, 1060, 0, 0, '101', 0), ('relay', 2, 'relay-down', 1060, 0, 0)),
    ('relayed, down, no relay left: direct again, resting there', ('relay', 1, 'down', 1000, 1060, 0, 0, '11', 0),
     ('direct', -1, 'exhausted', 1060, 0, 1180)),
    ('direct, down and resting: it stays', ('direct', -1, 'down', 1030, 1060, 0, 1180, '11', 0), ('stay', -1, 'resting', 1060, 0, 1180)),
    ('the rest over, still down: a relay again, the backoff one step on', ('direct', -1, 'down', 1060, 1060, 0, 1180, '11', 0),
     ('relay', 0, 'down', 1180, 1, 0)),
    ('rested, then up and held: the backoff starts again', ('direct', -1, 'up', 1200, 1150, 1, 1190, '11', 0), ('stay', -1, 'held', 0, 0, 0)),
    ('its relay taken out: the first one left', ('relay', -1, 'down', 1000, 1060, 0, 0, '11', 0), ('relay', 0, 'relay-down', 1060, 0, 0)),
    ('relayed and up, a trial not due: nothing', ('relay', 0, 'up', 1000, 1060, 0, 0, '11', 0), ('stay', 0, '-', 1060, 0, 0)),
    ('relayed and up, a trial due', ('relay', 0, 'up', 1060, 1060, 0, 0, '11', 0), ('trial', 0, 'due', 1060, 0, 0)),
    ('relayed on the backup, the paths put another first: to it', ('relay', 1, 'up', 1000, 1060, 0, 0, '11', 1), ('relay', 0, 'rerank', 1060, 0, 0)),
    ('relayed, a new primary whose own leg is dead: it stays', ('relay', 1, 'up', 1000, 1060, 0, 0, '01', 1), ('stay', 1, '-', 1060, 0, 0)),
)
TRIAL_VECTORS = (
    ('the trial passes: direct, held for up_after', (1, 1060, 0), ('direct', 0, 0, 1240)),
    ('the trial fails: two minutes to the next', (0, 1060, 0), ('relay', 1180, 1, 0)),
    ('it fails again and again: 5 minutes, then 15, then 15', (0, 1180, 1), ('relay', 1480, 2, 0)),
    ('and at the last step it stays there', (0, 2000, 3), ('relay', 2900, 3, 0)),
)

AGENT = r"""#!/usr/bin/env bash
# storageforge-path: written by StorageForge. Probes each peer of its network over the tunnel every few seconds and writes what it saw.
# In observe mode it changes nothing: no endpoint, no route, no rule. In steer mode (its configuration made from a signed paths file,
# or naming a steer file that whatever verified the signed paths on this node wrote) it also steers the peers it is the caller of:
# when the direct path is down it points the peer's endpoint at a relay (wg set ... endpoint), walks the relays primary first,
# skipping one whose own leg it knows is dead, and tries the direct path again on a backoff. A pair with both ends behind NAT (learn
# lines) is steered from both ends to a learning relay, with a keepalive towards it; the two ends find each other again on its
# relays at two paces (its learnhow line gives its role) and try their direct path again on the backoff, with no clock in common.
# A drill (the force file, root's, which expires by itself) holds one pair on one path for a while. It never changes a peer's
# allowed addresses, a route or a rule.
#   storageforge-path [run]       probe for ever (STORAGEFORGE_PATH_ONCE=1: one round)
#   storageforge-path judge [N]   read "answered rx now" lines and print "state misses since" after each (the test vectors)
#   storageforge-path decide "BACKOFF" UPAFTER
#                                 read steering inputs and print the decisions (the test vectors): "mode via state now next_trial
#                                 backoff_i hold_until alive rerank", or "trial passed now backoff_i"
#   storageforge-path learn SLOT EVERY WINDOW
#                                 read "mode cur state since now n arrived anchor" lines and print a learning pair's relays (vectors)
#   storageforge-path learntrial "BACKOFF" UPAFTER WINDOW SETTLE
#                                 read "mode state since now seen direct ent step ts hu" lines and print its trials (the vectors)
#   storageforge-path state       print the state file
#   storageforge-path version
set -u
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PATH_VERSION=@VERSION@
CONF=${STORAGEFORGE_PATH_CONF:-@CONF@}
FORCE=${STORAGEFORGE_PATH_FORCE:-@FORCE@}
MAXSTEER=@MAXSTEER@
NAME_RE='^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$'
KEY_RE='^[A-Za-z0-9+/]{43}=$'
ADDR_RE='^[0-9a-fA-F.:]{2,45}$'
EP_RE='^(\[[0-9a-fA-F:.]{2,45}\]|[0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]{1,5}$'
LEGDEAD=300                       # a relay's own leg is dead here when its handshake is older than this
LKEEP=@KEEPALIVE@                  # the keepalive an end of a learning pair keeps towards its relay, so its NAT keeps the way open

say() { printf 'storageforge-path: %s\n' "$*" >&2; }

# One probe's verdict on one peer: up at any answer; down after MAX probes in a row unanswered while nothing came in from the peer
# either (its rx bytes did not grow); else as it was. ringpath.judge is the same, and both are held to ringpath.VECTORS.
judge() { # state misses since rx_before answered rx now max
  local state=$1 misses=$2 since=$3 orx=$4 ok=$5 rx=$6 now=$7 max=$8
  if [[ $ok == 1 ]]; then
    misses=0
    [[ $state == up ]] || { state=up; since=$now; }
  elif (( orx >= 0 && rx > orx )); then
    misses=0
  else
    misses=$((misses + 1))
    if (( misses >= max )) && [[ $state != down ]]; then state=down; since=$now; fi
  fi
  printf '%s %s %s\n' "$state" "$misses" "$since"
}

judge_lines() { # the vectors: from unknown, no rx before, since the first time given
  local max=${1:-3} state=unknown misses=0 since= orx=-1 ok rx now
  while read -r ok rx now; do
    [[ $ok =~ ^[01]$ && $rx =~ ^-?[0-9]+$ && $now =~ ^[0-9]+$ ]] || { say "not a probe line: $ok $rx $now"; return 1; }
    [[ -n $since ]] || since=$now
    read -r state misses since < <(judge "$state" "$misses" "$since" "$orx" "$ok" "$rx" "$now" "$max")
    printf '%s %s %s\n' "$state" "$misses" "$since"
    orx=$rx
  done
}

# One round's decision for a pair this node steers: ringpath.steer is the same, and both are held to ringpath.STEER_VECTORS.
# Prints "action relay-index cause next_trial backoff_i hold_until"; action is stay, relay, direct or trial.
decide() { # mode via state now next_trial backoff_i hold_until alive(0/1 per relay, - for none) rerank(0/1)
  local md=$1 vx=$2 st=$3 now=$4 nt=$5 bk=$6 hu=$7 alive=$8 rr=$9 j n last=$(( ${#BACKOFF[@]} - 1 ))
  [[ $alive == - ]] && alive=
  n=${#alive}
  if [[ $md == direct ]]; then
    if [[ $st == down ]] && (( nt > now )); then printf 'stay -1 resting %s %s %s\n' "$nt" "$bk" "$hu"; return; fi
    if [[ $st == down ]]; then
      for ((j = 0; j < n; j++)); do [[ ${alive:j:1} == 1 ]] && break; done
      if (( j >= n )); then printf 'stay -1 no-candidate %s %s %s\n' "$nt" "$bk" "$hu"; return; fi
      (( hu > 0 && bk < last )) && bk=$((bk + 1))
      printf 'relay %s down %s %s 0\n' "$j" "$(( now + BACKOFF[bk] ))" "$bk"; return
    fi
    if (( hu > 0 && now >= hu )); then printf 'stay -1 held 0 0 0\n'; return; fi
    printf 'stay -1 - %s %s %s\n' "$nt" "$bk" "$hu"; return
  fi
  if [[ $st == down ]]; then
    j=$(( vx + 1 )); (( j < 0 )) && j=0
    for ((; j < n; j++)); do [[ ${alive:j:1} == 1 ]] && break; done
    if (( j < n )); then printf 'relay %s relay-down %s %s %s\n' "$j" "$nt" "$bk" "$hu"; return; fi
    printf 'direct -1 exhausted %s %s %s\n' "$(( now + BACKOFF[bk] ))" "$bk" "$(( now + UPAFTER ))"; return
  fi
  if [[ $rr == 1 ]] && (( vx != 0 && n > 0 )) && [[ ${alive:0:1} == 1 ]]; then
    printf 'relay 0 rerank %s %s %s\n' "$nt" "$bk" "$hu"; return
  fi
  if (( now >= nt )); then printf 'trial %s due %s %s %s\n' "$vx" "$nt" "$bk" "$hu"; return; fi
  printf 'stay %s - %s %s %s\n' "$vx" "$nt" "$bk" "$hu"
}

# After a trial of the direct path: ringpath.trial_after. Prints "mode next_trial backoff_i hold_until".
trial_after() { # passed now backoff_i
  local bk=$3 last=$(( ${#BACKOFF[@]} - 1 ))
  if [[ $1 == 1 ]]; then printf 'direct 0 %s %s\n' "$bk" "$(( $2 + UPAFTER ))"; return; fi
  (( bk < last )) && bk=$((bk + 1))
  printf 'relay %s %s 0\n' "$(( $2 + BACKOFF[bk] ))" "$bk"
}

decide_lines() { # the steering vectors
  local a b c d e f g h i
  BACKOFF=(${1:-60 120 300 900}) UPAFTER=${2:-180}
  while read -r a b c d e f g h i; do
    if [[ $a == trial ]]; then
      [[ $b =~ ^[01]$ && $c =~ ^[0-9]+$ && $d =~ ^[0-9]+$ ]] || { say "not a trial line"; return 1; }
      trial_after "$b" "$c" "$d"
    else
      [[ $a =~ ^(direct|relay)$ && $b =~ ^-?[0-9]+$ && $c =~ ^(up|down|unknown)$ && $d =~ ^[0-9]+$ && $e =~ ^[0-9]+$ && $f =~ ^[0-9]+$
         && $g =~ ^[0-9]+$ && $h =~ ^(-|[01]+)$ && $i =~ ^[01]$ ]] || { say "not a decision line"; return 1; }
      decide "$a" "$b" "$c" "$d" "$e" "$f" "$g" "$h" "$i"
    fi
  done
}

# One round's choice of relay for a pair only a learning relay can carry, on either end: ringpath.learn_decide is the same, and both
# are held to ringpath.LEARN_VECTORS. Prints "action relay-index cause"; action is stay or relay. Every time it compares is its own.
learn_decide() { # mode cur state since now n slot arrived anchor every window
  local md=$1 cur=$2 st=$3 sn=$4 now=$5 n=$6 slot=$7 at=$8 anc=$9 ev=${10} win=${11} dwell stayed gone
  if (( n <= 0 )); then printf 'stay -1 no-candidate\n'; return; fi
  if [[ $md != relay ]]; then
    if [[ $st == down ]]; then printf 'relay 0 down\n'; else printf 'stay -1 -\n'; fi
    return
  fi
  if (( cur < 0 )); then printf 'relay 0 withdrawn\n'; return; fi
  if [[ $st == down ]]; then
    dwell=$slot; (( anc == 1 )) && dwell=$(( (n + 1) * (slot + ev) ))
    stayed=$(( now - at )) gone=$(( now - sn ))
    if (( (stayed < 0 || stayed >= dwell) && (gone < 0 || gone >= win) && (cur + 1) % n != cur )); then
      printf 'relay %s relay-down\n' "$(( (cur + 1) % n ))"; return
    fi
  fi
  printf 'stay %s -\n' "$cur"
}

learn_lines() { # the learning vectors
  local a b c d e f g h
  while read -r a b c d e f g h; do
    [[ $a =~ ^(direct|relay)$ && $b =~ ^-?[0-9]+$ && $c =~ ^(up|down|unknown)$ && $d =~ ^[0-9]+$ && $e =~ ^[0-9]+$ && $f =~ ^[0-9]+$
       && $g =~ ^[0-9]+$ && $h =~ ^[01]$ ]] || { say "not a learn line"; return 1; }
    learn_decide "$a" "$b" "$c" "$d" "$e" "$f" "${1:-30}" "$g" "$h" "${2:-2}" "${3:-12}"
  done
}

# When a learning pair that left its direct path at ENT tries it again for the STEP-th time: ringpath.learn_due
learn_due() { # ent step
  local t=$1 i last=$(( ${#BACKOFF[@]} - 1 )) k=$2
  (( k > @MAXSTEP@ )) && k=@MAXSTEP@
  for ((i = 0; i <= k; i++)); do t=$(( t + BACKOFF[i < last ? i : last] )); done
  printf '%s\n' "$t"
}

# the step after a failed trial, as ringpath.learn_next: one on, and past every due time already gone by
learn_next() { # ent step now
  local t=$1 i last=$(( ${#BACKOFF[@]} - 1 )) k=$(( $2 + 1 ))
  (( k > @MAXSTEP@ )) && k=@MAXSTEP@
  for ((i = 0; i <= k; i++)); do t=$(( t + BACKOFF[i < last ? i : last] )); done
  while (( k < @MAXSTEP@ && t <= $3 )); do k=$(( k + 1 )); t=$(( t + BACKOFF[k < last ? k : last] )); done
  printf '%s\n' "$k"
}

# One round's trial of a learning pair's direct path, on either end: ringpath.learn_trial is the same, and both are held to
# ringpath.LEARN_TRIAL_VECTORS. Prints "action cause ent step ts hu"; action is stay, trial, direct or relay.
learn_trial() { # mode state met now seen direct ent step ts hu
  local md=$1 st=$2 met=$3 now=$4 seen=$5 dk=$6 ent=$7 k=$8 ts=$9 hu=${10} up
  up=$(( k + 1 ))
  (( up > @MAXSTEP@ )) && up=@MAXSTEP@
  if [[ $md == trial ]]; then
    if (( seen == 1 )); then printf 'direct trial %s %s 0 %s\n' "$ent" "$k" "$(( now + UPAFTER ))"; return; fi
    if (( now < ts || now - ts >= LWIN )); then printf 'relay trial-failed %s %s 0 0\n' "$ent" "$(learn_next "$ent" "$k" "$now")"; return; fi
    printf 'stay - %s %s %s %s\n' "$ent" "$k" "$ts" "$hu"; return
  fi
  if [[ $md == relay ]]; then
    if (( seen == 1 && dk == 1 )); then printf 'direct roamed %s %s 0 %s\n' "$ent" "$k" "$(( now + UPAFTER ))"; return; fi
    if [[ $st == up ]] && (( dk == 1 && met > 0 && now - met >= LSLOT && now >= $(learn_due "$ent" "$k") )); then
      printf 'trial due %s %s %s %s\n' "$ent" "$k" "$now" "$hu"; return
    fi
    printf 'stay - %s %s %s %s\n' "$ent" "$k" "$ts" "$hu"; return
  fi
  if [[ $st == down ]]; then
    (( hu > 0 )) && k=$up
    printf 'relay down %s %s 0 0\n' "$now" "$k"; return
  fi
  if (( hu > 0 && now >= hu )) && [[ $st == up ]]; then printf 'stay held %s 0 0 0\n' "$ent"; return; fi
  printf 'stay - %s %s %s %s\n' "$ent" "$k" "$ts" "$hu"
}

learntrial_lines() { # the trial vectors
  local a b c d e f g h i j
  BACKOFF=(${1:-60 120 300 900}) UPAFTER=${2:-180} LWIN=${3:-12} LSLOT=${4:-30}
  while read -r a b c d e f g h i j; do
    [[ $a =~ ^(direct|relay|trial)$ && $b =~ ^(up|down|unknown)$ && $c =~ ^[0-9]+$ && $d =~ ^[0-9]+$ && $e =~ ^[01]$ && $f =~ ^[01]$
       && $g =~ ^[0-9]+$ && $h =~ ^[0-9]+$ && $i =~ ^[0-9]+$ && $j =~ ^[0-9]+$ ]] || { say "not a trial line"; return 1; }
    learn_trial "$a" "$b" "$c" "$d" "$e" "$f" "$g" "$h" "$i" "$j"
  done
}

# a learn line: a relay that learns both ends of the pair with this peer, primary first
learn_line() { # key endpoint name...
  local a=$1 b=$2 rname="$3${4:+ $4}"
  if [[ $a =~ $KEY_RE && $b =~ $EP_RE && $rname =~ $NAME_RE ]]; then
    VEP+=("$b"); VNAME+=("$rname"); LVIA[$a]="${LVIA[$a]:-}${LVIA[$a]:+ }$(( ${#VEP[@]} - 1 ))"
  else
    say "a learn line is not right and is left out: $a $b"
  fi
}

# a learnhow line: this end's role in the pair with this peer (anchor or roam), and the peer's own endpoint to try the direct path
# at, or - for none. An endpoint on a relay port of either network is none: a trial never goes to a relay.
learn_how() { # key role endpoint
  local a=$1 b=$2 c=$3 port
  if [[ $a =~ $KEY_RE && ( $b == anchor || $b == roam ) && ( $c == - || $c =~ $EP_RE ) && -z ${4:-} ]]; then
    port=${c##*:}
    if [[ $c != - ]] && (( 10#$port < 1 || 10#$port > 65535 || (10#$port >= 41000 && 10#$port <= 41999) || (10#$port >= 44000 && 10#$port <= 44999) )); then
      say "a learnhow line names a relay port as the direct path, which is none"; c=-
    fi
    LROLE[$a]=$b LDIR[$a]=${c#-}
  else
    say "a learnhow line is not right and is left out: $a $b"
  fi
}

# a path or via line, from the configuration or the steer file
steer_line() { # kind a b c d
  local k=$1 a=$2 b=$3 c=$4 d=$5
  if [[ $k == path ]]; then
    if [[ $a =~ $KEY_RE && $b =~ $EP_RE && ( $c == icmp || $c == none ) && -z ${d:-} ]]; then
      SDIR[$a]=$b SUND[$a]=$c
    else
      say "a path line is not right and is left out: $a $b"
    fi
    return 0
  fi
  local rname="$c${d:+ $d}"
  if [[ $a =~ $KEY_RE && $b =~ $EP_RE && $rname =~ $NAME_RE ]]; then
    VEP+=("$b"); VNAME+=("$rname"); SVIA[$a]="${SVIA[$a]:-}${SVIA[$a]:+ }$(( ${#VEP[@]} - 1 ))"
  else
    say "a via line is not right and is left out: $a $b"
  fi
}

# the steer file: the signed paths' seq and expiry, then path and via lines. Anything else in it is left out and said.
load_steer() {
  local k a b c d size
  [[ -n $PATHSF ]] || return 0
  [[ -f $PATHSF && ! -L $PATHSF && -r $PATHSF ]] || return 0
  size=$(stat -c %s -- "$PATHSF" 2>/dev/null || echo 0)
  (( size <= MAXSTEER )) || { say "the steer file is larger than it ever should be: it is not read"; return 0; }
  while read -r k a b c d; do
    case $k in
      ''|'#'*) ;;
      seq) [[ $a =~ ^[0-9]{1,15}$ ]] && PSEQ=$a ;;
      expires) [[ $a =~ ^[0-9]{1,15}$ ]] && PEXP=$a ;;
      path|via) steer_line "$k" "$a" "$b" "$c" "${d:-}" ;;
      learn) learn_line "$a" "$b" "$c" "${d:-}" ;;
      learnhow) learn_how "$a" "$b" "$c" "${d:-}" ;;
      *) say "the steer file has a line this version does not know: $k" ;;
    esac
  done < "$PATHSF"
}

# the configuration, read again each round, so a new one is taken without a restart. A line that is not right is left out and said.
declare -A SDIR SUND SVIA LVIA LROLE LDIR
load_conf() {
  local k a b c d i ok
  local -a bo
  SELF= IFACE= MODE=observe EVERY=2 MAXMISS=3 STATE= CONFSHA= NPEERS=0 UPAFTER=180 PATHSF= PSEQ=0 PEXP=0
  PKEY=() PADDR=() PHOW=() PNAME=() BACKOFF=(60 120 300 900) VEP=() VNAME=()
  SDIR=() SUND=() SVIA=() LVIA=() LROLE=() LDIR=()
  [[ -r $CONF ]] || { say "no configuration at $CONF"; return 1; }
  while read -r k a b c d; do
    case $k in
      ''|'#'*) ;;
      self) [[ "$a${b:+ $b}${c:+ $c}${d:+ $d}" =~ $NAME_RE ]] && SELF="$a${b:+ $b}${c:+ $c}${d:+ $d}" ;;
      iface) [[ $a =~ ^[A-Za-z0-9_.-]{1,15}$ ]] && IFACE=$a ;;
      mode) case $a in observe|steer) MODE=$a ;; *) say "mode $a is not one this version has: it observes" ;; esac ;;
      every) [[ $a =~ ^[1-9][0-9]?$ ]] && EVERY=$a ;;
      misses) [[ $a =~ ^[1-9][0-9]?$ ]] && MAXMISS=$a ;;
      state) [[ $a == /* && $a != *..* ]] && STATE=$a ;;
      conf) [[ $a =~ ^[0-9a-f]{64}$ ]] && CONFSHA=$a ;;
      upafter) [[ $a =~ ^[0-9]{1,5}$ ]] && UPAFTER=$a ;;
      backoff)
        # 1 to 8 steps, as policy_of() takes them: the last field holds every step after the third
        read -ra bo <<<"$a $b $c $d"
        ok=1
        (( ${#bo[@]} >= 1 && ${#bo[@]} <= 8 )) || ok=0
        for i in "${bo[@]}"; do [[ $i =~ ^[1-9][0-9]{0,4}$ ]] || ok=0; done
        (( ok )) && BACKOFF=("${bo[@]}") ;;
      peer)
        local name="$d"
        if [[ $a =~ $KEY_RE && $b =~ $ADDR_RE && ( $c == icmp || $c =~ ^tcp:[1-9][0-9]{0,4}$ ) && $name =~ $NAME_RE ]]; then
          PKEY+=("$a"); PADDR+=("$b"); PHOW+=("$c"); PNAME+=("$name"); NPEERS=$((NPEERS + 1))
        else
          say "a peer line is not right and is left out: $a $b $c"
        fi ;;
      path|via) steer_line "$k" "$a" "$b" "$c" "${d:-}" ;;
      learn) learn_line "$a" "$b" "$c" "${d:-}" ;;
      learnhow) learn_how "$a" "$b" "$c" "${d:-}" ;;
      paths) [[ $a == /* && $a != *..* && -z $b ]] && PATHSF=$a ;;
      *) say "unknown line: $k" ;;
    esac
  done < "$CONF"
  [[ -n ${STORAGEFORGE_PATH_STATE:-} ]] && STATE=$STORAGEFORGE_PATH_STATE
  [[ -n $SELF && -n $IFACE && -n $STATE ]] || { say "the configuration needs self, iface and state"; return 1; }
  [[ $MODE == steer ]] && load_steer
  if [[ $MODE == steer ]]; then
    # a path for a peer it does not probe, or one with no relay, is no path
    for k in "${!SDIR[@]}"; do
      ok=0
      for ((i = 0; i < NPEERS; i++)); do [[ ${PKEY[i]} == "$k" ]] && ok=1; done
      [[ $ok == 1 && -n ${SVIA[$k]:-} ]] || { say "a path for a peer it does not probe, or with no relay, is left out"; unset "SDIR[$k]"; }
    done
    for k in "${!LVIA[@]}"; do
      ok=0
      for ((i = 0; i < NPEERS; i++)); do [[ ${PKEY[i]} == "$k" ]] && ok=1; done
      [[ $ok == 1 ]] || { say "a learning relay for a peer it does not probe is left out"; unset "LVIA[$k]"; }
    done
  else
    SDIR=() SVIA=() LVIA=() LROLE=() LDIR=()
  fi
  LWIN=$(( EVERY * 4 ))
  (( LWIN < @LEARN_TRIAL@ )) && LWIN=@LEARN_TRIAL@
  LSLOT=$(( EVERY * @SLOT_ROUNDS@ ))
  (( LSLOT < EVERY * (MAXMISS + 2) + LWIN )) && LSLOT=$(( EVERY * (MAXMISS + 2) + LWIN ))
  (( LSLOT < @LEARN_MIN_SLOT@ )) && LSLOT=@LEARN_MIN_SLOT@
  return 0
}

# the round trip in whole milliseconds of one probe: "1 ms" when answered, "0 -" when not
probe() { # address how
  local addr=$1 how=$2 out rtt t0 t1 err
  if [[ $how == icmp ]]; then
    if out=$(ping -n -c 1 -W 1 "$addr" 2>/dev/null); then
      rtt=$(printf '%s\n' "$out" | sed -n 's/.*time[=<]\([0-9.]*\).*/\1/p' | head -n 1)
      rtt=${rtt%%.*}
      printf '1 %s\n' "${rtt:-0}"
    else
      printf '0 -\n'
    fi
    return 0
  fi
  # tcp:PORT, for a peer whose rules drop echo: an answer is a connection or a refusal, a timeout is not
  t0=${EPOCHREALTIME/./}
  err=$(timeout 1 bash -c ': >"/dev/tcp/$1/$2"' _ "$addr" "${how#tcp:}" 2>&1)
  case $? in
    0) ;;
    124) printf '0 -\n'; return 0 ;;
    *) [[ $err == *refused* ]] || { printf '0 -\n'; return 0; } ;;
  esac
  t1=${EPOCHREALTIME/./}
  printf '1 %s\n' "$(( (t1 - t0) / 1000 ))"
}

declare -A ST MS SN RXB RT TA HS EPN
# steering, per peer: mode, relay in use and its endpoint, the direct endpoint, next trial, backoff step, held until, the first relay
# of the paths last seen, the last switches; a drill under way (DRL), and what the force file asks this round (FRC)
declare -A MD VI VE D0 NT BK HU FIRST SWL UOK DRL FRC
# a learning pair, per peer: when it came to the path it is on (LAT), first worked on the relay it is on (LMET), left the direct path (LENT), how many trials failed since
# (LBK), when the trial under way began (LTS), until when a direct path must hold (LHU); this round's probe answered (OK1); what a
# probe before this one kept of LENT and LBK (KENT, KBK), from the file beside the state
declare -A LAT LMET LENT LBK LTS LHU OK1 KENT KBK
WORK=

# the force file, root's: "force PEERKEY INDEX UNTIL" holds that peer on relay INDEX (-1: the direct path) until UNTIL. A drill
# writes it and takes it away; a line past its time is nothing, so a drill that died ends by itself.
load_force() { # now
  local k a b c d
  FRC=()
  [[ -f $FORCE && ! -L $FORCE && -r $FORCE ]] || return 0
  (( $(stat -c %s -- "$FORCE" 2>/dev/null || echo 0) <= 4096 )) || return 0
  while read -r k a b c d; do
    [[ $k == force && $a =~ $KEY_RE && $b =~ ^-?[0-9]{1,2}$ && $c =~ ^[0-9]{1,15}$ && -z ${d:-} ]] || continue
    (( c > $1 )) && FRC[$a]=$b
  done < "$FORCE"
}

# a drill holds the peer where the force file says, and when it ends the peer goes back to its direct path, judged from nothing
drill_peer() { # index now key name direct relay-indexes...: 0 when it handled the peer this round
  local i=$1 now=$2 key=$3 f=$4 dir=$5 want j ep name from
  shift 5
  if [[ -n ${FRC[$key]:-} ]]; then
    want=${FRC[$key]}
    if (( want < 0 )); then ep=$dir name=; elif (( want < $# )); then j=${@:want+1:1}; ep=${VEP[j]} name=${VNAME[j]}; else return 1; fi
    if [[ ${DRL[$f]:-} != "$want" || ${EPN[$key]:-} != "$ep" ]]; then
      from=direct; [[ ${MD[$f]:-direct} == relay ]] && from="relay:${VI[$f]}"
      set_ep "$key" "$ep" || return 0
      if [[ -n $name ]]; then MD[$f]=relay VI[$f]=$name VE[$f]=$ep; switched "$f" "$from" "relay:$name" drill "$now"
      else MD[$f]=direct VI[$f]= VE[$f]=; switched "$f" "$from" direct drill "$now"; fi
      DRL[$f]=$want
      restart_judge "$f" "$now"
    fi
    return 0
  fi
  if [[ -n ${DRL[$f]:-} ]]; then
    unset "DRL[$f]"
    from=direct; [[ ${MD[$f]:-direct} == relay ]] && from="relay:${VI[$f]}"
    set_ep "$key" "$dir"
    MD[$f]=direct VI[$f]= VE[$f]= NT[$f]=0 HU[$f]=0
    switched "$f" "$from" direct drill-over "$now"
    restart_judge "$f" "$now"
    return 0
  fi
  return 1
}

ep_now() { # key: the endpoint WireGuard has for the peer now
  local k e
  while IFS=$'\t' read -r k e; do [[ $k == "$1" ]] && { printf '%s\n' "$e"; return 0; }; done < <(wg show "$IFACE" endpoints 2>/dev/null)
}

set_ep() { # key endpoint: the only change it makes to WireGuard
  wg set "$IFACE" peer "$1" endpoint "$2" 2>/dev/null || { say "could not point the peer at $2"; return 1; }
  EPN[$1]=$2
}

set_ep_learn() { # key endpoint: a learning pair's end points the peer at its relay, with the keepalive that keeps its NAT open
  wg set "$IFACE" peer "$1" endpoint "$2" persistent-keepalive "$LKEEP" 2>/dev/null || { say "could not point the peer at $2"; return 1; }
  EPN[$1]=$2
}

# a drill on a learning pair: as drill_peer, with the keepalive, the direct path its learnhow line gives, and the judge started again
# only when the drill moves it to another path (the other end may draw it back meanwhile, until it comes round to the same one)
learn_drill() { # index now key name direct relay-indexes...: 0 when it handled the peer this round
  local i=$1 now=$2 key=$3 f=$4 dir=$5 want j ep name from
  shift 5
  from=direct; [[ ${MD[$f]:-direct} != direct ]] && from="relay:${VI[$f]}"
  if [[ -n ${FRC[$key]:-} ]]; then
    want=${FRC[$key]}
    if (( want < 0 )); then [[ -n $dir ]] || return 1; ep=$dir name=
    elif (( want < $# )); then j=${@:want+1:1}; ep=${VEP[j]} name=${VNAME[j]}
    else return 1; fi
    if [[ ${DRL[$f]:-} != "$want" || ${EPN[$key]:-} != "$ep" ]]; then
      set_ep_learn "$key" "$ep" || return 0
      if [[ ${DRL[$f]:-} != "$want" ]]; then
        if [[ -n $name ]]; then MD[$f]=relay VI[$f]=$name VE[$f]=$ep; switched "$f" "$from" "relay:$name" drill "$now"
        else MD[$f]=direct VI[$f]= VE[$f]=; switched "$f" "$from" direct drill "$now"; fi
        DRL[$f]=$want LAT[$f]=$now LMET[$f]=0
        restart_judge "$f" "$now"
      fi
    fi
    return 0
  fi
  if [[ -n ${DRL[$f]:-} ]]; then
    # the drill is over: the pair stays on the path it was held on last, and the rules take it from there
    unset "DRL[$f]"
    switched "$f" "$from" "$from" drill-over "$now"
    LAT[$f]=$now LMET[$f]=0 LTS[$f]=0 LHU[$f]=0
    [[ ${MD[$f]:-direct} == relay ]] && LENT[$f]=$now
    restart_judge "$f" "$now"
    return 0
  fi
  return 1
}

# a pair only a learning relay can carry: both ends steer it alike, the relay by learn_decide and the direct path by learn_trial
learn_peer() { # index now
  local i=$1 now=$2 f key j n cur act idx cause from dir anc seen dk ent bk ts hu md
  local -a list
  f=${PNAME[i]} key=${PKEY[i]}
  read -ra list <<<"${LVIA[$key]}"
  n=${#list[@]}
  dir=${LDIR[$key]:-}
  [[ -n $dir ]] && dk=1 || dk=0
  anc=0
  if [[ -n ${LROLE[$key]:-} ]]; then [[ ${LROLE[$key]} == anchor ]] && anc=1
  elif [[ $SELF > $f ]]; then anc=1; fi      # paths that give no role: the later name anchors, on both ends alike
  learn_drill "$i" "$now" "$key" "$f" "$dir" "${list[@]}" && return 0
  cur=-1
  if [[ ${MD[$f]:-direct} != direct ]]; then
    for ((j = 0; j < n; j++)); do [[ ${VNAME[list[j]]} == "${VI[$f]}" ]] && cur=$j; done
  else
    # a probe started again finds the peer on one of its learning relays: it is there, and left the direct path when the probe
    # before it kept that it did
    for ((j = 0; j < n; j++)); do
      if [[ -n ${EPN[$key]:-} && ${EPN[$key]} == "${VEP[list[j]]}" ]]; then
        MD[$f]=relay VI[$f]=${VNAME[list[j]]} VE[$f]=${VEP[list[j]]} cur=$j LAT[$f]=$now LMET[$f]=0
        LENT[$f]=${KENT[$f]:-$now} LBK[$f]=${KBK[$f]:-0}
        break
      fi
    done
  fi
  md=${MD[$f]:-direct}
  from=direct; [[ $md != direct ]] && from="relay:${VI[$f]}"
  seen=0
  [[ ${OK1[$f]:-0} == 1 && -n $dir && ${EPN[$key]:-} == "$dir" ]] && seen=1
  if [[ $md == relay ]] && (( cur < 0 )); then
    seen=0                       # its relay was taken out of the paths: back to one first
  fi
  # when the pair first worked on the relay it is on: a trial waits a slot after it, which a trial of the other end alone (its
  # relay down for a window) does not put back, so two ends kept apart once come together again at the next due time
  [[ $md == relay && ${ST[$f]:-} == up && ${LMET[$f]:-0} == 0 ]] && LMET[$f]=$now
  read -r act cause ent bk ts hu < <(learn_trial "$md" "${ST[$f]:-unknown}" "${LMET[$f]:-0}" "$now" "$seen" "$dk" "${LENT[$f]:-$now}" "${LBK[$f]:-0}" "${LTS[$f]:-0}" "${LHU[$f]:-0}")
  LENT[$f]=$ent LBK[$f]=$bk LTS[$f]=$ts LHU[$f]=$hu
  case $act in
    trial)
      if set_ep_learn "$key" "$dir"; then
        MD[$f]=trial
        say "$f: trying the direct path to $dir with the other end (trial $(( bk + 1 )))"
      else
        LTS[$f]=0
      fi
      return 0 ;;
    direct)
      [[ ${EPN[$key]:-} == "$dir" ]] || set_ep_learn "$key" "$dir"
      MD[$f]=direct VI[$f]= VE[$f]= LAT[$f]=$now LMET[$f]=0
      switched "$f" "$from" direct "$cause" "$now"
      ST[$f]=up MS[$f]=0 SN[$f]=$now RXB[$f]=-1
      return 0 ;;
    relay)
      if [[ $md == trial ]]; then
        # the window is over: back to the relay it was on, judged from nothing
        if [[ -n ${VE[$f]:-} ]] && set_ep_learn "$key" "${VE[$f]}"; then
          MD[$f]=relay LAT[$f]=$now
          say "$f: the direct path did not answer: back to learning relay ${VI[$f]}"
          restart_judge "$f" "$now"
        else
          MD[$f]=direct
        fi
        return 0
      fi ;;
  esac
  [[ $md == trial ]] && { [[ ${EPN[$key]:-} == "$dir" ]] || set_ep_learn "$key" "$dir"; return 0; }
  read -r act idx cause < <(learn_decide "$md" "$cur" "${ST[$f]:-unknown}" "${SN[$f]:-$now}" "$now" "$n" "$LSLOT" "${LAT[$f]:-$now}" "$anc" "$EVERY" "$LWIN")
  if [[ $act == relay ]]; then
    j=${list[idx]}
    if set_ep_learn "$key" "${VEP[j]}"; then
      MD[$f]=relay VI[$f]=${VNAME[j]} VE[$f]=${VEP[j]} LAT[$f]=$now LMET[$f]=0
      switched "$f" "$from" "relay:${VNAME[j]}" "$cause" "$now"
      restart_judge "$f" "$now"
    fi
  elif [[ ${MD[$f]:-direct} == relay && ${EPN[$key]:-} != "${VE[$f]}" ]]; then
    set_ep_learn "$key" "${VE[$f]}" && say "$f: pointed at learning relay ${VI[$f]} again"
  fi
  return 0
}

# what a probe keeps of each learning pair across a restart, beside its state: when it left the direct path and how many trials of
# it failed since, by its own clock, so it tries the direct path again when the other end does
keep_learn() {
  local f
  {
    for f in "${!LENT[@]}"; do
      [[ ${MD[$f]:-direct} != direct && ${LENT[$f]} =~ ^[0-9]+$ && ${LBK[$f]:-0} =~ ^[0-9]+$ ]] && printf '%s %s %s\n' "${LENT[$f]}" "${LBK[$f]:-0}" "$f"
    done
  } >"$STATE.learn.part" 2>/dev/null && mv -f -- "$STATE.learn.part" "$STATE.learn" 2>/dev/null
}

load_learn() {
  local e k f
  KENT=() KBK=()
  [[ -f $STATE.learn && ! -L $STATE.learn ]] || return 0
  (( $(stat -c %s -- "$STATE.learn" 2>/dev/null || echo 0) <= 65536 )) || return 0
  while read -r e k f; do
    [[ $e =~ ^[0-9]{1,15}$ && $k =~ ^[0-9]{1,3}$ && $f =~ $NAME_RE ]] && KENT[$f]=$e KBK[$f]=$k
  done <"$STATE.learn"
}

restart_judge() { # peer now: a new path is judged from nothing
  ST[$1]=unknown MS[$1]=0 SN[$1]=$2 RXB[$1]=-1
}

switched() { # peer from to cause now: kept in the state (the last 20), said in the log
  local f=$1 entry
  entry=$(printf '{"at":%s,"from":"%s","to":"%s","cause":"%s"}' "$5" "$2" "$3" "$4")
  local old=${SWL[$f]:-} n
  SWL[$f]="$entry${old:+,$old}"
  n=$(printf '%s' "${SWL[$f]}" | tr -cd '{' | wc -c)
  if (( n > 20 )); then SWL[$f]=${SWL[$f]%,\{*}; fi
  say "$f: $2 -> $3 ($4)"
}

steer_peer() { # index now
  local i=$1 now=$2 f key dir j n vx alive rr st act idx cause nt bk hu r line ok a mode list from
  f=${PNAME[i]} key=${PKEY[i]}
  if [[ -n ${LVIA[$key]:-} ]]; then learn_peer "$i" "$now"; return 0; fi
  dir=${SDIR[$key]:-}
  if [[ -z $dir ]]; then
    # no signed path for it (any more): a relayed peer goes back to its direct endpoint
    if [[ ${MD[$f]:-direct} != direct ]]; then
      [[ -n ${D0[$f]:-} ]] && set_ep "$key" "${D0[$f]}"
      switched "$f" "relay:${VI[$f]}" direct withdrawn "$now"
      MD[$f]=direct VI[$f]= VE[$f]= NT[$f]=0 HU[$f]=0
      restart_judge "$f" "$now"
    fi
    return 0
  fi
  D0[$f]=$dir
  read -ra list <<<"${SVIA[$key]}"
  n=${#list[@]}
  drill_peer "$i" "$now" "$key" "$f" "$dir" "${list[@]}" && return 0
  vx=-1
  st=${ST[$f]:-unknown}
  if [[ ${MD[$f]:-direct} == relay ]]; then
    for ((j = 0; j < n; j++)); do [[ ${VNAME[list[j]]} == "${VI[$f]}" ]] && vx=$j; done
    (( vx < 0 )) && st=down         # its relay was taken out of the paths: the first one left
  fi
  alive=
  for ((j = 0; j < n; j++)); do
    r=${VNAME[list[j]]}
    if [[ ${ST[$r]:-} == down ]] || (( ${HS[$r]:-0} > 0 && now - ${HS[$r]:-0} > LEGDEAD )); then alive+=0; else alive+=1; fi
  done
  rr=0
  if (( n > 0 )); then
    [[ -n ${FIRST[$f]:-} && ${FIRST[$f]} != "${VNAME[list[0]]}" ]] && rr=1
    FIRST[$f]=${VNAME[list[0]]}
  fi
  read -r act idx cause nt bk hu < <(decide "${MD[$f]:-direct}" "$vx" "$st" "$now" "${NT[$f]:-0}" "${BK[$f]:-0}" "${HU[$f]:-0}" "${alive:--}" "$rr")
  NT[$f]=$nt BK[$f]=$bk HU[$f]=$hu
  (( vx < 0 )) && [[ ${MD[$f]:-direct} == relay && $cause == relay-down ]] && cause=withdrawn
  from=direct
  [[ ${MD[$f]:-direct} == relay ]] && from="relay:${VI[$f]}"
  case $act in
    relay)
      j=${list[idx]}
      if set_ep "$key" "${VEP[j]}"; then
        MD[$f]=relay VI[$f]=${VNAME[j]} VE[$f]=${VEP[j]}
        switched "$f" "$from" "relay:${VNAME[j]}" "$cause" "$now"
        restart_judge "$f" "$now"
      fi ;;
    direct)
      set_ep "$key" "$dir"
      MD[$f]=direct VI[$f]= VE[$f]=
      switched "$f" "$from" direct "$cause" "$now"
      restart_judge "$f" "$now" ;;
    trial)
      ok=0
      ok=2
      if [[ ${SUND[$key]} == icmp ]]; then
        # the callee's own address, outside the tunnel, first: no answer there, no trial and no stall. Only for a callee whose
        # address has answered here before (a ping filtered on the way, or over the callee's limit, says nothing), and never at the
        # last step of the backoff, so a pair is never kept relayed by pings alone
        a=${dir%:*}; a=${a#[}; a=${a%]}
        if ping -n -c 1 -W 1 "$a" >/dev/null 2>&1; then
          UOK[$key]=1
        elif [[ ${UOK[$key]:-} == 1 ]] && (( ${BK[$f]:-0} < ${#BACKOFF[@]} - 1 )); then
          ok=0
        fi
      fi
      if [[ $ok == 2 ]]; then
        ok=0
        if set_ep "$key" "$dir"; then
          for j in 1 2 3; do
            read -r a _ < <(probe "${PADDR[i]}" "${PHOW[i]}")
            if [[ $a == 1 ]]; then
              # an answer counts only if the peer is still at its direct endpoint: a packet of the callee that came through the relay
              # meanwhile moves WireGuard back to the relay by itself, and the ping then went that way
              [[ $(ep_now "$key") == "$dir" ]] && { ok=1; break; }
              set_ep "$key" "$dir" || break
            fi
          done
        fi
      fi
      read -r mode nt bk hu < <(trial_after "$ok" "$now" "${BK[$f]:-0}")
      NT[$f]=$nt BK[$f]=$bk HU[$f]=$hu
      if [[ $mode == direct ]]; then
        MD[$f]=direct VI[$f]= VE[$f]=
        switched "$f" "$from" direct trial "$now"
        ST[$f]=up MS[$f]=0 SN[$f]=$now RXB[$f]=-1
      else
        [[ ${EPN[$key]:-} == "${VE[$f]}" ]] || set_ep "$key" "${VE[$f]}"
      fi ;;
  esac
  # a relayed peer stays pointed at its relay: a new set's configuration puts the direct endpoint back, this puts the relay back.
  # A direct one is taken off a relay of its own: back from a relay, a packet the callee still sent through it moves WireGuard there
  # by itself, and the callee, never hearing from the direct address, would keep the pair on the relay for good. Only off a relay
  # of the pair: an address of the peer it roamed to by itself (a second uplink, a forwarded port) is left where WireGuard put it
  if [[ ${MD[$f]:-direct} == relay && -n ${VE[$f]:-} && ${EPN[$key]:-} != "${VE[$f]}" ]]; then
    set_ep "$key" "${VE[$f]}" && say "$f: pointed at relay ${VI[$f]} again"
  elif [[ ${MD[$f]:-direct} == direct && -n ${EPN[$key]:-} && ${EPN[$key]} != "$dir" ]]; then
    for j in "${list[@]}"; do
      if [[ ${EPN[$key]} == "${VEP[j]}" ]]; then set_ep "$key" "$dir" && say "$f: taken off relay ${VNAME[j]}, back to its direct endpoint"; break; fi
    done
  fi
  return 0
}

round() {
  local i now key ok rtt rx hs ep line f
  declare -A DRX DHS
  for ((i = 0; i < NPEERS; i++)); do
    probe "${PADDR[i]}" "${PHOW[i]}" >"$WORK/$i" &
  done
  wait
  # after the pings: the reply to this round is in the bytes now, so it is not taken for traffic in the next round
  EPN=()
  # three reads rather than the whole listing, whose first line is the private key of the interface: the probe has no need of it
  if command -v wg >/dev/null; then
    while IFS=$'\t' read -r key hs; do
      [[ $key =~ $KEY_RE && $hs =~ ^[0-9]+$ ]] && DHS[$key]=$hs
    done < <(wg show "$IFACE" latest-handshakes 2>/dev/null)
    while IFS=$'\t' read -r key rx _; do
      [[ $key =~ $KEY_RE && $rx =~ ^[0-9]+$ ]] && DRX[$key]=$rx
    done < <(wg show "$IFACE" transfer 2>/dev/null)
    while IFS=$'\t' read -r key ep; do
      [[ $key =~ $KEY_RE ]] && EPN[$key]=$ep
    done < <(wg show "$IFACE" endpoints 2>/dev/null)
  fi
  now=${PATH_NOW:-$EPOCHSECONDS}
  load_force "$now"
  declare -A KEEP
  for ((i = 0; i < NPEERS; i++)); do
    f=${PNAME[i]} key=${PKEY[i]}
    read -r ok rtt <"$WORK/$i" || { ok=0 rtt=-; }
    rx=${DRX[$key]:--1} hs=${DHS[$key]:-0}
    read -r "ST[$f]" "MS[$f]" "SN[$f]" < <(judge "${ST[$f]:-unknown}" "${MS[$f]:-0}" "${SN[$f]:-$now}" "${RXB[$f]:--1}" "$ok" "$rx" "$now" "$MAXMISS")
    RXB[$f]=$rx HS[$f]=$hs TA[$f]=$now OK1[$f]=$ok
    [[ $ok == 1 ]] && RT[$f]=$rtt || RT[$f]=null
    KEEP[$f]=1
  done
  for ((i = 0; i < NPEERS; i++)); do
    steer_peer "$i" "$now"
  done
  for f in "${!ST[@]}"; do
    [[ -n ${KEEP[$f]:-} ]] || unset "ST[$f]" "MS[$f]" "SN[$f]" "RXB[$f]" "RT[$f]" "TA[$f]" "HS[$f]" "MD[$f]" "VI[$f]" "VE[$f]" "D0[$f]" \
      "NT[$f]" "BK[$f]" "HU[$f]" "FIRST[$f]" "SWL[$f]" "DRL[$f]" "LAT[$f]" "LMET[$f]" "LENT[$f]" "LBK[$f]" "LTS[$f]" "LHU[$f]" "OK1[$f]"
  done
  write_state "$now"
  (( ${#LVIA[@]} )) && keep_learn
}

write_state() { # now: the state, as one JSON object, put in place whole
  local now=$1 f first=1 rx via md
  {
    printf '{"format":1,"agent":%s,"self":"%s","iface":"%s","mode":"%s","conf":"%s","every":%s,"written":%s,"peers":{' \
      "$PATH_VERSION" "$SELF" "$IFACE" "$MODE" "$CONFSHA" "$EVERY" "$now"
    for f in "${!ST[@]}"; do
      [[ $first == 1 ]] || printf ','
      first=0
      rx=${RXB[$f]}
      [[ $rx == -1 ]] && rx=null
      via=null md=${MD[$f]:-direct}
      [[ $md == trial ]] && md=relay        # a trial of the direct path: still relayed, until it answers
      [[ -n ${VI[$f]:-} ]] && via="\"${VI[$f]}\""
      printf '"%s":{"state":"%s","since":%s,"misses":%s,"rtt_ms":%s,"tested_at":%s,"handshake":%s,"rx":%s,"mode":"%s","via":%s,"switches":[%s]}' \
        "$f" "${ST[$f]}" "${SN[$f]}" "${MS[$f]}" "${RT[$f]}" "${TA[$f]}" "${HS[$f]}" "$rx" "$md" "$via" "${SWL[$f]:-}"
    done
    printf '}'
    [[ -n $PATHSF ]] && printf ',"paths":{"seq":%s,"expires":%s}' "$PSEQ" "$PEXP"
    printf '}\n'
  } >"$STATE.part" && chmod 0644 -- "$STATE.part" && mv -f -- "$STATE.part" "$STATE" || say "could not write $STATE"
}

nap() { # seconds, at least one
  local n=$1
  (( n < 1 )) && n=1
  sleep "$n" 2>/dev/null || read -rt "$n" <> <(:) || true
}

run() {
  local t0
  WORK=$(mktemp -d) || { say "could not make a temporary folder"; exit 1; }
  trap 'rm -rf -- "$WORK"' EXIT
  trap 'exit 0' TERM INT
  if load_conf 2>/dev/null; then load_learn; fi
  while :; do
    t0=$EPOCHSECONDS
    if load_conf; then
      mkdir -p -- "$(dirname -- "$STATE")" 2>/dev/null
      round
    fi
    [[ -n ${STORAGEFORGE_PATH_ONCE:-} ]] && break
    nap $(( EVERY - (EPOCHSECONDS - t0) ))
  done
}

case ${1:-run} in
  run) run ;;
  judge) judge_lines "${2:-3}" ;;
  decide) decide_lines "${2:-60 120 300 900}" "${3:-180}" ;;
  learn) learn_lines "${2:-30}" "${3:-2}" "${4:-12}" ;;
  learntrial) learntrial_lines "${2:-60 120 300 900}" "${3:-180}" "${4:-12}" "${5:-30}" ;;
  state) load_conf >/dev/null 2>&1; cat -- "${STATE:-@STATE@}" ;;
  version) echo "PATH-VERSION $PATH_VERSION" ;;
  *) say "usage: storageforge-path [run|judge [misses]|decide BACKOFF UPAFTER|learn SLOT EVERY WINDOW|learntrial BACKOFF UPAFTER WINDOW SETTLE|state|version]"; exit 2 ;;
esac
""".replace('@VERSION@', str(VERSION)).replace('@CONF@', CONF_FILE).replace('@STATE@', STATE_FILE) \
    .replace('@FORCE@', FORCE_FILE).replace('@MAXSTEER@', str(MAX_STEER)) \
    .replace('@KEEPALIVE@', str(LEARN_KEEPALIVE)).replace('@SLOT_ROUNDS@', str(SLOT_ROUNDS)).replace('@LEARN_MIN_SLOT@', str(LEARN_MIN_SLOT)) \
    .replace('@LEARN_TRIAL@', str(LEARN_TRIAL)).replace('@MAXSTEP@', str(LEARN_MAX_STEP))
