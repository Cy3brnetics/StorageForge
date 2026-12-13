"""Relay paths between the members of one network (the ring, relay and lockdown design, section 3): the arithmetic, and the path probe.

If A cannot reach B but a third node C reaches both, A's traffic to B can go through C, which copies sealed WireGuard datagrams and
nothing else: one hop, no chains, AllowedIPs never change. This module is pure, with no database, no host and no clock but the `now`
a caller gives, so both controllers use it: the main one for the storage network (sfnetwork.paths), the edge one for the edge
network (storageforge_edge/edgepath.py).

    caller_of(a, b)                    the end of a pair that steers: the less reachable one, ties by name
    eligible(ring, relay, a, b)        None when the node may relay the pair, else why not
    matrix(states, now, policy, ring, at)   what the probes saw, one row per pair: up, down or unknown, since when, the round trip
    choose(ring, matrix, prev, policy, now)   per pair that matters: direct or relay, the caller, the primary relay, the backups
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

**Clocks.** A probe stamps its times with its own clock. matrix() takes each state's times as ages from its `written` and counts them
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
PROGRAM = '/usr/local/sbin/storageforge-path'
UNIT = 'storageforge-path.service'
VERSION = 1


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
def reach(node: dict) -> int:
    """How reachable a node is: 3 a fixed endpoint, 2 behind NAT with a forwarded port, 1 behind NAT (STUN), 0 no endpoint."""
    if not node.get('endpoint'):
        return 0
    if node.get('nat'):
        return 2 if node.get('forwarded') else 1
    return 3


def callable_(node: dict) -> bool:
    """Whether a relay can send to this node: a fixed endpoint, or a forwarded one. A NAT that only STUN found is not."""
    return reach(node) >= 2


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
            row = {'a': a, 'b': b, 'by': by, 'state': p['state'], 'since': since, 'misses': p['misses'], 'rtt_ms': p['rtt_ms'],
                   'tested_at': tested, 'handshake': hs, 'stale': bool(now is not None and now - tested > stale_after)}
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
        possible = callable_(nodes[callee])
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
                    'why': why, 'better': better}
    return out


def kept(choice: dict) -> dict:
    """What of a choose() is kept for the next one: mode, primary and better, per pair."""
    return {k: {'mode': c['mode'], 'primary': c['primary'], 'better': c['better']} for k, c in sorted(choice.items())}


# ── allocations and the guard on them ────────────────────────────────
def allocations(ring: dict, choice: dict, existing=()) -> list[dict]:
    """[{'pair', 'relay', 'port', 'caller', 'callee', 'gen'}]: a port on each relay of each relayed pair, from the network's range.
    An allocation that already exists for the same pair and relay keeps its port and generation."""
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
                port = next((p for p in range(lo, hi + 1) if p not in taken.setdefault(r, set())), None)
                if port is None:
                    raise RingError(f'{r} has no relay port left in {lo}-{hi}')
                gen = 1
            taken.setdefault(r, set()).add(port)
            out.append({'pair': key, 'relay': r, 'port': port, 'caller': c['caller'], 'callee': c['callee'], 'gen': gen})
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


def _refusals(ring: dict, allocs: list[dict]) -> list[tuple[str, str]]:
    """[(pair, why)] for every reason validate() refuses an allocation."""
    net = ring['network']
    lo, hi = RELAY_PORTS[net]
    nodes, errs, seen = ring['nodes'], [], set()
    relayed = {x['pair'] for x in allocs}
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
        if (r, port) in seen:
            err(f'{where}: port {port} is given twice on {r}')
        seen.add((r, port))
    return errs


def validate(ring: dict, allocs: list[dict]) -> list[dict]:
    """The allocations, or RingError with every reason they are refused: a relay that is not of this network (an edge exit never
    relays the storage network, nor a storage network member the edge network), a relay that is an end of its pair, a pair whose
    leg to its relay is itself relayed (a chain), a target that is a relay port or a relay's own allocation, a port from the other
    network's range or outside its own, two allocations on one port."""
    errs = _refusals(ring, allocs)
    if errs:
        raise RingError('; '.join(e for _, e in errs))
    return allocs


def checked(ring: dict, allocs: list[dict]) -> tuple[list[dict], list[str]]:
    """(the allocations of every pair validate() finds nothing against, why the others are refused): one refused pair costs only
    its own allocations."""
    errs = _refusals(ring, allocs)
    bad = {p for p, _ in errs}
    return [x for x in allocs if x['pair'] not in bad], [e for _, e in errs]


# ── the storage network as a ring ────────────────────────────────────
def sfnet_ring(network: dict, link: str, agents=None, how=None) -> dict:
    """The storage network as a ring: every active member with a key, its peers (sfnet.pairs) as the edges, and as the pairs that
    matter the controller with each of its peers. link: the name of the controller's own member (sfcontroller.NAME), which runs no
    probe yet; agents: the members that do (None: every other member); how: {member: how its peers probe it, 'tcp:PORT' where its
    rules drop echo}, icmp for the rest."""
    nodes = {}
    for m in network.get('members') or []:
        if m.get('state') != 'active' or not m.get('public_key'):
            continue
        kind = 'link' if m['host'] == link else 'member'
        nodes[m['host']] = {'name': m['host'], 'network': 'sfnet', 'kind': kind,
                            'endpoint': sfnet.format_endpoint(m.get('endpoint'), m.get('endpoint_port') or network['port']),
                            'nat': bool(m.get('nat')), 'forwarded': bool(m.get('forwarded')), 'relay': bool(m.get('relay')) or kind == 'link',
                            'domain': m.get('domain') or None, 'address': m['address'], 'public_key': m['public_key'],
                            'agent': kind != 'link' and (agents is None or m['host'] in agents), 'probe': (how or {}).get(m['host'], 'icmp')}
    edges = sorted({tuple(p.split('\n')) for p in sfnet.pairs(network)} & {tuple(sorted((a, b))) for a in nodes for b in nodes if a < b})
    ctl = network.get('controller')
    pairs = [e for e in edges if ctl in e]
    return {'network': 'sfnet', 'nodes': nodes, 'edges': edges, 'pairs': pairs}


def probes_of(ring: dict, name: str) -> list[str]:
    """The peers this node's probe measures: those it is the caller for, and those whose other end runs no probe."""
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
        if caller_of(me, nodes[other]) == name or nodes[other].get('agent') is False:
            out.append(other)
    return sorted(out)


def agent_conf(ring: dict, name: str, iface: str, state: str = STATE_FILE, policy: dict | None = None) -> str:
    """storageforge-path's configuration for this node: who it is, its interface, observe mode, how often and after how many misses,
    where its state goes, and one line per peer it probes (key, address, how, name). How is the peer's 'probe': icmp, or tcp:PORT
    for a peer whose rules drop echo. The last line is the SHA-256 of the lines before it; the probe writes it into its state, so a
    reading tells whether the configuration in use is the one wanted. A peer whose name the probe cannot carry is left out
    (unprobed(): the controller says so)."""
    pol = policy_of(policy)
    if not IFACE.fullmatch(iface) or not NAME.fullmatch(name) or not state.startswith('/'):
        raise RingError('the probe needs a node name, an interface name and an absolute state path')
    lines = ['# storageforge-path: written by the controller. Observe only: it probes and writes what it saw, and switches nothing',
             f'self {name}', f'iface {iface}', 'mode observe', f'every {pol["probe_every"]}', f'misses {pol["misses"]}', f'state {state}']
    for peer in probes_of(ring, name):
        p = ring['nodes'][peer]
        if not (NAME.fullmatch(peer) and p.get('address') and sfnet.WGKEY.fullmatch(p.get('public_key') or '')):
            continue
        how = p.get('probe') if isinstance(p.get('probe'), str) and HOW.fullmatch(p['probe']) else 'icmp'
        lines.append(f'peer {p["public_key"]} {ipaddress.ip_address(p["address"])} {how} {peer}')
    text = '\n'.join(lines) + '\n'
    return text + f'conf {conf_sha(text)}\n'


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
    return {'format': 1, 'agent': _int(raw.get('agent'), 1, 999) or 1, 'self': me, 'iface': iface, 'mode': mode, 'conf': conf,
            'written': written, 'every': every, 'peers': peers}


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


AGENT = r"""#!/usr/bin/env bash
# storageforge-path: written by StorageForge. Probes each peer of its network over the tunnel every few seconds and writes what it saw.
# In observe mode, the only mode this version has, it changes nothing: no endpoint, no route, no rule.
#   storageforge-path [run]       probe for ever (STORAGEFORGE_PATH_ONCE=1: one round)
#   storageforge-path judge [N]   read "answered rx now" lines and print "state misses since" after each (the test vectors)
#   storageforge-path state       print the state file
#   storageforge-path version
set -u
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PATH_VERSION=@VERSION@
CONF=${STORAGEFORGE_PATH_CONF:-@CONF@}
NAME_RE='^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$'
KEY_RE='^[A-Za-z0-9+/]{43}=$'
ADDR_RE='^[0-9a-fA-F.:]{2,45}$'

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

# the configuration, read again each round, so a new one is taken without a restart. A line that is not right is left out and said.
load_conf() {
  local k a b c d
  SELF= IFACE= MODE=observe EVERY=2 MAXMISS=3 STATE= CONFSHA= NPEERS=0
  PKEY=() PADDR=() PHOW=() PNAME=()
  [[ -r $CONF ]] || { say "no configuration at $CONF"; return 1; }
  while read -r k a b c d; do
    case $k in
      ''|'#'*) ;;
      self) [[ "$a${b:+ $b}${c:+ $c}${d:+ $d}" =~ $NAME_RE ]] && SELF="$a${b:+ $b}${c:+ $c}${d:+ $d}" ;;
      iface) [[ $a =~ ^[A-Za-z0-9_.-]{1,15}$ ]] && IFACE=$a ;;
      mode) [[ $a == observe ]] || say "mode $a is not one this version has: it observes" ;;
      every) [[ $a =~ ^[1-9][0-9]?$ ]] && EVERY=$a ;;
      misses) [[ $a =~ ^[1-9][0-9]?$ ]] && MAXMISS=$a ;;
      state) [[ $a == /* && $a != *..* ]] && STATE=$a ;;
      conf) [[ $a =~ ^[0-9a-f]{64}$ ]] && CONFSHA=$a ;;
      peer)
        local name="$d"
        if [[ $a =~ $KEY_RE && $b =~ $ADDR_RE && ( $c == icmp || $c =~ ^tcp:[1-9][0-9]{0,4}$ ) && $name =~ $NAME_RE ]]; then
          PKEY+=("$a"); PADDR+=("$b"); PHOW+=("$c"); PNAME+=("$name"); NPEERS=$((NPEERS + 1))
        else
          say "a peer line is not right and is left out: $a $b $c"
        fi ;;
      *) say "unknown line: $k" ;;
    esac
  done < "$CONF"
  [[ -n $SELF && -n $IFACE && -n $STATE ]] || { say "the configuration needs self, iface and state"; return 1; }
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

declare -A ST MS SN RXB RT TA HS
WORK=

round() {
  local i now key ok rtt rx hs line f
  declare -A DRX DHS
  for ((i = 0; i < NPEERS; i++)); do
    probe "${PADDR[i]}" "${PHOW[i]}" >"$WORK/$i" &
  done
  wait
  # after the pings: the reply to this round is in the bytes now, so it is not taken for traffic in the next round
  if command -v wg >/dev/null; then
    while IFS=$'\t' read -r key _ _ _ hs rx _ _; do
      [[ $key =~ $KEY_RE && $hs =~ ^[0-9]+$ && $rx =~ ^[0-9]+$ ]] || continue
      DHS[$key]=$hs DRX[$key]=$rx
    done < <(wg show "$IFACE" dump 2>/dev/null | tail -n +2)
  fi
  now=$EPOCHSECONDS
  declare -A KEEP
  for ((i = 0; i < NPEERS; i++)); do
    f=${PNAME[i]} key=${PKEY[i]}
    read -r ok rtt <"$WORK/$i" || { ok=0 rtt=-; }
    rx=${DRX[$key]:--1} hs=${DHS[$key]:-0}
    read -r "ST[$f]" "MS[$f]" "SN[$f]" < <(judge "${ST[$f]:-unknown}" "${MS[$f]:-0}" "${SN[$f]:-$now}" "${RXB[$f]:--1}" "$ok" "$rx" "$now" "$MAXMISS")
    RXB[$f]=$rx HS[$f]=$hs TA[$f]=$now
    [[ $ok == 1 ]] && RT[$f]=$rtt || RT[$f]=null
    KEEP[$f]=1
  done
  for f in "${!ST[@]}"; do
    [[ -n ${KEEP[$f]:-} ]] || unset "ST[$f]" "MS[$f]" "SN[$f]" "RXB[$f]" "RT[$f]" "TA[$f]" "HS[$f]"
  done
  write_state "$now"
}

write_state() { # now: the state, as one JSON object, put in place whole
  local now=$1 f first=1 rx
  {
    printf '{"format":1,"agent":%s,"self":"%s","iface":"%s","mode":"observe","conf":"%s","every":%s,"written":%s,"peers":{' \
      "$PATH_VERSION" "$SELF" "$IFACE" "$CONFSHA" "$EVERY" "$now"
    for f in "${!ST[@]}"; do
      [[ $first == 1 ]] || printf ','
      first=0
      rx=${RXB[$f]}
      [[ $rx == -1 ]] && rx=null
      printf '"%s":{"state":"%s","since":%s,"misses":%s,"rtt_ms":%s,"tested_at":%s,"handshake":%s,"rx":%s,"mode":"direct","via":null,"switches":[]}' \
        "$f" "${ST[$f]}" "${SN[$f]}" "${MS[$f]}" "${RT[$f]}" "${TA[$f]}" "${HS[$f]}" "$rx"
    done
    printf '}}\n'
  } >"$STATE.part" && mv -f -- "$STATE.part" "$STATE" || say "could not write $STATE"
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
  state) load_conf >/dev/null 2>&1; cat -- "${STATE:-@STATE@}" ;;
  version) echo "PATH-VERSION $PATH_VERSION" ;;
  *) say "usage: storageforge-path [run|judge [misses]|state|version]"; exit 2 ;;
esac
""".replace('@VERSION@', str(VERSION)).replace('@CONF@', CONF_FILE).replace('@STATE@', STATE_FILE)
