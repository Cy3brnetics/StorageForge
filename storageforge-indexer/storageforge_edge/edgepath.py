"""Relay paths on the edge network, measured only (the ring, relay and lockdown design, section 3, phase 2): the path probe on each
node, and the controller's matrix and would-be relays. The arithmetic is storageforge_index's ringpath.py, shared by import.

**On a node** (exit, site, and the controller's link): Agent runs ringpath.AGENT, the same bash program the storage network's members
run, as a child of the node's own process, in observe mode. Its configuration comes from the set in use, sfedge/net.json: the peers
this node steers for (caller_of: a site for its exits, the link for the exits, of two exits the first by name), each by key, its
edge network address and its name. It pings each over the edge interface every 2 s, reads `wg show`, and writes what it saw to
path.json in the node's run folder, which the node ships with its status as `paths`. It sets no endpoint, no route and no rule.

**On the controller**: paths() builds the ring from the edge network (every edges() pair is a pair that matters), takes each
node's last `paths` with when the controller got it, and asks ringpath.matrix() and choose() what each pair would do. A node's rows
count only for the pairs it probes, and its times by their age when it wrote them. Exits may relay; a site only when it is given
`relay` (later, by the ring-policy plan); the controller's link never does. Nothing is shipped and nothing switches. paths() only
reads; keep(), from the minute loop (monitor.tick), keeps choose()'s hysteresis.
"""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path

from storageforge_index import ringpath, sfnet

from . import edgenet, store

KEY = 'sfedge_ring'                # what choose() said last, for its hysteresis
ECHO_RATE = '10/second'            # echo requests let in from each peer: the probe pings each every 2 s
ECHO_SET = 'path_echo4'            # a bucket per source address, so no one node can use up another's probes
STATE = 'path.json'
CONF = 'path.conf'
PROGRAM = 'storageforge-path'


# ── on the node ──────────────────────────────────────────────────────
def node_ring(cfg: dict, name: str, kind: str) -> dict:
    """A ring of this node and its peers, as far as its net.json says: a peer with an endpoint is an exit (sites and the controller
    have none in an exit's set), and this node has one only when it is an exit."""
    nodes = {name: {'name': name, 'network': 'sfedge', 'kind': kind, 'endpoint': 'self' if kind == 'exit' else None, 'nat': False,
                    'address': cfg['address'], 'public_key': None, 'agent': True}}
    edges = []
    for p in cfg.get('peers') or []:
        address = str(ipaddress.ip_network(p['allowed'][0], strict=False).network_address)
        nodes[p['name']] = {'name': p['name'], 'network': 'sfedge', 'kind': 'exit' if p.get('endpoint') else 'peer', 'endpoint': p.get('endpoint'),
                            'nat': False, 'address': address, 'public_key': p['public_key'], 'agent': True}
        edges.append(tuple(sorted((name, p['name']))))
    return {'network': 'sfedge', 'nodes': nodes, 'edges': sorted(edges), 'pairs': []}


def conf_for(cfg: dict, name: str, kind: str, state: Path) -> str:
    """The probe's configuration for this node from its net.json."""
    return ringpath.agent_conf(node_ring(cfg, name, kind), name, cfg['iface'], str(state))


def echo_set_line() -> str:
    return f'\tset {ECHO_SET} {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }}'


def echo_in_line(iface: str) -> str:
    """An exit's input: echo requests from its peers on the edge interface, at most ECHO_RATE from each. Only peers send there,
    each from the one address WireGuard holds it to."""
    return (f'\t\tiifname "{iface}" icmp type echo-request update @{ECHO_SET} {{ ip saddr limit rate {ECHO_RATE} }} counter accept '
            'comment "the path probe: echo requests from a peer, 10 a second from each"')


def echo_out_line(iface: str) -> str:
    """Output on the edge interface: echo requests to its peers (a site's and the link's to exits, an exit's to the exits it
    probes); the replies come back as established."""
    return f'\t\toifname "{iface}" icmp type echo-request counter accept comment "the path probe: echo requests to its peers"'


def state_file(run: Path) -> Path:
    return Path(run) / STATE


def read_state(run: Path) -> dict | None:
    """What the probe last wrote, checked; None when there is nothing yet."""
    try:
        return ringpath.parse_state(state_file(run).read_text())
    except OSError:
        return None


class Agent:
    """The path probe as a child process: started once a set has the edge network, given a new configuration when the set changes,
    started again when it stopped, stopped with the node."""

    def __init__(self, run: Path, out=None, popen=subprocess.Popen):
        self.run, self.out, self.popen, self.proc, self.last = Path(run), out, popen, None, None

    def _say(self, text: str) -> None:
        if self.out is not None:
            print(f'path probe: {text}', file=self.out)

    def sync(self, folder: Path | None, name: str, kind: str) -> str | None:
        """Write the configuration the set in use makes, and have the probe running. Returns what it did, or None for nothing."""
        try:
            text = (Path(folder) / edgenet.NET_FILE).read_text() if folder else None
        except OSError:
            text = None
        if not text:
            return None
        try:
            cfg = edgenet.parse_config(text, name)
            conf = conf_for(cfg, name, kind, state_file(self.run))
        except (edgenet.NetError, ringpath.RingError, ValueError, KeyError, IndexError) as exc:
            return f'not started: {exc}'
        prog, path = self.run / PROGRAM, self.run / CONF
        said = None
        try:
            if not prog.exists() or prog.read_text() != ringpath.AGENT:
                _write(prog, ringpath.AGENT, 0o700)
            if not path.exists() or path.read_text() != conf:
                _write(path, conf, 0o600)
                said = f'observing {sum(1 for line in conf.splitlines() if line.startswith("peer "))} peers'
            if self.proc is None or self.proc.poll() is not None:
                if self.proc is not None:
                    said = f'started again (it stopped with {self.proc.returncode})'
                self.proc = self.popen(['bash', str(prog), 'run'], stdin=subprocess.DEVNULL,
                                       env={**os.environ, 'STORAGEFORGE_PATH_CONF': str(path)})
                said = said or 'started'
        except OSError as exc:
            # the probe is measurement only: the node goes on without it, and says so
            said = f'not started: {exc}'
        if said and said != self.last:
            self._say(said)          # a failure that repeats each round is said once
        self.last = said or self.last
        return said

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _write(path: Path, text: str, mode: int) -> None:
    part = path.with_name(path.name + '.part')
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    os.chmod(part, mode)
    os.replace(part, path)


# ── on the controller ────────────────────────────────────────────────
def settings(conn) -> dict:
    """The ring setting: {'exits_eligible': bool, 'policy': {...}}. Exits may relay unless it says no."""
    try:
        v = json.loads(store.get_setting(conn, 'ring') or '{}')
    except ValueError:
        v = {}
    v = v if isinstance(v, dict) else {}
    return {'exits_eligible': v.get('exits_eligible') is not False, 'policy': ringpath.policy_of(v.get('policy'))}


def edge_ring(network: dict, links_: set, exits_eligible: bool = True) -> dict:
    """The edge network as a ring: every active member that has enrolled, every edges() pair as an edge and as a pair that matters."""
    nodes = {}
    for m in network.get('members') or []:
        if m.get('state') != 'active' or not m.get('public_key') or m.get('boot'):
            continue
        kind = m.get('kind')
        endpoint = sfnet.format_endpoint(m['endpoint'], m.get('endpoint_port') or network['port']) if m.get('endpoint') else None
        relay = exits_eligible and m.get('relay') is not False if kind == 'exit' else bool(m.get('relay')) if kind == 'site' else False
        nodes[m['host']] = {'name': m['host'], 'network': 'sfedge', 'kind': kind, 'endpoint': endpoint, 'nat': False, 'relay': relay,
                            'domain': m.get('domain') or None, 'address': m['address'], 'public_key': m['public_key'], 'agent': True}
    edges = sorted(e for e in edgenet.edges(network, links_) if e[0] in nodes and e[1] in nodes)
    return {'network': 'sfedge', 'nodes': nodes, 'edges': edges, 'pairs': edges}


def states(conn, now: int | None = None) -> tuple[dict, dict]:
    """({node: what its path probe last saw}, {node: when the controller got it}), from each node's last status and its last ship
    (now for a node that has not shipped)."""
    out, at = {}, {}
    for name, raw, shipped in conn.execute('SELECT name, status_json, last_ship FROM edge_nodes').fetchall():
        try:
            st = json.loads(raw or '{}')
        except ValueError:
            continue
        got = ringpath.parse_state(st.get('paths')) if isinstance(st, dict) and st.get('paths') else None
        if got is not None and got['self'] == name:
            out[name] = got
            at[name] = shipped if type(shipped) is int and shipped > 0 else now
    return out, at


def _choose(conn, network: dict, now: int) -> tuple:
    """(settings, ring, states, matrix, kept, choice): what choose() says now from the nodes' last statuses and what it said last."""
    s = settings(conn)
    ring = edge_ring(network, edgenet.links(conn), s['exits_eligible'])
    seen, at = states(conn, now)
    m = ringpath.matrix(seen, now, s['policy'], ring, at)
    try:
        kept = json.loads(store.get_setting(conn, KEY) or '{}')
    except ValueError:
        kept = {}
    kept = kept if isinstance(kept, dict) else {}
    choice = ringpath.choose(ring, m, kept.get('choice'), s['policy'], now)
    return s, ring, seen, m, kept, choice


def keep(conn, now: int | None = None) -> bool:
    """Keep what choose() says now for its hysteresis, when it changed: from the minute loop, so the hysteresis moves with time and
    not with who opens the page. True when it was written."""
    now = int(now if now is not None else time.time())
    network = edgenet.load(conn)
    if network is None:
        return False
    *_, kept, choice = _choose(conn, network, now)
    if ringpath.kept(choice) == kept.get('choice'):
        return False
    with store.tx(conn):
        store.set_setting(conn, KEY, json.dumps({'choice': ringpath.kept(choice), 'at': now}, sort_keys=True))
    return True


def paths(conn, now: int | None = None) -> dict:
    """The relay paths of the edge network, measured only: each node's probe as its last status carried it, the matrix, and per pair
    whether it would go through a relay and which ones. It writes nothing: keep() keeps the hysteresis."""
    now = int(now if now is not None else time.time())
    network = edgenet.load(conn)
    if network is None:
        return {'network': None, 'observe': True, 'nodes': [], 'matrix': [], 'pairs': [], 'allocations': [], 'problems': []}
    s, ring, seen, m, _, choice = _choose(conn, network, now)
    try:
        allocs, problems = ringpath.checked(ring, ringpath.allocations(ring, choice))
    except ringpath.RingError as exc:
        allocs, problems = [], [str(exc)]
    for name in ringpath.unprobed(ring):
        problems.append(f'{name}: the path probe takes names of letters, digits, space, dot, dash and underscore, up to 63, '
                        'so it runs none and its peers do not probe it')
    nodes = [{'name': n, 'kind': x['kind'], 'endpoint': x['endpoint'], 'relay': x['relay'], 'domain': x['domain'],
              'probes': ringpath.probes_of(ring, n), 'probe': {'seen': n in seen, 'written': (seen.get(n) or {}).get('written')}}
             for n, x in sorted(ring['nodes'].items())]
    return {'network': {'range': network['range'], 'iface': network.get('iface')}, 'observe': True, 'exits_eligible': s['exits_eligible'],
            'policy': s['policy'], 'ports': list(ringpath.RELAY_PORTS['sfedge']), 'nodes': nodes, 'matrix': ringpath.rows(m),
            'pairs': [choice[k] for k in sorted(choice)], 'allocations': allocs, 'problems': problems, 'now': now}
