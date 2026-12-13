"""Relay paths on the edge network (the ring, relay and lockdown design, section 3, phases 2 and 3): the path probe on each node, the
controller's matrix and its choice of relays, the signed paths that let a node steer, and the relays' forwards. The arithmetic is
storageforge_index's ringpath.py, shared by import.

**On a node** (exit, site, and the controller's link): Agent runs ringpath.AGENT, the same bash program the storage network's members
run, as a child of the node's own process. Its configuration comes from the set in use: sfedge/net.json gives the peers it probes
(caller_of: a site for its exits, the link for the exits, of two exits the first by name), each by key, its edge network address
and its name; sfedge/paths.json, once its signature verifies against the controller key the node pinned at enrolment, gives the
pairs it is the caller of, each with its relays, primary first. With such a pair the probe steers: when the direct path is down
(three probes, about 6 s) it points that one peer's endpoint at the first relay whose own leg it does not know to be dead
(`wg set IFACE peer KEY endpoint RELAY:PORT`), walks on to the next one when that path goes down too, and tries the direct path
again on a backoff (1, 2, 5 and 15 minutes; after a ping of the callee's own address outside the tunnel when it answers one). Only
the caller steers, so the two ends never pick different relays; the callee's WireGuard follows the authenticated packets to the
relay by itself. Allowed addresses, routes and rules never change. Without a paths file that verifies, the probe only observes.

**A relay** (an exit; a site only when the operator gives it a reachable endpoint and relay on): exit/relay-udp.json (a site's
site/relay-udp.json), signed the same way, lists its forwards: per allocation a UDP port in 41000-41999 and the callee's own
WireGuard listen endpoint from the controller's directory, never one learnt. Its firewall (relay_nft) rewrites what comes in on the
port to that endpoint and the source to its own address (DNAT and masquerade), and its forward chain lets through only that flow
(`ct status dnat` to exactly that address and port, and its replies) under a rate per source. It copies sealed WireGuard datagrams
and holds no key: one hop, never a chain (ringpath.validate()).

**Signed files.** {'payload': {..., 'node', 'kind', 'seq', 'made', 'expires'}, 'signature': both halves of the controller's hybrid
key over keys.canonical(payload), namespace keys.NS_PATHS}. A node takes one only when both halves verify, it names that node and
its kind; anything else is ignored as if it were not there (a forged or unsigned allocation never steers or forwards anything).
After `expires` the node keeps using the last one it verified and says stale: nothing is torn down for want of the controller.

**On the controller**: paths() builds the ring from the edge network (every edges() pair is a pair that matters), takes each
node's last `paths` with when the controller got it, and asks ringpath.matrix() and choose() what each pair would do. The relays'
ports are staged ahead of need by the reviewed plan ring-policy (KINDS here), which also sets `ring = {policy, exits_eligible}` and
each node's relay, failure domain and, for a site, the endpoint it relays at. Which staged relay comes first is data in the signed
paths, pre-authorised by that plan; every switch a node makes comes back in its status and is in the audit log (journal()).
keep(), from the minute loop (monitor.tick), keeps choose()'s hysteresis.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time
from pathlib import Path

from storageforge_index import ringpath, sfnet

from . import edgenet, keys, store

KEY = 'sfedge_ring'                # what choose() said last, for its hysteresis
ALLOC_KEY = 'sfedge_ring_alloc'    # the relays' ports the ring-policy plan staged
SIGNED_KEY = 'sfedge_ring_signed'  # the signed files made last, per node and kind: their seq, and the text while it is unchanged
JOURNAL_KEY = 'sfedge_ring_journal'  # per node, the time of the last switch put in the audit log
ECHO_RATE = '10/second'            # echo requests let in from each peer: the probe pings each every 2 s
ECHO_SET = 'path_echo4'            # a bucket per source address, so no one node can use up another's probes
PUB_ECHO_SET = 'echo4'             # the same on an exit's public side, for the callers' pings of its own address
RELAY_RATE = '25000/second'        # datagrams a relay passes on from one source address: a full WireGuard tunnel, and no flood
RELAY_BURST = 5000
RELAY_TOTAL = '50000/second'       # and from every source together, per allocation: what holds when the per-source set is full
RELAY_TOTAL_BURST = 10000
MAX_PUBLISHED = 1000               # the most relay ports an exit can say it publishes (the whole range)
RELAY_SETS = {'ip': 'relay_rate4', 'ip6': 'relay_rate6'}
STATE = 'path.json'
CONF = 'path.conf'
FILE_STATUS = 'paths-file.json'
PROGRAM = 'storageforge-path'
PATHS_FILE = 'sfedge/paths.json'
RELAY_FILE = {'exit': 'exit/relay-udp.json', 'site': 'site/relay-udp.json'}
VALID = 14 * 86400                 # a signed file's life; a node keeps using one past it, and says stale
RENEW = 7 * 86400                  # made again when less than this is left of it
MAX_PAIRS = 2000
MAX_RELAYS = 5
DOMAIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,39}')
# addresses a relay never forwards internet UDP to, unless it shares the callee's failure domain (the same site, the same LAN):
# private, shared (carrier-grade NAT), loopback, link-local, unique local, multicast, unspecified and reserved
LOCAL = tuple(ipaddress.ip_network(n) for n in ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
                                                 '192.168.0.0/16', '224.0.0.0/3', '::/127', '::ffff:0:0/96', 'fc00::/7', 'fe80::/10', 'ff00::/8'))
KEPT = {'paths': 'paths.kept.json', 'relay-udp': 'relay-udp.kept.json'}   # in the run folder: the last file that verified
KINDS = ('ring-policy',)
PUBLISHES = KINDS
PERMISSION = {'ring-policy': 'settings'}


class PathsError(ValueError):
    """A signed paths or forwards file that is not taken: the text says why."""


class RingPlanError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── signed files ─────────────────────────────────────────────────────
def sign_doc(key: keys.HybridKey, payload: dict) -> str:
    return json.dumps({'payload': payload, 'signature': key.sign(keys.NS_PATHS, keys.canonical(payload))}, indent=1, sort_keys=True) + '\n'


def _names(v) -> bool:
    return isinstance(v, list) and len(v) == 2 and all(isinstance(x, str) and edgenet.NAME.fullmatch(x) for x in v) and v[0] < v[1]


def _gen_ok(v) -> bool:
    """An allocation's generation: absent (1), or a whole number from 1."""
    return v is None or (type(v) is int and 1 <= v <= 2 ** 31)


def _check_payload(p, node: str, kind: str) -> dict:
    if not isinstance(p, dict) or p.get('format') != 1 or p.get('kind') != kind:
        raise PathsError(f'not a {kind} file')
    if p.get('node') != node:
        raise PathsError(f'the file is for {str(p.get("node"))[:63]!r}, not {node}')
    for k in ('seq', 'made', 'expires'):
        if type(p.get(k)) is not int or p[k] < (1 if k == 'seq' else 0):
            raise PathsError(f'its {k} is not a whole number')
    if p['expires'] <= p['made']:
        raise PathsError('it expires before it was made')
    lo, hi = ringpath.RELAY_PORTS['sfedge']
    if kind == 'paths':
        pairs = p.get('pairs')
        if not isinstance(pairs, list) or len(pairs) > MAX_PAIRS:
            raise PathsError('pairs is a list')
        for e in pairs:
            if not isinstance(e, dict) or not _names(e.get('pair')) or e.get('caller') not in e['pair'] or e.get('callee') not in e['pair'] \
                    or e['caller'] == e['callee'] or node not in e['pair'] or e.get('mode') not in ('direct', 'relay') \
                    or e.get('underlay') not in ('icmp', None) or not (e.get('direct') is None or ringpath.endpoint_ok(e['direct'])):
                raise PathsError('a pair is not one this node is an end of, or is not right')
            cands = e.get('candidates')
            if not isinstance(cands, list) or len(cands) > MAX_RELAYS:
                raise PathsError('a pair\'s relays are a list of at most 5')
            for c in cands:
                if not isinstance(c, dict) or not isinstance(c.get('relay'), str) or not edgenet.NAME.fullmatch(c['relay']) \
                        or c['relay'] in e['pair'] or not ringpath.endpoint_ok(c.get('endpoint')) or type(c.get('port')) is not int \
                        or not lo <= c['port'] <= hi or not str(c['endpoint']).endswith(f':{c["port"]}') or not _gen_ok(c.get('gen')):
                    raise PathsError('a relay of a pair is not right: its endpoint is its address and a port of the relay range')
        pol = p.get('policy')
        if not isinstance(pol, dict):
            raise PathsError('it has no policy')
    else:
        allocs = p.get('allocations')
        if not isinstance(allocs, list) or len(allocs) > hi - lo + 1:
            raise PathsError('allocations is a list')
        seen = set()
        for x in allocs:
            if not isinstance(x, dict) or type(x.get('port')) is not int or not lo <= x['port'] <= hi or x['port'] in seen \
                    or not ringpath.endpoint_ok(x.get('to')) or not _names(x.get('pair')) or node in x['pair'] \
                    or x.get('caller') not in x['pair'] or x.get('callee') not in x['pair'] or x['caller'] == x['callee'] \
                    or not _gen_ok(x.get('gen')):
                raise PathsError('an allocation is not right: a port of the relay range once, the callee\'s endpoint, a pair it is no end of')
            tport = int(str(x['to']).rsplit(':', 1)[1])
            if any(a <= tport <= b for a, b in ringpath.RELAY_PORTS.values()):
                raise PathsError('an allocation\'s target is a relay port: that would be a chain')
            seen.add(x['port'])
    return p


def verify_doc(text, public, node: str, kind: str, now: int | None = None) -> dict:
    """The payload of a signed file this node may take, with 'stale' (True past its expiry, when it is still used), or PathsError:
    not JSON, no signature or one half missing (a file without the post-quantum half is refused as one with none), a signature the
    controller's key did not make, another node's or another kind's file, a value out of shape."""
    if public is None:
        raise PathsError('no controller key pinned here: no signed file can be checked')
    try:
        doc = json.loads(text) if isinstance(text, (str, bytes)) else text
    except ValueError:
        raise PathsError('not JSON') from None
    if not isinstance(doc, dict) or set(doc) != {'payload', 'signature'} or not isinstance(doc['payload'], dict):
        raise PathsError('not signed: a signed file has exactly a payload and a signature')
    try:
        keys.verify(public, keys.NS_PATHS, keys.canonical(doc['payload']), doc['signature'])
    except (keys.EdgeSignError, TypeError, ValueError) as exc:
        raise PathsError(f'refused: {exc}') from None
    p = _check_payload(doc['payload'], node, kind)
    now = int(now if now is not None else time.time())
    return {**p, 'stale': now > p['expires']}


def read_signed(folder: Path | None, path: str, public, node: str, kind: str, now: int | None = None) -> tuple[dict | None, str | None]:
    """(payload, None), (None, why it is not taken), or (None, None) when the set has no such file."""
    if folder is None:
        return None, None
    try:
        text = (Path(folder) / path).read_text()
    except OSError:
        return None, None
    try:
        return verify_doc(text, public, node, kind, now), None
    except PathsError as exc:
        return None, str(exc)


def signed_kept(folder: Path | None, run: Path, path: str, public, node: str, kind: str,
                now: int | None = None) -> tuple[dict | None, str | None]:
    """(payload, why the set's own file is not taken): the set's file when it verifies, kept in the run folder as the last good one;
    when it does not, the last good one (still checked, and stale past its expiry) with why; with no such file in the set, nothing,
    and the kept one is forgotten. The probe, the firewall and the status all read through this, so they always act on one file."""
    keep = Path(run) / KEPT[kind]
    if folder is None:
        return None, None
    try:
        text = (Path(folder) / path).read_text()
    except OSError:
        keep.unlink(missing_ok=True)
        return None, None
    try:
        got = verify_doc(text, public, node, kind, now)
    except PathsError as exc:
        try:
            return verify_doc(keep.read_text(), public, node, kind, now), str(exc)
        except (OSError, PathsError):
            return None, str(exc)
    try:
        if not keep.exists() or keep.read_text() != text:
            _write(keep, text, 0o600)
    except OSError:
        pass                               # the run folder is the node's own: without it, nothing is kept, and the set's file is used
    return got, None


def controller_public(state: Path) -> dict | None:
    """The controller key this node pinned at enrolment, from its node.json."""
    try:
        return json.loads(keys.read_private(Path(state) / 'node.json', 1024 * 1024)).get('controller_public')
    except (OSError, ValueError, keys.EdgeSignError, AttributeError):
        return None


# ── on the node ──────────────────────────────────────────────────────
def node_ring(cfg: dict, name: str, kind: str) -> dict:
    """A ring of this node and its peers, as far as its net.json says: a peer with an endpoint is an exit (sites and the controller
    have none in an exit's set), and this node has one only when it is an exit. A site always dials."""
    nodes = {name: {'name': name, 'network': 'sfedge', 'kind': kind, 'endpoint': 'self' if kind == 'exit' else None, 'nat': False,
                    'address': cfg['address'], 'public_key': None, 'agent': True, 'dials': kind == 'site'}}
    edges = []
    for p in cfg.get('peers') or []:
        address = str(ipaddress.ip_network(p['allowed'][0], strict=False).network_address)
        nodes[p['name']] = {'name': p['name'], 'network': 'sfedge', 'kind': 'exit' if p.get('endpoint') else 'peer', 'endpoint': p.get('endpoint'),
                            'nat': False, 'address': address, 'public_key': p['public_key'], 'agent': True}
        edges.append(tuple(sorted((name, p['name']))))
    return {'network': 'sfedge', 'nodes': nodes, 'edges': sorted(edges), 'pairs': []}


def steer_of(paths: dict | None, cfg: dict, name: str) -> dict:
    """What the probe steers, from a verified paths payload: the pairs it names this node the caller of, whose other end is a peer in
    this node's net.json with an endpoint there. The direct endpoint is the one net.json gives (the node's own configuration), the
    relays those of the signed file, in its order."""
    out = {}
    peers = {p['name']: p for p in cfg.get('peers') or []}
    for e in (paths or {}).get('pairs') or []:
        if e['caller'] != name:
            continue                       # only the caller ever steers
        p = peers.get(e['callee'])
        if p is None or not p.get('endpoint') or not e['candidates']:
            continue
        out[e['callee']] = {'direct': p['endpoint'], 'underlay': e.get('underlay'), 'via': [(c['relay'], c['endpoint']) for c in e['candidates']]}
    return out


def conf_for(cfg: dict, name: str, kind: str, state: Path, paths: dict | None = None) -> str:
    """The probe's configuration for this node from its net.json and, when it has one that verified, its signed paths."""
    pol = (paths or {}).get('policy') if paths else None
    return ringpath.agent_conf(node_ring(cfg, name, kind), name, cfg['iface'], str(state), pol, steer_of(paths, cfg, name) or None)


def echo_set_line(name: str = ECHO_SET) -> str:
    return f'\tset {name} {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }}'


def echo_in_line(iface: str) -> str:
    """An exit's input: echo requests from its peers on the edge interface, at most ECHO_RATE from each. Only peers send there,
    each from the one address WireGuard holds it to."""
    return (f'\t\tiifname "{iface}" icmp type echo-request update @{ECHO_SET} {{ ip saddr limit rate {ECHO_RATE} }} counter accept '
            'comment "the path probe: echo requests from a peer, 10 a second from each"')


def echo_out_line(iface: str) -> str:
    """Output on the edge interface: echo requests to its peers (a site's and the link's to exits, an exit's to the exits it
    probes); the replies come back as established."""
    return f'\t\toifname "{iface}" icmp type echo-request counter accept comment "the path probe: echo requests to its peers"'


def _ep(text: str) -> tuple[str, int]:
    host, _, port = str(text).rpartition(':')
    return str(ipaddress.ip_address(host.strip('[]'))), int(port)


def _fam(addr: str) -> str:
    return 'ip6' if ':' in addr else 'ip'


def relay_nft(allocs: list[dict] | None, iface: str, not_from: tuple = (), not_saddr: tuple = (), bans: tuple = ()) -> dict:
    """A relay's part of its table, from a verified relay-udp payload's allocations: {'decl': lines in the table, 'chains': the nat
    chains, 'forward': lines for its forward chain}. Per allocation: what comes in on its port (not on the edge interface, nor on
    not_from's, the remote devices' interface, nor from not_saddr, the worker container) is sent to the callee's endpoint (DNAT)
    from the relay's own address (masquerade: an exit behind a published port or a 1:1 NAT does not have its public address on an
    interface); the forward chain passes only that flow, its first direction under RELAY_RATE from each source and RELAY_TOTAL from
    all of them, and its replies; first it drops a source in bans ((family, set) pairs: the operator's and CrowdSec's). Everything
    else forwarded is still dropped."""
    if not allocs:
        return {'decl': [], 'chains': [], 'forward': []}
    decl = ['\tcounter relay_dropped { comment "relayed: over the rate, or from a banned source" }'] + [
        f'\tset {RELAY_SETS[f]} {{ type ipv{4 if f == "ip" else 6}_addr; size 65535; flags dynamic,timeout; timeout 1m; }}' for f in ('ip', 'ip6')]
    pre = ['\tchain relay_dnat {', '\t\ttype nat hook prerouting priority dstnat; policy accept;']
    post = ['\tchain relay_snat {', '\t\ttype nat hook postrouting priority srcnat; policy accept;']
    ifs = ', '.join(f'"{i}"' for i in (iface, *not_from))
    match_if = f'iifname != {{ {ifs} }}' if not_from else f'iifname != "{iface}"'
    skip = ''.join(f' {_fam(a)} saddr != {a}' for a in not_saddr)
    fwd = [f'\t\tct status dnat ct direction original {fam} saddr @{name} counter name "relay_dropped" drop comment "relayed: a banned source"'
           for fam, name in bans]
    for x in sorted(allocs, key=lambda x: x['port']):
        addr, port = _ep(x['to'])
        fam, nf = _fam(addr), 'ipv6' if ':' in addr else 'ipv4'
        to = f'[{addr}]:{port}' if fam == 'ip6' else f'{addr}:{port}'
        what = f'relay {x["port"]}: {" and ".join(x["pair"])}, generation {int(x.get("gen") or 1)}'
        flow = f'ct status dnat ct original proto-dst {x["port"]}'
        pre.append(f'\t\t{match_if}{skip} meta nfproto {nf} udp dport {x["port"]} counter dnat {fam} to {to} comment "{what}"')
        post.append(f'\t\t{flow} {fam} daddr {addr} udp dport {port} counter masquerade comment "{what}"')
        fwd += [f'\t\t{flow} ct direction original {fam} daddr {addr} udp dport {port} update @{RELAY_SETS[fam]} '
                f'{{ {fam} saddr limit rate over {RELAY_RATE} burst {RELAY_BURST} packets }} counter name "relay_dropped" drop '
                f'comment "{what}: over the rate"',
                f'\t\t{flow} ct direction original {fam} daddr {addr} udp dport {port} limit rate over {RELAY_TOTAL} burst {RELAY_TOTAL_BURST} '
                f'packets counter name "relay_dropped" drop comment "{what}: over the rate of all sources"',
                f'\t\t{flow} ct direction original {fam} daddr {addr} udp dport {port} counter accept comment "{what}"',
                f'\t\t{flow} ct direction reply {fam} saddr {addr} udp sport {port} counter accept comment "{what}: its replies"']
    return {'decl': decl, 'chains': pre + ['\t}'] + post + ['\t}'], 'forward': fwd}


def egress_lines(paths: dict | None, wg_port: int, name: str, direct_of: dict | None = None) -> list[str]:
    """A caller's output rules for the pairs its verified paths name it the caller of: WireGuard from its listen port to its relays'
    41000-41999, and echo requests to the callee's own address (the ping before a trial of the direct path). direct_of: {peer: its
    address in this node's net.json}, the address the probe pings and tries (steer_of), which for the link may be another than the
    signed one; the signed one when net.json has none."""
    lo, hi = ringpath.RELAY_PORTS['sfedge']
    relays, under = set(), set()
    for e in (paths or {}).get('pairs') or []:
        if e['caller'] != name:
            continue
        relays |= {_ep(c['endpoint'])[0] for c in e['candidates']}
        own = (direct_of or {}).get(e['callee'])
        if e.get('underlay') == 'icmp' and (own or e.get('direct')):
            under.add(str(ipaddress.ip_address(own)) if own else _ep(e['direct'])[0])
    out = []
    for fam in ('ip', 'ip6'):
        rs = sorted((a for a in relays if _fam(a) == fam), key=ipaddress.ip_address)
        if rs:
            out.append(f'\t\t{fam} daddr {{ {", ".join(rs)} }} udp sport {int(wg_port)} udp dport {lo}-{hi} counter accept '
                       'comment "WireGuard through a relay of the signed paths"')
        us = sorted((a for a in under if _fam(a) == fam), key=ipaddress.ip_address)
        if us:
            icmp = 'icmp' if fam == 'ip' else 'icmpv6'
            out.append(f'\t\t{fam} daddr {{ {", ".join(us)} }} {icmp} type echo-request counter accept '
                       'comment "the path probe: the direct address, before it is tried again"')
    return out


def state_file(run: Path) -> Path:
    return Path(run) / STATE


def read_state(run: Path) -> dict | None:
    """What the probe last wrote, checked; None when there is nothing yet."""
    try:
        return ringpath.parse_state(state_file(run).read_text())
    except OSError:
        return None


def read_file_status(run: Path) -> dict | None:
    """What the Agent last said of the signed paths file: {'seq', 'made', 'expires', 'stale', 'error', 'steers'}."""
    try:
        v = json.loads((Path(run) / FILE_STATUS).read_text())
    except (OSError, ValueError):
        return None
    return file_status(v)


def file_status(v) -> dict | None:
    if not isinstance(v, dict):
        return None
    out = {}
    for k in ('seq', 'made', 'expires', 'steers'):
        out[k] = v.get(k) if type(v.get(k)) is int and v.get(k) >= 0 else None
    out['stale'] = v.get('stale') is True
    out['error'] = str(v['error'])[:300] if isinstance(v.get('error'), str) else None
    return out


class Agent:
    """The path probe as a child process: started once a set has the edge network, given a new configuration when the set changes,
    started again when it stopped, stopped with the node. public: the controller key the node pinned, which the paths file must be
    signed with for the probe to steer; the last file that verified is kept when a newer one does not."""

    def __init__(self, run: Path, out=None, popen=subprocess.Popen):
        self.run, self.out, self.popen, self.proc, self.last = Path(run), out, popen, None, None
        self.paths, self.paths_text, self.paths_error = None, None, None

    def _say(self, text: str) -> None:
        if self.out is not None:
            print(f'path probe: {text}', file=self.out)

    def _paths(self, folder: Path, name: str, public, now: int) -> None:
        """The signed paths through signed_kept(), as the firewall takes them: verified again only when the set's file changed."""
        try:
            text = (Path(folder) / PATHS_FILE).read_text()
        except OSError:
            text = None
        if text is not None and text == self.paths_text:
            if self.paths is not None:
                self.paths['stale'] = now > self.paths['expires']
            return
        paths, error = signed_kept(folder, self.run, PATHS_FILE, public, name, 'paths', now)
        if error and error != self.paths_error:
            self._say(f'the paths file is not taken ({error}); ' + ('the last one that verified is kept' if paths else 'it observes'))
        self.paths, self.paths_error, self.paths_text = paths, error, text

    def sync(self, folder: Path | None, name: str, kind: str, public=None, now: int | None = None) -> str | None:
        """Write the configuration the set in use makes, and have the probe running. Returns what it did, or None for nothing."""
        now = int(now if now is not None else time.time())
        try:
            text = (Path(folder) / edgenet.NET_FILE).read_text() if folder else None
        except OSError:
            text = None
        if not text:
            return None
        if public is not None:
            self._paths(Path(folder), name, public, now)
        try:
            cfg = edgenet.parse_config(text, name)
            conf = conf_for(cfg, name, kind, state_file(self.run), self.paths)
        except (edgenet.NetError, ringpath.RingError, ValueError, KeyError, IndexError) as exc:
            return f'not started: {exc}'
        prog, path = self.run / PROGRAM, self.run / CONF
        said = None
        steers = sum(1 for line in conf.splitlines() if line.startswith('path '))
        try:
            if not prog.exists() or prog.read_text() != ringpath.AGENT:
                _write(prog, ringpath.AGENT, 0o700)
            if not path.exists() or path.read_text() != conf:
                _write(path, conf, 0o600)
                n = sum(1 for line in conf.splitlines() if line.startswith("peer "))
                said = f'steering {steers} of {n} peers' if steers else f'observing {n} peers'
            p = self.paths or {}
            st = {'seq': p.get('seq'), 'made': p.get('made'), 'expires': p.get('expires'), 'stale': bool(p.get('stale')),
                  'error': self.paths_error, 'steers': steers}
            _write(self.run / FILE_STATUS, json.dumps(st, sort_keys=True), 0o644)
            if self.proc is None or self.proc.poll() is not None:
                if self.proc is not None:
                    said = f'started again (it stopped with {self.proc.returncode})'
                self.proc = self.popen(['bash', str(prog), 'run'], stdin=subprocess.DEVNULL,
                                       env={**os.environ, 'STORAGEFORGE_PATH_CONF': str(path)})
                said = said or 'started'
        except OSError as exc:
            # the probe is measurement and steering only: the node goes on without it, and says so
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
def _json_setting(conn, key: str, default):
    try:
        v = json.loads(store.get_setting(conn, key) or 'null')
    except ValueError:
        v = None
    return v if isinstance(v, type(default)) else default


def settings(conn) -> dict:
    """The ring setting: {'exits_eligible': bool, 'policy': {...}}. Exits may relay unless it says no."""
    v = _json_setting(conn, 'ring', {})
    return {'exits_eligible': v.get('exits_eligible') is not False, 'policy': ringpath.policy_of(v.get('policy'))}


def edge_ring(network: dict, links_: set, exits_eligible: bool = True, published: dict | None = None) -> dict:
    """The edge network as a ring: every active member that has enrolled, every edges() pair as an edge and as a pair that matters.
    A site dials its exits, so it is the caller of its pairs; its endpoint, when the ring-policy plan gave it one, is where it relays.
    published: {exit: how many relay ports, from 41000 on, it says it publishes} (its status): an exit relays only those, and none
    when it publishes none, so no caller is ever pointed at a port nothing reaches. A site's relay endpoint is the operator's word."""
    nodes = {}
    for m in network.get('members') or []:
        if m.get('state') != 'active' or not m.get('public_key') or m.get('boot'):
            continue
        kind = m.get('kind')
        if kind == 'site':
            endpoint = m.get('relay_endpoint') or None
        else:
            endpoint = sfnet.format_endpoint(m['endpoint'], m.get('endpoint_port') or network['port']) if m.get('endpoint') else None
        ports = int((published or {}).get(m['host']) or 0) if kind == 'exit' else None
        relay = exits_eligible and m.get('relay') is not False and ports > 0 if kind == 'exit' else bool(m.get('relay')) if kind == 'site' else False
        nodes[m['host']] = {'relay_ports': ports, 'name': m['host'], 'network': 'sfedge', 'kind': kind, 'endpoint': endpoint, 'nat': False, 'relay': relay,
                            'domain': m.get('domain') or None, 'address': m['address'], 'public_key': m['public_key'], 'agent': True,
                            'dials': kind in ('site', 'controller')}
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


def published(conn) -> dict:
    """{exit: how many relay ports it says it publishes}, from each node's last status (exit.relay_status)."""
    out = {}
    for name, raw in conn.execute('SELECT name, status_json FROM edge_nodes').fetchall():
        try:
            n = (json.loads(raw or '{}').get('relay') or {}).get('published')
        except (ValueError, AttributeError):
            continue
        if type(n) is int and 0 < n <= MAX_PUBLISHED:
            out[name] = n
    return out


def target_refusal(ring: dict, relay: str, callee: str) -> str | None:
    """Why this relay may not forward to this callee's endpoint, or None: its address is not one the internet routes (a relay on
    another network would send internet UDP into its own LAN) unless the relay and the callee share a failure domain, or the two
    addresses are of different families (an IPv4 relay never reaches an IPv6 endpoint)."""
    r, c = ring['nodes'].get(relay) or {}, ring['nodes'].get(callee) or {}
    got, mine = ringpath._endpoint(c.get('endpoint')), ringpath._endpoint(r.get('endpoint'))
    try:
        to = ipaddress.ip_address(got[0])
        at = ipaddress.ip_address(mine[0])
    except (TypeError, ValueError):
        return 'no address to forward to'
    if to.version != at.version:
        return f'{relay} is IPv{at.version} and {callee}\'s endpoint IPv{to.version}'
    if any(to in n for n in LOCAL if n.version == to.version) and not (r.get('domain') and r.get('domain') == c.get('domain')):
        return f'{callee}\'s endpoint {to} is not a public address, and {relay} is not in its failure domain'
    return None


def _files_in_use(conn) -> dict:
    """{node: what it said of its signed paths file}, from each node's last status."""
    out = {}
    for name, raw in conn.execute('SELECT name, status_json FROM edge_nodes').fetchall():
        try:
            st = json.loads(raw or '{}')
        except ValueError:
            continue
        got = file_status(st.get('paths_file')) if isinstance(st, dict) else None
        if got is not None:
            out[name] = got
    return out


def _choose(conn, network: dict, now: int, s: dict | None = None) -> tuple:
    """(settings, ring, states, matrix, kept, choice): what choose() says now from the nodes' last statuses and what it said last."""
    s = s or settings(conn)
    ring = edge_ring(network, edgenet.links(conn), s['exits_eligible'], published(conn))
    seen, at = states(conn, now)
    m = ringpath.matrix(seen, now, s['policy'], ring, at)
    kept = _json_setting(conn, KEY, {})
    # a pair its caller already steers through a relay is relayed, through that relay, as far as the hysteresis goes: the node acted
    # on its own probe (about 6 s) long before down_after, and the controller follows it rather than pulling it to another relay
    prev = dict(kept.get('choice') or {}) if isinstance(kept.get('choice'), dict) else {}
    for node, st in seen.items():
        for peer, p in st['peers'].items():
            k = ringpath.pair_key(node, peer)
            if p['mode'] == 'relay' and p['via'] and (prev.get(k) or {}).get('mode') != 'relay':
                prev[k] = {'mode': 'relay', 'primary': p['via'], 'better': None}
    choice = ringpath.choose(ring, m, prev, s['policy'], now)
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


def staged(conn) -> list[dict]:
    """The relays' ports the last ring-policy plan staged: [{'pair', 'relay', 'port', 'caller', 'callee', 'gen'}]."""
    return [x for x in _json_setting(conn, ALLOC_KEY, []) if isinstance(x, dict)]


def proposal(conn, network: dict, now: int, s: dict | None = None) -> tuple[list[dict], list[str]]:
    """(allocations, why some were refused): a port on each relay choose() ranks for every pair a relay could carry, staged ahead of
    need; one already staged for the same pair and relay keeps its port."""
    s, ring, _, _, _, choice = _choose(conn, network, now, s)
    want = {k: {**c, 'mode': 'relay', 'primary': c['candidates'][0], 'backups': c['candidates'][1:]}
            for k, c in choice.items() if c['possible'] and c['candidates']}
    why = []
    for k, c in want.items():
        keep = [r for r in c['candidates'] if not (t := target_refusal(ring, r, c['callee'])) or why.append(f'{r} for {c["a"]} and {c["b"]}: {t}')]
        c['candidates'], c['primary'], c['backups'] = keep, (keep or [None])[0], keep[1:]
    want = {k: c for k, c in want.items() if c['candidates']}
    try:
        allocs = ringpath.allocations(ring, want, [x for x in staged(conn) if not target_refusal(ring, x.get('relay'), x.get('callee'))])
    except ringpath.RingError as exc:
        return [], [str(exc)]
    allocs, refused = ringpath.checked(ring, allocs, {k for k, c in choice.items() if c['mode'] == 'relay'})
    return allocs, why + refused


def _relay_ep(ring: dict, relay: str, port: int) -> str | None:
    got = ringpath._endpoint(ring['nodes'][relay].get('endpoint'))
    if not got:
        return None
    try:
        ip = ipaddress.ip_address(got[0])
    except ValueError:
        return None
    return f'[{ip}]:{port}' if ip.version == 6 else f'{ip}:{port}'


def bodies(conn, network: dict, now: int) -> dict:
    """{node: {'paths': [pair, ...], 'relay-udp': [allocation, ...]}} from the staged allocations that still hold (their relay still
    may relay the pair, validate() still takes them), the relays of each pair ordered as staged with the controller's primary first
    when it relays the pair; and the policy the probes are to use."""
    s, ring, _, _, _, choice = _choose(conn, network, now)
    relayed = {k for k, c in choice.items() if c['mode'] == 'relay'}
    allocs = []
    for x in staged(conn):
        c = choice.get(x.get('pair'))
        if c is None or not c['possible'] or c['caller'] != x.get('caller') or x.get('relay') not in ring['nodes'] \
                or ringpath.eligible(ring, x['relay'], c['a'], c['b']) or target_refusal(ring, x['relay'], c['callee']):
            continue
        allocs.append(x)
    allocs, _ = ringpath.checked(ring, allocs, relayed)
    out: dict = {}
    by_pair: dict = {}
    for i, x in enumerate(allocs):
        by_pair.setdefault(x['pair'], []).append((i, x))
    for key in sorted(by_pair):
        c = choice[key]
        callee = ring['nodes'][c['callee']]
        direct = callee.get('endpoint')
        if not ringpath.endpoint_ok(direct):
            continue
        xs = [x for _, x in sorted(by_pair[key], key=lambda ix: (0 if c['mode'] == 'relay' and ix[1]['relay'] == c['primary'] else 1, ix[0]))]
        cands = [{'relay': x['relay'], 'endpoint': ep, 'port': x['port'], 'gen': int(x.get('gen') or 1)}
                 for x in xs[:MAX_RELAYS] if (ep := _relay_ep(ring, x['relay'], x['port']))]
        if not cands:
            continue
        entry = {'pair': [c['a'], c['b']], 'caller': c['caller'], 'callee': c['callee'], 'mode': c['mode'], 'direct': direct,
                 'underlay': 'icmp' if callee.get('kind') == 'exit' else None, 'candidates': cands}
        for n in (c['caller'], c['callee']):
            out.setdefault(n, {}).setdefault('paths', []).append(entry)
        for x in xs[:MAX_RELAYS]:
            out.setdefault(x['relay'], {}).setdefault('relay-udp', []).append(
                {'port': x['port'], 'to': direct, 'pair': [c['a'], c['b']], 'caller': c['caller'], 'callee': c['callee'],
                 'gen': int(x.get('gen') or 1)})
    pol = s['policy']
    return {'nodes': out, 'policy': {k: pol[k] for k in ('probe_every', 'misses', 'up_after', 'trial_backoff')},
            'kinds': {n: x['kind'] for n, x in ring['nodes'].items()}}


def _signed(ctl, conn, cache: dict, node: str, kind: str, body: dict, now: int) -> str:
    """The signed text of a body for a node: the one made last while the body is the same and has more than RENEW to live, else a
    new one with the next seq. cache: {'old': what the last publish made, 'new': what this one makes}."""
    sha = hashlib.sha256(keys.canonical(body)).hexdigest()
    k = f'{node}\n{kind}'
    old = cache['old'].get(k) or {}
    if old.get('sha') == sha and isinstance(old.get('text'), str) and old.get('expires', 0) - now > RENEW:
        cache['new'][k] = old
        return old['text']
    seq = int(old.get('seq') or 0) + 1
    payload = {**body, 'format': 1, 'kind': kind, 'node': node, 'seq': seq, 'made': now, 'expires': now + VALID}
    text = sign_doc(ctl.key, payload)
    cache['new'][k] = {'sha': sha, 'seq': seq, 'made': now, 'expires': now + VALID, 'text': text}
    return text


def files_for(ctl, conn, made: dict, node: str, kind: str, had, now: int, cache: dict) -> dict:
    """{path: (mode, text)} of the signed files a node's bundle carries: sfedge/paths.json for an end of a pair with staged relays,
    and a relay's forwards (exit/relay-udp.json, a site's site/relay-udp.json). A node whose last bundle had one and that has
    nothing now gets an empty one, so it lets go of what it had. had: the paths its last bundle carried."""
    if getattr(ctl, 'key', None) is None:
        return {}
    mine = made['nodes'].get(node) or {}
    out = {}
    if mine.get('paths') or PATHS_FILE in had:
        out[PATHS_FILE] = (0o644, _signed(ctl, conn, cache, node, 'paths', {'pairs': mine.get('paths') or [], 'policy': made['policy']}, now))
    rf = RELAY_FILE.get(kind)
    if rf and (mine.get('relay-udp') or rf in had):
        out[rf] = (0o644, _signed(ctl, conn, cache, node, 'relay-udp', {'allocations': mine.get('relay-udp') or []}, now))
    return out


def signing_cache(conn) -> dict:
    """{'old': the signed files the last publish made, by node and kind, 'new': {}} for a publish to fill."""
    return {'old': _json_setting(conn, SIGNED_KEY, {}), 'new': {}}


def save_cache(conn, cache: dict) -> None:
    """What this publish made is kept, and only that: a node that has none any more drops out."""
    if cache['new'] != cache['old']:
        store.set_setting(conn, SIGNED_KEY, json.dumps(cache['new'], sort_keys=True))


def renew_due(conn, now: int | None = None) -> bool:
    """Whether a signed file made last has less than RENEW to live: the minute loop publishes again, which makes it anew."""
    now = int(now if now is not None else time.time())
    return any(isinstance(v, dict) and v.get('expires', 0) - now <= RENEW for v in signing_cache(conn)['old'].values())


def journal(ctl, conn, now: int | None = None) -> int:
    """Every switch the nodes' probes reported since the last call, in the audit log (path-switch, by node and peer): one row per
    node and peer each call (the minute loop), with how many there were and the last few, so a pair that keeps switching does not
    fill the log. Returns how many switches."""
    seen, _ = states(conn, now)
    last = _json_setting(conn, JOURNAL_KEY, {})
    n, new = 0, dict(last)
    for node, st in sorted(seen.items()):
        since = last.get(node) if type(last.get(node)) is int else 0
        top = since
        for peer, p in sorted(st['peers'].items()):
            sws = [sw for sw in reversed(p['switches']) if type(sw.get('at')) is int and sw['at'] > since]
            if not sws:
                continue
            row = {k: str(sws[-1].get(k))[:80] for k in ('from', 'to', 'cause')} | {'at': sws[-1]['at']}
            if len(sws) > 1:
                row |= {'switches': len(sws), 'first_at': sws[0]['at'],
                        'each': [f'{sw["at"]} {str(sw.get("from"))[:40]} -> {str(sw.get("to"))[:40]} ({str(sw.get("cause"))[:20]})' for sw in sws[-5:]]}
            ctl.audit(conn, 'system', 'path-switch', 'ok', f'{node} to {peer}', row)
            top, n = max(top, sws[-1]['at']), n + len(sws)
        new[node] = top
    if new != last:
        store.set_setting(conn, JOURNAL_KEY, json.dumps(new, sort_keys=True))
    return n


def paths(conn, now: int | None = None) -> dict:
    """The relay paths of the edge network: each node's probe as its last status carried it, the matrix, per pair whether it goes
    through a relay and which ones, the relays the ring-policy plan staged, and the signed paths each node uses. It writes nothing:
    keep() keeps the hysteresis."""
    now = int(now if now is not None else time.time())
    network = edgenet.load(conn)
    if network is None:
        return {'network': None, 'observe': True, 'nodes': [], 'matrix': [], 'pairs': [], 'allocations': [], 'staged': [], 'switches': [],
                'problems': []}
    s, ring, seen, m, _, choice = _choose(conn, network, now)
    try:
        allocs, problems = ringpath.checked(ring, ringpath.allocations(ring, choice))
    except ringpath.RingError as exc:
        allocs, problems = [], [str(exc)]
    for name in ringpath.unprobed(ring):
        problems.append(f'{name}: the path probe takes names of letters, digits, space, dot, dash and underscore, up to 63, '
                        'so it runs none and its peers do not probe it')
    made = bodies(conn, network, now)
    cache, used = signing_cache(conn)['old'], _files_in_use(conn)
    own = {m['host']: m.get('relay') for m in network['members']}
    nodes = []
    for n, x in sorted(ring['nodes'].items()):
        signed = (cache.get(f'{n}\npaths') or {})
        nodes.append({'name': n, 'kind': x['kind'], 'endpoint': x['endpoint'], 'relay': x['relay'], 'domain': x['domain'],
                      'relay_own': own.get(n) is not False if x['kind'] == 'exit' else bool(own.get(n)),
                      'probes': ringpath.probes_of(ring, n), 'probe': {'seen': n in seen, 'written': (seen.get(n) or {}).get('written'),
                                                                       'mode': (seen.get(n) or {}).get('mode')},
                      'paths': {'made': signed.get('seq'), 'in_use': (used.get(n) or {}).get('seq'), 'stale': (used.get(n) or {}).get('stale'),
                                'error': (used.get(n) or {}).get('error'), 'steers': (used.get(n) or {}).get('steers'),
                                'forwards': len((made['nodes'].get(n) or {}).get('relay-udp') or [])}})
    switches = sorted(({'node': node, 'peer': peer, **sw} for node, st in seen.items() for peer, p in st['peers'].items()
                       for sw in p['switches']), key=lambda w: -(w.get('at') if type(w.get('at')) is int else 0))[:50]
    now_paths = {}
    for node, st in seen.items():
        for peer, p in st['peers'].items():
            now_paths[ringpath.pair_key(node, peer)] = {'by': node, 'mode': p['mode'], 'via': p['via']}
    pairs = [{**choice[k], 'now': now_paths.get(k)} for k in sorted(choice)]
    st_alloc = [{**x, 'ends': x['pair'].split('\n')} for x in staged(conn)]
    return {'network': {'range': network['range'], 'iface': network.get('iface')}, 'observe': not st_alloc, 'exits_eligible': s['exits_eligible'],
            'policy': s['policy'], 'ports': list(ringpath.RELAY_PORTS['sfedge']), 'nodes': nodes, 'matrix': ringpath.rows(m),
            'pairs': pairs, 'allocations': allocs, 'staged': st_alloc, 'switches': switches, 'problems': problems, 'now': now}


# ── the ring-policy plan ─────────────────────────────────────────────
def _settings_text(s: dict, network: dict) -> dict:
    nodes = {}
    for m in network.get('members') or []:
        if m.get('state') != 'active' or m.get('kind') not in ('exit', 'site'):
            continue
        if m['kind'] == 'exit':
            r = 'relays' if s['exits_eligible'] and m.get('relay') is not False else 'does not relay'
        else:
            r = f'relays at {m["relay_endpoint"]}' if m.get('relay') and m.get('relay_endpoint') else 'does not relay'
        nodes[m['host']] = r + (f', failure domain {m["domain"]}' if m.get('domain') else '')
    pol = s['policy']
    return {'exits relay': 'yes' if s['exits_eligible'] else 'no, unless one is set to', 'nodes': nodes or '(none)',
            'probe': f'every {pol["probe_every"]} s, down after {pol["misses"]} misses',
            'hysteresis': f'relayed after {pol["down_after"]} s down, back after {pol["up_after"]} s up, another relay only {pol["better_by"]}% faster',
            'trial return': ', '.join(f'{x} s' for x in pol['trial_backoff']), 'relays per pair': 1 + pol['backups']}


def _allocs_text(allocs: list[dict]) -> list[str] | str:
    return [f'{" and ".join(x["pair"].split(chr(10)))}: {x["relay"]} port {x["port"]} (steered by {x["caller"]})'
            for x in sorted(allocs, key=lambda x: (x['pair'], x['relay']))] or '(none)'


def current(conn, obj: str) -> dict | None:
    network = edgenet.load(conn)
    if network is None:
        return None
    if obj == 'ring:settings':
        return _settings_text(settings(conn), network)
    if obj == 'ring:relays':
        return {'staged': _allocs_text(staged(conn))}
    return None


def _check(conn, network: dict, p: dict) -> tuple[dict, dict]:
    """(the new ring setting, {node: {relay, domain, relay_endpoint}} changes), checked."""
    s = settings(conn)
    v = _json_setting(conn, 'ring', {})
    pol = dict(v.get('policy') or {}) if isinstance(v.get('policy'), dict) else {}
    if 'policy' in p:
        if not isinstance(p['policy'], dict):
            raise RingPlanError('policy is an object')
        for k, x in p['policy'].items():
            if k == 'trial_backoff':
                if not (isinstance(x, list) and 1 <= len(x) <= 4 and all(type(i) is int and 10 <= i <= 86400 for i in x)):
                    raise RingPlanError('trial_backoff is a list of 1 to 4 times, 10 to 86400 seconds each')
            elif k in ringpath.LIMITS:
                lo, hi = ringpath.LIMITS[k]
                if type(x) is not int or not lo <= x <= hi:
                    raise RingPlanError(f'{k} is a whole number from {lo} to {hi}')
            else:
                raise RingPlanError(f'no such policy setting: {str(k)[:40]}')
            pol[k] = x
    exits = s['exits_eligible']
    if 'exits_eligible' in p:
        if not isinstance(p['exits_eligible'], bool):
            raise RingPlanError('exits_eligible is true or false')
        exits = p['exits_eligible']
    changes = {}
    for name, want in (p.get('nodes') or {}).items():
        m = edgenet.member(network, str(name))
        if m is None or m.get('state') != 'active' or m.get('kind') not in ('exit', 'site') or not isinstance(want, dict):
            raise RingPlanError(f'{str(name)[:63]} is not an exit or a site on the edge network', 404)
        ch = {}
        if 'domain' in want:
            d = want['domain']
            if d not in (None, '') and not (isinstance(d, str) and DOMAIN.fullmatch(d)):
                raise RingPlanError('a failure domain is up to 40 letters, digits, dots, dashes and underscores')
            ch['domain'] = d or None
        if 'endpoint' in want:
            if m['kind'] != 'site':
                raise RingPlanError('an exit relays at its own endpoint (exit-endpoint plans it)')
            if want['endpoint']:
                try:
                    addr, port = edgenet.parse_endpoint(want['endpoint'])
                except edgenet.NetError as exc:
                    raise RingPlanError(str(exc)) from None
                if port is None:
                    raise RingPlanError('a site\'s relay endpoint is address:port, its WireGuard port as the internet reaches it')
                ch['relay_endpoint'] = sfnet.format_endpoint(addr, port)
            else:
                ch['relay_endpoint'] = None
        if 'relay' in want:
            if not isinstance(want['relay'], bool):
                raise RingPlanError('relay is true or false')
            ch['relay'] = want['relay']
        if m['kind'] == 'site' and ch.get('relay', m.get('relay')) and not ch.get('relay_endpoint', m.get('relay_endpoint')):
            raise RingPlanError(f'{name}: a site relays only at a reachable endpoint: give it one')
        changes[m['host']] = ch
    return {'policy': pol, 'exits_eligible': exits}, changes


def _apply_nodes(network: dict, changes: dict) -> dict:
    for name, ch in changes.items():
        m = edgenet.member(network, name)
        for k, v in ch.items():
            if v is None or (k == 'relay' and v is True and m.get('kind') == 'exit'):
                m.pop(k, None)
            else:
                m[k] = v
    return network


def plan(ctl, conn, kind: str, p: dict, now: int) -> tuple[dict, list[dict], str]:
    """ring-policy: the ring setting (policy, whether exits relay), each node's relay, failure domain and, for a site, the endpoint it
    relays at; and the relays' ports staged for every pair a relay could carry, as choose() ranks them now. The diff shows both;
    applying it stages exactly the ports shown."""
    network = edgenet.load(conn)
    if network is None:
        raise RingPlanError('there is no edge network yet', 409)
    ring_setting, changes = _check(conn, network, p)
    s = {'exits_eligible': ring_setting['exits_eligible'], 'policy': ringpath.policy_of(ring_setting['policy'])}
    after_net = _apply_nodes(json.loads(json.dumps(network)), changes)
    allocs, problems = proposal(conn, after_net, now, s)
    before_s, before_a = current(conn, 'ring:settings'), current(conn, 'ring:relays')
    after_s, after_a = _settings_text(s, after_net), {'staged': _allocs_text(allocs)}
    if problems:
        after_a['refused'] = problems[:20]
    if (after_s, after_a) == (before_s, before_a):
        raise RingPlanError('that changes nothing')
    kept = {'ring': ring_setting, 'nodes': changes, 'allocations': allocs}
    return kept, [{'object': 'ring:settings', 'before': before_s, 'after': after_s},
                  {'object': 'ring:relays', 'before': before_a, 'after': after_a}], \
        f'relay paths: {len(allocs)} relay port(s) staged for {len({x["pair"] for x in allocs})} pair(s)'


def do(ctl, conn, plan_: dict, actor: str, now: int, shown: dict) -> dict:
    p = plan_['params']
    network = edgenet.load(conn)
    edgenet.save(conn, _apply_nodes(network, p['nodes']))
    store.set_setting(conn, 'ring', json.dumps(p['ring'], sort_keys=True))
    store.set_setting(conn, ALLOC_KEY, json.dumps(p['allocations'], sort_keys=True))
    ctl.audit(conn, actor, 'ring-policy', 'ok', 'settings:ring',
              {'plan': plan_['id'], 'exits_eligible': p['ring']['exits_eligible'], 'nodes': sorted(p['nodes']),
               'allocations': len(p['allocations'])})
    return {'allocations': len(p['allocations'])}
