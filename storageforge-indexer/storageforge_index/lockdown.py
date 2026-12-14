"""Lockdown: SSH and the administration panels of a host answer only over the storage network (the ring design, section 2).

This version builds the first stage, observe, and the way back, absent. Enforce, its confirm sequence over the storage network, the
lifeline, verify() and the controller's own machine come with a later version: plan() refuses enforce with that reason.

    PANELS            which scanned listener is an administration panel, and its port
    ports_of()        the ports a host's last reading shows such a panel on, and the ones the operator added
    nft_text()        the table inet storageforge_lockdown a host loads: observe counts and logs who would be cut, and drops nothing
    preflight()       every precondition for a host, each a refusal or a warning with its reason (each refusal is also enforced by
                      the plan check and, where the host can tell, by the step's script: steps_lockdown.py)
    dependents()      what reaches the host's admin ports from outside the storage network today, with a fix to review for each:
                      Proxmox cluster peers, a tailnet interface, move jobs on LAN SSH, API connections, sources seen in observe
    would_cut()       the observe table's counters and its log, as "would have been cut" per source and port
    plan()            a change plan with one mgmt-lockdown step per host (observe or absent), refused while a precondition fails
    off_plan()        absent on every host given, in reverse order
    state()           each host's row, with what its last reading shows of the table
    verify()          a stub: the exposure check after an enforce comes with enforce

Nothing here reaches a host except preflight's probes of the admin ports over the storage network (a TCP connect, and a TLS handshake
for an HTTPS panel). The step loads the table through storageforge-fwrules under its own rollback unit, sf-lock-rollback.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import time

from . import alerts
from .db import Conn

TABLE = 'storageforge_lockdown'
PRIORITY = -145                     # after storageforge-fwrules' own (-150), before the storage network's default deny (-140)
LOG_PREFIX = 'sf-lockdown '
LOG_RATE = '10/minute'             # every source together: what the log can grow by
LOG_PER_SOURCE = '2/minute'        # one source: a flood from a few sources cannot fill the log's share alone
LOG_SOURCES = 4096                 # sources remembered for that, each for 10 minutes; one more is not logged, and is still counted
MODES = ('observe', 'enforce', 'absent')
PLANNED = ('observe', 'absent')     # what this version plans
ENFORCE_LATER = 'enforce comes with a later version: this version plans observe and absent only'
DRILL_FRESH = 24 * 3600             # a path drill counts for a day
OBSERVE_MIN = 24 * 3600             # what an enforce will wait for (recorded now: observe_since)
SETTINGS_KEY = 'lockdown'
ORIGIN = 'lockdown'                # changes.save_plan: only plan() saves a mgmt-lockdown step, or an sfnet-rules step with lockports
DEFAULTS = {'default_rollback': 10, 'batch_size': 3, 'lifeline': True, 'lifeline_minutes': 30, 'controller_machine': None}
CGNAT = ipaddress.ip_network('100.64.0.0/10')      # Tailscale's addresses, and also an ISP's: never exempted as a range

# process (as ss names it, cut to 15 characters) -> port, 'sshport' (the host's SSH port and the ports sshd listens on) or 'own' (every
# TCP port the process listens on). TrueNAS's nginx counts only beside middlewared. Unknown listeners are never added.
PANELS = (
    ('sshd', 'sshport', 'SSH'),
    ('pveproxy', 8006, 'Proxmox VE'),
    ('spiceproxy', 3128, 'Proxmox VE SPICE proxy'),
    ('proxmox-backup-proxy', 8007, 'Proxmox Backup Server'),
    ('proxmox-backup-', 8007, 'Proxmox Backup Server'),
    ('proxmox-datacenter-api', 8443, 'Proxmox Datacenter Manager'),
    ('proxmox-datacen', 8443, 'Proxmox Datacenter Manager'),
    ('storageforge-in', 8443, 'the controller\'s web UI'),
    ('cockpit-ws', 9090, 'Cockpit'),
    ('miniserv.pl', 10000, 'Webmin'),
    ('middlewared', 'truenas', 'TrueNAS'),
    ('emhttpd', 'own', 'Unraid'),
    ('portainer', 9443, 'Portainer'),
    ('sfagent', 7843, 'the agent receiver'),
)
TLS_PORTS = frozenset({443, 8006, 8007, 8443, 9090, 9443, 10000})
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')        # a whole name, no wildcard: what the kernel allows, less '@', ':' and '*'
TAILNET_IFACE = re.compile(r'tailscale\d{0,3}')
TUNNEL_TYPE = 'none'               # ip link's link/<type> of a layer-3 tunnel with no link layer: WireGuard, tun (tailscale0)
WHY = re.compile(r'[^\0\r\n]{3,200}')
EXEMPT_LINE = re.compile(r'(?P<what>\S+)\s+(?P<ports>\*|\d{1,5}(?:,\d{1,5}){0,31})\s+(?P<why>.+)')
ACKS = {'single_path': '{host} has one path', 'skip_observe': 'skip observe on {host}'}


class LockdownError(ValueError):
    """A refusal, with each precondition that failed (refusals: [{'code', 'text'}])."""

    def __init__(self, text: str, refusals: list | None = None):
        super().__init__(text)
        self.refusals = refusals or []


def settings(conn: Conn) -> dict:
    got = alerts.get_setting(conn, SETTINGS_KEY) or {}
    return {**DEFAULTS, **{k: v for k, v in got.items() if k in DEFAULTS}} if isinstance(got, dict) else dict(DEFAULTS)


def set_controller_machine(conn: Conn, host: str | None, actor: str) -> dict:
    """The scanned host the controller runs on, when it is not a member through its own link: never in a batch with others, and
    left out unless named alone."""
    cur = settings(conn)
    if host:
        name = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': str(host)})
        if not name:
            raise LockdownError(f'{host} has not been scanned')
        host = name
    cur['controller_machine'] = host or None
    alerts.set_setting(conn, SETTINGS_KEY, cur, actor)
    return cur


# ── ports ─────────────────────────────────────────────────────────────
def _ssh_port(conn: Conn, host: str) -> int:
    return int(conn.scalar('SELECT ssh_port FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host}) or 22)


def panels_of(reading: dict | None, ssh_port: int = 22) -> list[dict]:
    """[{'port', 'what', 'process'}] for every listener of the reading that is an administration panel (PANELS), and SSH."""
    listeners = [x for x in (reading or {}).get('listeners') or [] if isinstance(x, dict) and x.get('proto') == 'tcp']
    names = {n for x in listeners for n in x.get('process') or []}
    out: dict[int, dict] = {int(ssh_port): {'port': int(ssh_port), 'what': 'SSH', 'process': 'sshd'}}
    for proc, port, what in PANELS:
        if proc not in names:
            continue
        mine = sorted({int(x['port']) for x in listeners if proc in (x.get('process') or []) and isinstance(x.get('port'), int)})
        if port == 'sshport' or port == 'own':
            ports = mine
        elif port == 'truenas':
            ports = sorted({int(x['port']) for x in listeners if 'nginx' in (x.get('process') or []) and x.get('port') in (80, 443)})
        else:
            ports = [port] if port in mine else []
        for p in ports:
            out.setdefault(p, {'port': p, 'what': what, 'process': proc})
    return [out[p] for p in sorted(out)]


def _ports(v) -> list[int]:
    if isinstance(v, str):
        v = [x for x in re.split(r'[,\s]+', v) if x]
    out = []
    for x in v or []:
        if isinstance(x, bool) or not re.fullmatch(r'\d{1,5}', str(x)) or not 0 < int(x) < 65536:
            raise LockdownError(f'{x!r} is not a port')
        if int(x) not in out:
            out.append(int(x))
    return sorted(out)


def ports_of(conn: Conn, host: str, reading: dict | None = None, row: dict | None = None) -> list[int]:
    """What the lockdown fences on this host: the panels its last reading shows, SSH always, and the ports the operator added."""
    from . import inframeasure
    reading = inframeasure.reading(conn, host) if reading is None else reading
    row = get(conn, host) if row is None else row
    return sorted({*(p['port'] for p in panels_of(reading, _ssh_port(conn, host))), *(row or {}).get('ports', [])})


# ── exemptions ───────────────────────────────────────────────────────
def exempt_entry(e: dict, ports: list[int] | None = None) -> dict:
    """{cidr | iface, ports, why} checked: a network (never one of every address), or a whole interface name; the ports, a subset of
    the locked ones ([] for all of them); a reason. A range inside 100.64.0.0/10 wider than one address is refused: that is a
    tailnet's space, and an ISP's too, so a tailnet is exempted by its interface."""
    if not isinstance(e, dict):
        raise LockdownError('an exemption is {cidr or iface, ports, why}')
    why = str(e.get('why') or '').strip()
    if not WHY.fullmatch(why):
        raise LockdownError('each exemption needs a reason, 3 to 200 characters on one line')
    p = _ports(e.get('ports') or [])
    if ports is not None and any(x not in ports for x in p):
        raise LockdownError(f'an exemption names ports the lockdown does not fence: {", ".join(str(x) for x in p if x not in ports)}')
    if e.get('iface') and e.get('cidr'):
        raise LockdownError('an exemption is for a network or for an interface, not both')
    if e.get('iface') is not None:
        iface = str(e['iface'])
        if not IFACE.fullmatch(iface) or iface == 'lo':
            raise LockdownError(f'{iface!r} is not an interface name: letters, digits, dot, dash and underscore, up to 15, no wildcard')
        return {'iface': iface, 'ports': p, 'why': why}
    try:
        net = ipaddress.ip_network(str(e.get('cidr') or '').strip(), strict=False)
    except ValueError:
        raise LockdownError(f'{e.get("cidr")!r} is not an address or a network') from None
    if net.prefixlen == 0:
        raise LockdownError('an exemption of every address is no lockdown')
    if net.version == 4 and net.subnet_of(CGNAT) and net.num_addresses > 1 or net.version == 4 and CGNAT.subnet_of(net):
        raise LockdownError(f'{net} is shared address space (100.64.0.0/10): a tailnet uses it, and so can an ISP on the LAN or WAN side. '
                            'Exempt the tailnet by its interface (tailscale0) instead')
    return {'cidr': str(net), 'ports': p, 'why': why}


def iface_problem(reading: dict | None, iface: str, controller_lan=(), *, sure: bool = True) -> str | None:
    """Why an interface may not be exempted on this host, or None. Only a layer-3 tunnel is (a tailnet's tailscale0, a WireGuard or
    tun interface: no link layer, type 65534), never the interface of the default route nor one on the controller's own LAN: an
    exemption of either would take every LAN source past the lockdown (link/none in ip link). sure: refuse too when the reading cannot tell (an interface
    it does not show, a reading from before it said each one's link type); with sure False only what the reading shows wrong refuses."""
    ld = (reading or {}).get('lockdown') or {}
    kinds = ld.get('kinds') or {}
    if iface in (ld.get('default') or []):
        return f'{iface} carries the default route: exempting it would let every source past the lockdown'
    for cidr in (ld.get('addresses') or {}).get(iface) or []:
        try:
            net = ipaddress.ip_interface(cidr).network
        except ValueError:
            continue
        hit = [a for a in controller_lan if _ip(a) and ipaddress.ip_address(a) in net]
        if hit:
            return f'{iface} is on the controller\'s own LAN ({", ".join(hit)}): exempting it would make the lockdown impossible to prove'
    if iface in kinds and kinds[iface] != TUNNEL_TYPE:
        return f'{iface} is no tunnel interface (it has a link layer): only a tailnet, WireGuard or tun interface is exempted by name; exempt an address instead'
    if sure and iface not in kinds:
        return f'the last reading of this host does not show {iface} as a tunnel interface: bring it up, scan the host, then plan'
    return None


def exempt_lines(exempt: list[dict]) -> str:
    """The exemptions as the step's field holds them: one per line, `CIDR|iface:NAME PORTS|* WHY`."""
    return '\n'.join(f'{("iface:" + e["iface"]) if e.get("iface") else e["cidr"]} {",".join(str(p) for p in e["ports"]) or "*"} {e["why"]}' for e in exempt)


def parse_exempt_lines(text: str, ports: list[int] | None = None) -> list[dict]:
    out = []
    for n, line in enumerate(str(text or '').splitlines(), 1):
        if not line.strip():
            continue
        m = EXEMPT_LINE.fullmatch(line.strip())
        if not m:
            raise LockdownError(f'exemption line {n}: CIDR or iface:NAME, then the ports (22,8006 or *), then why')
        what = m['what']
        e = {'iface': what[6:]} if what.startswith('iface:') else {'cidr': what}
        out.append(exempt_entry({**e, 'ports': [] if m['ports'] == '*' else m['ports'], 'why': m['why']}, ports))
    return out


def _covers(e: dict, port: int) -> bool:
    return not e['ports'] or port in e['ports']


def exempted(exempt: list[dict], source: str | None, port: int, iface: str | None = None) -> dict | None:
    for e in exempt:
        if not _covers(e, port):
            continue
        if e.get('iface') and iface and e['iface'] == iface:
            return e
        if e.get('cidr') and source:
            try:
                if ipaddress.ip_address(source) in ipaddress.ip_network(e['cidr']):
                    return e
            except ValueError:
                continue
    return None


# ── the table ────────────────────────────────────────────────────────
def nft_text(iface: str, ports: list[int], exempt: list[dict], mode: str = 'observe') -> str:
    """The table, whole. Observe: who is not on the storage network interface and not exempted is logged (at most LOG_RATE) and
    counted per port, and let through. There is no drop in it; the drop of enforce comes with a later version."""
    if mode != 'observe':
        raise LockdownError(ENFORCE_LATER if mode == 'enforce' else 'absent loads no table')
    if not IFACE.fullmatch(iface or ''):
        raise LockdownError(f'{iface!r} is not an interface name')
    ports = _ports(ports)
    if not ports:
        raise LockdownError('no port to fence')
    exempt = [exempt_entry(e, ports) for e in exempt]
    pset = lambda p: '{ ' + ', '.join(str(x) for x in (p or ports)) + ' }'      # noqa: E731
    body = ['iifname "lo" accept',
            'ct state established,related accept',
            f'iifname "{iface}" return comment "lock-sfnet"']
    for i, e in enumerate(exempt, 1):
        if e.get('iface'):
            body.append(f'iifname "{e["iface"]}" return comment "lock-exempt-{i}"' if not e['ports']
                        else f'iifname "{e["iface"]}" tcp dport {pset(e["ports"])} accept comment "lock-exempt-{i}"')
        else:
            fam = 'ip6' if ':' in e['cidr'] else 'ip'
            body.append(f'{fam} saddr {e["cidr"]} tcp dport {pset(e["ports"])} accept comment "lock-exempt-{i}"')
    # the log: at most LOG_PER_SOURCE from one source (remembered in a set of its own), then at most LOG_RATE from all of them
    for fam, key in (('4', 'ip saddr'), ('6', 'ip6 saddr')):
        body.append(f'tcp dport {pset(None)} update @lock_src{fam} {{ {key} limit rate {LOG_PER_SOURCE} burst 3 packets }} '
                    f'limit rate {LOG_RATE} burst 20 packets counter log prefix "{LOG_PREFIX}" level info comment "lock-log{fam}"')
    body += [f'tcp dport {p} counter comment "lock-port-{p}"' for p in ports]
    head = ['# Lockdown in observe mode, written by the controller (lockdown.py): who reaches an administration port other than over',
            f'# {iface} is logged and counted, and let through. Nothing is dropped. Change it with a plan: a change made here is undone.',
            f'table inet {TABLE} {{']
    sets = [f'  set lock_src{fam} {{ type {t}; size {LOG_SOURCES}; flags dynamic,timeout; timeout 10m; }}' for fam, t in (('4', 'ipv4_addr'), ('6', 'ipv6_addr'))]
    chain = ['  chain input {', f'    type filter hook input priority {PRIORITY}; policy accept;']
    return '\n'.join(head + sets + chain + [f'    {x}' for x in body] + ['  }', '}']) + '\n'


# ── what readings say ────────────────────────────────────────────────
KV = re.compile(r'(?:^| )(IN|OUT|SRC|DST|PROTO|DPT)=(\S*)')
# The kernel's own line, and nothing else: anything that reaches a log can hold the words "sf-lockdown IN=", a login name tried over
# SSH among them. The reading's lines come from journalctl -k (the kernel's transport only), and are anchored to "<time> <host>
# kernel: " right before the prefix; a stored line counts only when the journal says the kernel wrote it (stored_log_lines).
LOG_LINE = re.compile(r'^(?P<at>\d{9,11}(?:\.\d{1,9})?) [A-Za-z0-9_.-]{1,253} kernel: (?:\[ *\d+\.\d+\] )?' + re.escape(LOG_PREFIX) + r'(?P<rest>IN=.*)$')
LOG_MESSAGE = re.compile(r'^(?:\[ *\d+\.\d+\] )?' + re.escape(LOG_PREFIX) + r'(?P<rest>IN=.*)$')


def parse_log(line: str, *, message: bool = False, at: float | None = None) -> dict | None:
    """One line of the lockdown's log, as journalctl -k -o short-unix writes it ('1734000000.123 pve1 kernel: sf-lockdown IN=vmbr0 OUT=
    ... SRC=192.168.1.20 DST=192.168.1.10 ... PROTO=TCP SPT=51515 DPT=8006 ...'), or (message) the kernel's message alone as the
    journal stores it, at that time: {'at', 'iface', 'source', 'port'}. None for anything else, a line where the prefix is not
    where the kernel puts it, and one without the fields the kernel always writes (IN, SRC, DST, PROTO, DPT)."""
    m = (LOG_MESSAGE if message else LOG_LINE).match(str(line or ''))
    if not m:
        return None
    kv: dict = {}
    for k, v in KV.findall(m['rest']):
        kv.setdefault(k, v)                 # the first: where the kernel writes it
    if not all(k in kv for k in ('IN', 'SRC', 'DST', 'PROTO', 'DPT')) or kv['PROTO'].upper() != 'TCP':
        return None
    try:
        ipaddress.ip_address(kv['DST'])
    except ValueError:
        return None
    src, port = kv.get('SRC') or '', kv.get('DPT') or ''
    try:
        src = ipaddress.ip_address(src).compressed
    except ValueError:
        return None
    if not port.isdigit() or not 0 < int(port) < 65536:
        return None
    iface = kv.get('IN') or None
    when = at if message else float(m['at'])
    return {'at': when, 'iface': iface if iface and IFACE.fullmatch(iface) else None, 'source': src, 'port': int(port)}


def stored_log_lines(conn: Conn, host: str, since: float) -> list[tuple[int, str]]:
    """(at_us, message) of the log lines the host's logs brought in (hostlogs) that the kernel wrote: ident kernel with no process and
    no user, as the journal records its kernel transport (a program that calls itself kernel still has its _PID and _UID), from a
    scan or the agent's signed push. Not netconsole's, which comes over UDP and so from whoever can send to it."""
    return conn.all("""SELECT at_us, message FROM host_log_lines WHERE lower(host) = lower(:h) AND at_us >= :s AND message LIKE :like
                       AND ident = 'kernel' AND pid IS NULL AND uid IS NULL AND (via IS NULL OR via = 'agent')
                       ORDER BY at_us DESC LIMIT 5000""", {'h': host, 's': int(since * 1e6), 'like': f'%{LOG_PREFIX.strip()}%'})


def table_on_host(reading: dict | None) -> str | None:
    """What the reading shows of the table: 'observe' (loaded, no drop), 'enforce' (loaded with a drop), 'absent', or None when
    the firewall could not be read."""
    fw = (reading or {}).get('firewall')
    if not fw or not fw.get('readable'):
        return None
    mine = [r for r in fw.get('rules') or [] if str(r.get('table') or '').split(' ')[-1] == TABLE]
    chains = [c for c in fw.get('chains') or [] if str(c.get('table') or '').split(' ')[-1] == TABLE]
    if not mine and not chains:
        return 'absent'
    return 'enforce' if any(r.get('action') == 'drop' for r in mine) else 'observe'


def counters(reading: dict | None) -> dict[int, int]:
    """{port: new connections counted} from the table's lock-port-<port> counters (since it was last loaded)."""
    out: dict[int, int] = {}
    for r in ((reading or {}).get('firewall') or {}).get('rules') or []:
        m = re.fullmatch(r'lock-port-(\d{1,5})', str(r.get('comment') or ''))
        if m and str(r.get('table') or '').split(' ')[-1] == TABLE:
            out[int(m[1])] = out.get(int(m[1]), 0) + int(r.get('packets') or 0)
    return out


def _known(conn: Conn) -> dict[str, str]:
    out = {}
    for name, ssh_host, ip in conn.all('SELECT hostname, ssh_host, ip_address FROM hosts'):
        for a in (ssh_host, ip):
            try:
                out[ipaddress.ip_address(str(a or '').strip('[]')).compressed] = name
            except ValueError:
                continue
    return out


def _cluster(reading: dict | None) -> list[dict]:
    return [c for c in ((reading or {}).get('lockdown') or {}).get('cluster') or [] if isinstance(c, dict)]


def _controller_lan(conn: Conn, host: str) -> list[str]:
    from . import security
    return [ipaddress.ip_address(a).compressed for a in security.controller_ips(conn, host) if _ip(a)]


def _ip(a) -> bool:
    try:
        ipaddress.ip_address(str(a))
        return True
    except ValueError:
        return False


def classify(source: str, iface: str | None, *, controller=(), cluster=(), known: dict | None = None, own=()) -> tuple[str, str]:
    """(kind, name) of a source the observe table logged: controller (its LAN address: it moves to the storage network with
    enforce), tailnet (came in on a tailscale interface), cluster (a Proxmox cluster peer), host (a scanned host), self, other."""
    if source in controller:
        return 'controller', ''
    if iface and TAILNET_IFACE.fullmatch(iface):
        return 'tailnet', iface
    for c in cluster:
        if c.get('address') == source:
            return 'cluster', c.get('name') or ''
    if source in own:
        return 'self', ''
    if known and source in known:
        return 'host', known[source]
    return 'other', ''


def would_cut(conn: Conn, host: str, reading: dict | None = None, since: float | None = None, now: float | None = None) -> dict:
    """What enforce would cut, from the observe table: {'loaded', 'counters': {port: n}, 'sources': [{'source', 'port', 'count',
    'first', 'last', 'iface', 'kind', 'name', 'exempt'}]}. Sources come from the reading's 24 hours of the log and from the log
    lines the host's logs brought in (hostlogs), each line once; the log is rate-limited, so counts are a floor, and the counters
    are the true number of new connections per port."""
    from . import inframeasure
    reading = inframeasure.reading(conn, host) if reading is None else reading
    now = time.time() if now is None else now
    row = get(conn, host)
    exempt = (row or {}).get('exempt') or []
    since = since if since is not None else now - 7 * 86400
    seen: dict = {}
    lines = list(((reading or {}).get('lockdown') or {}).get('log') or [])
    events = [d for d in (parse_log(x) for x in lines) if d]
    for at_us, msg in stored_log_lines(conn, host, since):
        d = parse_log(msg, message=True, at=at_us / 1e6)
        if d:
            events.append(d)
    controller, cluster, known = _controller_lan(conn, host), _cluster(reading), _known(conn)
    own = {a for a, n in known.items() if n.lower() == host.lower()}
    dedup = set()
    for d in events:
        key = (round(d['at'] or 0, 3), d['source'], d['port'])
        if key in dedup or (d['at'] and d['at'] < since):
            continue
        dedup.add(key)
        s = seen.setdefault((d['source'], d['port']), {'source': d['source'], 'port': d['port'], 'count': 0, 'first': d['at'], 'last': d['at'], 'iface': d['iface']})
        s['count'] += 1
        if d['at']:
            s['first'] = min(s['first'] or d['at'], d['at'])
            s['last'] = max(s['last'] or d['at'], d['at'])
        s['iface'] = s['iface'] or d['iface']
    out = []
    for s in sorted(seen.values(), key=lambda x: (-x['count'], x['source'], x['port'])):
        kind, name = classify(s['source'], s['iface'], controller=controller, cluster=cluster, known=known, own=own)
        e = exempted(exempt, s['source'], s['port'], s['iface'])
        out.append({**s, 'kind': kind, 'name': name, 'exempt': bool(e)})
    return {'loaded': bool(((reading or {}).get('lockdown') or {}).get('loaded')) or table_on_host(reading) in ('observe', 'enforce'),
            'counters': counters(reading), 'sources': out}


# ── the rows ─────────────────────────────────────────────────────────
def _row(d: dict) -> dict:
    out = {k: d[k] for k in ('host', 'mode', 'since', 'observe_since', 'plan_id', 'confirmed_at', 'lifeline_at', 'updated_by', 'updated_at')}
    out['ports'] = json.loads(d.get('ports_json') or '[]')
    out['exempt'] = json.loads(d.get('exempt_json') or '[]')
    out['breakglass'] = json.loads(d.get('breakglass_json') or '[]')
    out['acks'] = json.loads(d.get('acks_json') or '{}')
    out['lifeline'] = bool(d.get('lifeline'))
    return out


COLS = 'host, mode, ports_json, exempt_json, breakglass_json, acks_json, lifeline, since, observe_since, plan_id, confirmed_at, lifeline_at, updated_by, updated_at'


def get(conn: Conn, host: str) -> dict | None:
    rows = conn.dicts(f'SELECT {COLS} FROM lockdown WHERE lower(host) = lower(:h)', {'h': str(host)})
    return _row(rows[0]) if rows else None


def _host(conn: Conn, host) -> str:
    name = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': str(host or '')})
    if not name:
        raise LookupError(f'{host} has not been scanned')
    return name


def _put(conn: Conn, host: str, actor: str, **cols) -> dict:
    now = int(time.time())
    with conn.tx():
        if get(conn, host) is None:
            conn.execute('INSERT INTO lockdown (host, updated_by, updated_at) VALUES (:h, :a, :t)', {'h': host, 'a': actor, 't': now})
        sets = ', '.join(f'{k} = :{k}' for k in cols)
        conn.execute(f'UPDATE lockdown SET {sets}{", " if sets else ""}updated_by = :a, updated_at = :t WHERE host = :h',
                     {**cols, 'h': host, 'a': actor, 't': now})
    return get(conn, host)


def set_host(conn: Conn, host, actor: str, *, ports=None, exempt=None, breakglass=None, lifeline=None) -> dict:
    """The operator's part of a host's lockdown: added ports, the reviewed exemptions, the break-glass record and the lifeline."""
    host = _host(conn, host)
    cols = {}
    if ports is not None:
        cols['ports_json'] = json.dumps(_ports(ports))
    if exempt is not None:
        locked = ports_of(conn, host, row={'ports': json.loads(cols['ports_json'])} if 'ports_json' in cols else None)
        entries = [exempt_entry(e, locked) for e in exempt]
        _iface_refusals(conn, host, entries)
        cols['exempt_json'] = json.dumps(entries)
    if breakglass is not None:
        cols['breakglass_json'] = json.dumps(breakglass_entries(breakglass))
    if lifeline is not None:
        cols['lifeline'] = 1 if lifeline else 0
    return _put(conn, host, actor, **cols)


def _iface_refusals(conn: Conn, host: str, entries: list[dict]) -> None:
    from . import inframeasure
    reading = inframeasure.reading(conn, host)
    for e in entries:
        why = e.get('iface') and iface_problem(reading, e['iface'], _controller_lan(conn, host), sure=False)
        if why:
            raise LockdownError(why, [{'code': 'exempt-iface', 'text': why}])


def breakglass_entries(v) -> list[dict]:
    """How a person gets in when the storage network is down: hypervisor (its console, through the host named), bmc (its address,
    and whether it is itself reachable without the storage network), physical (a note). An exempted LAN /32 for SSH counts too."""
    out = []
    for e in v or []:
        kind = (e or {}).get('kind') if isinstance(e, dict) else None
        note = str(e.get('note') or '').strip()[:200] if isinstance(e, dict) else ''
        if '\n' in note or '\r' in note:
            raise LockdownError('a break-glass note is one line')
        if kind == 'hypervisor':
            h = str(e.get('host') or '').strip()
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}', h):
                raise LockdownError('a hypervisor console names the host it is reached through')
            out.append({'kind': kind, 'host': h, 'note': note})
        elif kind == 'bmc':
            a = str(e.get('address') or '').strip()
            if not (_ip(a) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', a)):
                raise LockdownError('a BMC console names its address')
            out.append({'kind': kind, 'address': a, 'reachable': e.get('reachable') is True, 'note': note})
        elif kind == 'physical':
            if len(note) < 3:
                raise LockdownError('a physical console says where the machine stands and who can get to it')
            out.append({'kind': kind, 'note': note})
        else:
            raise LockdownError('a break-glass method is hypervisor, bmc or physical')
    return out


def acknowledge(conn: Conn, host, what: str, typed: str, actor: str) -> dict:
    """A typed acknowledgement (the route audits it): single_path ('<host> has one path') lets a host with one proven path be
    planned; skip_observe ('skip observe on <host>') is what a later enforce asks for when the host did not observe for 24 hours."""
    host = _host(conn, host)
    if what not in ACKS:
        raise LockdownError(f'an acknowledgement is one of {", ".join(ACKS)}')
    want = ACKS[what].format(host=host)
    if str(typed or '').strip() != want:
        raise LockdownError(f'type exactly: {want}')
    row = get(conn, host) or {}
    acks = dict(row.get('acks') or {})
    acks[what] = {'typed': want, 'by': actor, 'at': int(time.time())}
    return _put(conn, host, actor, acks_json=json.dumps(acks))


def confirmed(conn: Conn, host: str, mode: str, now: int | None = None) -> dict:
    """After a plan's lockdown step was confirmed on the host (changes' on_confirmed): its mode since now, and the first observe."""
    now = int(time.time() if now is None else now)
    row = get(conn, host) or {}
    cols: dict = {'confirmed_at': now}
    if row.get('mode') != mode or not row.get('since'):
        cols['since'] = now
    cols['mode'] = mode
    if mode == 'observe' and not row.get('observe_since'):
        cols['observe_since'] = now
    if mode == 'absent':
        cols['observe_since'] = None
    return _put(conn, host, 'plan', **cols)


# ── who depends on the host's admin ports from outside the storage network ──
def _member(network: dict | None, host: str) -> dict | None:
    from . import sfnet
    m = sfnet.member(network, host) if network else None
    return m if m and m.get('state') == 'active' else None


def _move_runs(conn: Conn) -> list[dict]:
    """Every step of every move plan that has one host reach another over SSH: {'plan_id', 'plan', 'step', 'runner', 'target',
    'peer_via', 'routes'}."""
    out = []
    for pid, name, body in conn.all('SELECT plan_id, name, body_json FROM move_plans ORDER BY plan_id'):
        try:
            b = json.loads(body)
        except ValueError:
            continue
        for s in b.get('steps') or []:
            o = s.get('options') or {}
            src, dst = (s.get('src') or {}).get('host'), (s.get('dst') or {}).get('host')
            if s.get('method') == 'backup':
                if o.get('repo_kind') != 'host':
                    continue
                runner, target = src, dst
            else:
                runner, target = dst, src
            if runner and target and runner.lower() != target.lower():
                out.append({'plan_id': pid, 'plan': name, 'step': s.get('id'), 'runner': runner, 'target': target,
                            'peer_via': o.get('peer_via') or '', 'routes': bool(o.get('routes'))})
    return out


def dependents(conn: Conn, host: str, reading: dict | None = None, row: dict | None = None, network: dict | None = None) -> list[dict]:
    """What reaches this host's admin ports from outside the storage network today, each with a fix to review:
    {'kind', 'text', 'fix': {...} | None, 'resolved'}. Fixes: {'type': 'exempt', 'entry'}, {'type': 'moves', 'plan_id', 'step',
    'peer_via': 'sfnet'}, {'type': 'apiconn', 'conn_id', 'address'}."""
    from . import console, inframeasure, sfnetwork
    host = _host(conn, host)
    reading = inframeasure.reading(conn, host) if reading is None else reading
    row = get(conn, host) if row is None else row
    network = sfnetwork.load(conn) if network is None else network
    exempt = (row or {}).get('exempt') or []
    ssh = _ssh_port(conn, host)
    locked = ports_of(conn, host, reading, row)
    out = []
    # Proxmox cluster peers: SSH and the API between nodes (decision 10). Corosync's own ports are no admin port and are not touched.
    own = {a for a, n in _known(conn).items() if n.lower() == host.lower()}
    pve = [p for p in (ssh, 8006) if p in locked] or [ssh]
    for c in _cluster(reading):
        if not _ip(c['address']) or ipaddress.ip_address(c['address']).compressed in own:
            continue
        a = ipaddress.ip_address(c['address'])
        entry = {'cidr': f'{a.compressed}/{a.max_prefixlen}', 'ports': pve, 'why': f'Proxmox cluster peer {c.get("name") or a}: SSH and the API between nodes'}
        done = all(exempted(exempt, a.compressed, p) for p in pve)
        out.append({'kind': 'cluster', 'text': f'{c.get("name") or a} ({a}) is a node of the same Proxmox cluster: exempt it for '
                                               f'{" and ".join(str(p) for p in pve)}', 'fix': {'type': 'exempt', 'entry': entry}, 'resolved': done})
    # a tailnet: exempted by its interface, never by 100.64.0.0/10
    for iface in tailnet_ifaces(reading):
        entry = {'iface': iface, 'ports': [], 'why': f'tailnet: administration over {iface} stays as it is'}
        done = any(e.get('iface') == iface and not e['ports'] for e in exempt)
        out.append({'kind': 'tailnet', 'text': f'{host} has a tailnet interface, {iface}: exempt it by name, so administration over the '
                                               'tailnet is not cut by surprise (never by the 100.64.0.0/10 range, which an ISP can use too)',
                    'fix': {'type': 'exempt', 'entry': entry}, 'resolved': done})
    # move jobs that reach this host over SSH at its LAN address
    me = _member(network, host)
    for j in _move_runs(conn):
        if j['target'].lower() != host.lower():
            continue
        if j['peer_via'] == 'sfnet':
            out.append({'kind': 'moves', 'text': f'move plan "{j["plan"]}" step {j["step"]}: {j["runner"]} reaches {host} over the storage network',
                        'fix': None, 'resolved': True})
            continue
        runner = _member(network, _canonical(conn, j['runner']) or j['runner'])
        if me and runner:
            out.append({'kind': 'moves', 'text': f'move plan "{j["plan"]}" step {j["step"]}: {j["runner"]} reaches {host} over SSH at its LAN address: '
                                                 'point it at the storage network', 'fix': {'type': 'moves', 'plan_id': j['plan_id'], 'step': j['step'], 'peer_via': 'sfnet'},
                        'resolved': False})
        else:
            addr = _address_of(conn, j['runner'])
            fix = None
            if addr:
                a = ipaddress.ip_address(addr)
                fix = {'type': 'exempt', 'entry': {'cidr': f'{a.compressed}/{a.max_prefixlen}', 'ports': [ssh],
                                                   'why': f'move job from {j["runner"]} (plan {j["plan_id"]}), not a member'[:200]}}
            out.append({'kind': 'moves', 'text': f'move plan "{j["plan"]}" step {j["step"]}: {j["runner"]} reaches {host} over SSH and is no member of '
                                                 'the storage network: exempt its address for SSH', 'fix': fix,
                        'resolved': bool(addr and exempted(exempt, ipaddress.ip_address(addr).compressed, ssh))})
    # API connections to this host's panels
    from . import apiconn
    for c in apiconn.listing(conn):
        if (c.get('host') or '').lower() != host.lower():
            continue
        if c.get('connect_via'):
            out.append({'kind': 'apiconn', 'text': f'API connection {c["name"]} goes to {c["connect_via"]} over the storage network', 'fix': None, 'resolved': True})
        elif me:
            out.append({'kind': 'apiconn', 'text': f'API connection {c["name"]} reaches {c["base_url"]} at its LAN address: point it at {me["address"]}, '
                                                   'its certificate still pinned by fingerprint and its name unchanged',
                        'fix': {'type': 'apiconn', 'conn_id': c['conn_id'], 'address': me['address']}, 'resolved': False})
    # sources the observe table saw, not yet exempted nor the controller (which moves to the storage network with enforce)
    for s in would_cut(conn, host, reading)['sources']:
        if s['exempt'] or s['kind'] in ('controller', 'self'):
            continue
        a = ipaddress.ip_address(s['source'])
        if s['kind'] == 'tailnet':
            continue                                    # the tailnet interface's own proposal covers it
        who = {'cluster': f'cluster peer {s["name"]}', 'host': s['name']}.get(s['kind'], s['source'])
        out.append({'kind': 'seen', 'text': f'{who} ({s["source"]}) reached port {s["port"]} {s["count"]} time(s) in observe: exempt it, or move what it does to the storage network',
                    'fix': {'type': 'exempt', 'entry': {'cidr': f'{a.compressed}/{a.max_prefixlen}', 'ports': [s['port']], 'why': f'seen in observe: {who}'[:200]}},
                    'resolved': False})
    # a hypervisor whose guests' serial consoles go through it
    guests = [n for (n,) in conn.all('SELECT hostname FROM hosts') if n.lower() != host.lower() and (console.serial_via(conn, n) or {}).get('host', '').lower() == host.lower()]
    if guests:
        out.append({'kind': 'serial', 'text': f'{host} is the serial console of {", ".join(sorted(guests)[:8])}: locking {ssh} and 8006 takes that path away '
                                              'unless its console is reached over the storage network', 'fix': None, 'resolved': False, 'warn': True})
    return out


def tailnet_ifaces(reading: dict | None) -> list[str]:
    """The tailnet interfaces of the reading: tailscale0 and its like by name."""
    return [i for i in ((reading or {}).get('lockdown') or {}).get('interfaces') or [] if TAILNET_IFACE.fullmatch(i)]


def _canonical(conn: Conn, name: str) -> str | None:
    return conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h) OR lower(ssh_host) = lower(:h)', {'h': str(name)})


def _address_of(conn: Conn, name: str) -> str | None:
    for ssh_host, ip in conn.all('SELECT ssh_host, ip_address FROM hosts WHERE lower(hostname) = lower(:h) OR lower(ssh_host) = lower(:h)', {'h': str(name)}):
        for a in (ip, ssh_host):
            if a and _ip(str(a).strip('[]')):
                return str(a).strip('[]')
    return None


def apply_fix(conn: Conn, host, fix: dict, actor: str, seen: dict | None = None) -> dict:
    """Carry out one reviewed fix of dependents(): an exemption joins the host's list, a move step is pointed at the storage network
    (its plan is deployed again to take it), an API connection is pointed at the host's storage network address."""
    host = _host(conn, host)
    kind = (fix or {}).get('type')
    if kind == 'exempt':
        row = get(conn, host) or {}
        e = exempt_entry(fix.get('entry') or {}, ports_of(conn, host, row=row))
        _iface_refusals(conn, host, [e])
        have = row.get('exempt') or []
        if e not in have:
            have = [*have, e]
        return {'type': 'exempt', 'row': _put(conn, host, actor, exempt_json=json.dumps(have))}
    if kind == 'moves':
        from . import moves
        try:
            pid = int(fix.get('plan_id') or 0)
        except (TypeError, ValueError):
            raise LockdownError('a move fix names a move plan by its number') from None
        step = str(fix.get('step') or '')
        names = {host.lower(), *(a.lower() for a in (_address_of(conn, host),) if a)}
        ours = [j for j in _move_runs(conn) if j['plan_id'] == pid and str(j['step']) == step
                and any((_canonical(conn, x) or x).lower() in names or x.lower() in names for x in (j['runner'], j['target']))]
        if not ours:
            raise LockdownError(f'move plan #{pid} has no step {step} between {host} and another host: only such a step is pointed at the storage network from here')
        return {'type': 'moves', 'plan_id': moves.set_peer_via(conn, pid, step, 'sfnet', actor)}
    if kind == 'apiconn':
        from . import apiconn
        row = apiconn.get(conn, int(fix.get('conn_id') or 0))
        if not row or (row.get('host') or '').lower() != host.lower():
            raise LockdownError('that API connection is not one of this host')
        return {'type': 'apiconn', 'connection': apiconn.repoint(conn, row['conn_id'], str(fix.get('address') or ''), actor, seen=seen)}
    raise LockdownError('a fix is exempt, moves or apiconn')


# ── preconditions ────────────────────────────────────────────────────
def _answers(address: str, port: int, tls: bool, timeout: float = 3.0) -> None:
    """A new TCP connection, and for an HTTPS panel a TLS handshake: raises OSError when either fails."""
    with socket.create_connection((address, port), timeout=timeout) as raw:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(raw, server_hostname=None):
                pass


def host_key_pinned(conn: Conn, host: str) -> bool:
    from .remote import known_host_entries
    from .runner import known_hosts_path
    rows = conn.all('SELECT ssh_host, ssh_port FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host})
    if not rows:
        return False
    return bool(known_host_entries(rows[0][0] or host, rows[0][1] or 22, str(known_hosts_path())))


def drills(conn: Conn, host: str, now: float | None = None) -> list[dict]:
    """The path drills that tried this host, either end, in the last 24 hours."""
    now = time.time() if now is None else now
    return conn.dicts("""SELECT host, peer, result, at FROM sfnet_path_drills WHERE (lower(host) = lower(:h) OR lower(peer) = lower(:h)) AND at >= :t
                         ORDER BY at DESC""", {'h': host, 't': int(now - DRILL_FRESH)})


def record_drill(conn: Conn, host: str, peer: str, result: str, at: int | None = None) -> None:
    at = int(time.time() if at is None else at)
    with conn.tx():
        conn.execute('DELETE FROM sfnet_path_drills WHERE host = :h AND peer = :p', {'h': host, 'p': peer})
        conn.execute('INSERT INTO sfnet_path_drills (host, peer, result, at) VALUES (:h, :p, :r, :t)', {'h': host, 'p': peer, 'r': result, 't': at})


def _admins(conn: Conn) -> int:
    from . import users
    return sum(1 for r in conn.dicts('SELECT role FROM users WHERE disabled_at IS NULL') if 'security.manage' in users.permissions_of(conn, r['role']))


def preflight(conn: Conn, host, *, exempt: list[dict] | None = None, ports: list[int] | None = None, probe=None, now: float | None = None,
              reading: dict | None = None, network: dict | None = None, mode: str = 'observe') -> dict:
    """Every precondition of observe for one host: {'host', 'ok', 'checks': [{'code', 'level' (ok, refuse, warn), 'text'}], 'refusals',
    'warnings', 'ports', 'address', 'dependents'}. exempt and ports: what a plan would load, instead of the stored ones. probe(address,
    port, tls) raises OSError when the port does not answer over the storage network.

    mode observe: the storage network rules let the controller in on SSH only until the lockdown plan's own sfnet-rules step loads
    them with the admin rule (sfnet-self-admin) for the locked ports, so SSH must answer now and another port that does not is a
    warning: that step opens it, and the host's lockdown step refuses unless the rule is loaded. Enforce will need every one to answer."""
    from . import accessrules, console, inframeasure, sfnetdevices, sfnetwork
    now = time.time() if now is None else now
    host = _host(conn, host)
    reading = inframeasure.reading(conn, host) if reading is None else reading
    network = sfnetwork.load(conn) if network is None else network
    row = get(conn, host) or {}
    exempt = row.get('exempt') or [] if exempt is None else exempt
    locked = ports_of(conn, host, reading, row) if ports is None else _ports(ports)
    checks = []

    def say(code, ok, text, level='refuse'):
        checks.append({'code': code, 'level': 'ok' if ok else level, 'text': text})
        return ok

    # 1. the controller is an active member: otherwise route() is always None
    ctl = (network or {}).get('controller')
    say('controller', bool(network and ctl and _member(network, ctl)),
        'the controller is an active member of the storage network' if network and ctl and _member(network, ctl)
        else 'the controller is no active member of the storage network: nothing could reach this host over it')
    # 2. the host is an active member, its host key is pinned, and the controller's route to it holds now
    me = _member(network, host)
    say('member', bool(me), f'{host} is an active member' if me else f'{host} is no active member of the storage network')
    say('hostkey', host_key_pinned(conn, host), 'its SSH host key is pinned' if host_key_pinned(conn, host)
        else f'the controller holds no pinned SSH host key of {host}: scan it first')
    address = sfnetwork.route(conn, host) if me else None
    say('route', bool(address), f'the controller reaches {host} over the storage network at {address}' if address
        else 'the readings do not show the controller and this host as each other\'s peers: there is no route over the storage network now')
    # 3. the storage network's default deny is loaded, with nft
    tools = set((reading or {}).get('tools') or [])
    say('nft', 'nft' in tools, 'nftables is installed' if 'nft' in tools else 'the last reading found no nft: the lockdown table needs nftables')
    loaded = accessrules.loaded(reading)
    say('sfnet-rules', loaded is True, 'the storage network rules (default deny) are loaded' if loaded is True
        else 'the storage network rules are not loaded on this host: the interface would take everything, so moving administration onto it '
             'would widen what reaches the panels. Load the storage network rules first')
    # 4. every pair that touches the host has a proven preshared key
    bad = [p for p in sfnetwork.psk_pairs(conn, network) if host in p['hosts'] and not p['ok']] if network else []
    say('psk', not bad, 'every pair of this host has a proven preshared key' if not bad
        else f'X25519 alone on {", ".join(" and ".join(p["hosts"]) for p in bad[:5])}: no preshared key proven by storageforge-psk-set yet')
    # 5. two proven paths, or a typed acknowledgement of one
    two = [d for d in drills(conn, host, now) if d['result'] == 'two' and ctl in (d['host'], d['peer'])]
    ack = (row.get('acks') or {}).get('single_path')
    if not ctl:
        pass                                            # with no controller on the network there is no path to prove: refused above
    elif two:
        say('paths', True, f'a path drill proved two independent paths with the controller ({time.strftime("%Y-%m-%d %H:%M", time.gmtime(two[0]["at"]))} UTC)')
    elif ack:
        say('paths', False, f'one proven path only, acknowledged by {ack["by"]}: "{ack["typed"]}"', level='warn')
    else:
        say('paths', False, 'no path drill in the last 24 hours proved two independent paths with the controller: run the path drill, or type the '
                            f'acknowledgement "{ACKS["single_path"].format(host=host)}"')
    # 6. every admin port answers now over the storage network
    probe = probe or _answers
    deaf = []
    if address:
        for p in locked:
            try:
                probe(address, p, p in TLS_PORTS)
            except OSError:
                deaf.append(p)
    ssh = _ssh_port(conn, host)
    must = deaf if mode != 'observe' else [p for p in deaf if p == ssh]
    say('ports', bool(address) and not must, f'every locked port answers over the storage network: {", ".join(str(p) for p in locked)}' if address and not deaf
        else ('no address to try the ports at' if not address else
              f'these ports do not answer over the storage network: {", ".join(str(p) for p in must)}' if must else
              f'SSH answers over the storage network: {ssh}'))
    later = [p for p in deaf if p not in must]
    if address and later:
        bound = {int(x['port']): str(x.get('addr') or '') for x in (reading or {}).get('listeners') or [] if isinstance(x.get('port'), int)}
        alone = [p for p in later if bound.get(p) not in ('', '0.0.0.0', '::', '*', '[::]', address)]
        say('ports-later', False, f'{", ".join(str(p) for p in later)} do not answer over the storage network yet: the plan opens them there to the controller '
                                  'and the operator devices (sfnet-self-admin), and enforce will need them to answer'
            + (f'. {", ".join(f"{p} listens on {bound[p]} only" for p in alone)}: it will not answer at {address} until it listens there' if alone else ''), level='warn')
    # 7. a person can still get in: an operator device with a fresh handshake
    fresh = sfnetdevices.fresh_handshake(conn, now)
    say('operator', fresh, 'an operator device had a handshake with its hub in the last 10 minutes' if fresh
        else 'no operator device had a handshake with its hub in the last 10 minutes: bring one up first, so a person can still get in')
    # 8. fwrules v2 or later, and its lockdown unit is not armed
    fw = (reading or {}).get('fwrules') or {}
    v = fw.get('version')
    say('fwrules', bool(v and v >= 2), f'storageforge-fwrules v{v}' if v and v >= 2 else
        ('storageforge-fwrules is older than v2, whose rollback does not survive a reboot: a storage network plan brings the new one' if v else
         'storageforge-fwrules is not on this host yet: a storage network plan brings it'))
    busy = 'sf-lock-rollback' in (fw.get('pending') or {})
    say('rollback-busy', not busy, 'the lockdown\'s rollback unit is idle' if not busy
        else 'a lockdown change is waiting for its confirmation (sf-lock-rollback is armed): let it confirm or revert first')
    # 9. break-glass
    bg = row.get('breakglass') or []
    lan32 = [e for e in exempt if e.get('cidr') and ipaddress.ip_network(e['cidr']).num_addresses == 1 and _covers(e, _ssh_port(conn, host))]
    hyper = [b for b in bg if b['kind'] == 'hypervisor']
    sv = console.serial_via(conn, host)
    bg_ok = bool(bg or lan32)
    if hyper and not sv:
        say('breakglass', False, f'the recorded hypervisor console of {host} does not resolve: no hypervisor reading knows it as a guest')
    else:
        say('breakglass', bg_ok, ('break-glass: ' + ', '.join([b['kind'] for b in bg] + (['an exempt LAN address'] if lan32 else []))) if bg_ok
            else 'no break-glass record: record a hypervisor or BMC console, a physical one, or exempt a LAN address (/32) for SSH')
    # 12. the controller's LAN address is known, and not exempted: otherwise the negative test of an enforce proves nothing
    lan = _controller_lan(conn, host)
    hit = [a for a in lan for e in exempt if e.get('cidr') and ipaddress.ip_address(a) in ipaddress.ip_network(e['cidr'])]
    if not lan:
        say('controller-lan', False, 'the controller\'s LAN address towards this host is not known')
    else:
        say('controller-lan', not hit, f'the controller comes from {", ".join(lan)} on the LAN, which is not exempted' if not hit
            else f'the exemptions cover the controller\'s own LAN address ({", ".join(hit)}): the lockdown could never be shown to work')
    # an interface is exempted only when it is a tunnel, and not the default route's nor on the controller's LAN (the host's step
    # checks the first two again, on the host itself)
    for e in exempt:
        if e.get('iface'):
            why = iface_problem(reading, e['iface'], lan)
            say('exempt-iface', not why, why or f'{e["iface"]} is a tunnel interface, apart from the LAN')
    # 13. two admin-capable accounts (the vault is checked by the plans that stage keys, not by observe)
    n = _admins(conn)
    say('accounts', n >= 2, f'{n} accounts may administer security' if n >= 2 else f'only {n} account may administer security: make a second before enforce', level='warn')
    # 10. dependants: shown for review; observe is where the rest show up
    deps = dependents(conn, host, reading, row, network)
    open_ = [d for d in deps if not d['resolved']]
    say('dependents', not open_, 'nothing outside the storage network depends on the admin ports' if not open_
        else f'{len(open_)} dependant(s) to review: observe shows what else reaches the ports', level='warn')
    refusals = [c for c in checks if c['level'] == 'refuse']
    return {'host': host, 'ok': not refusals, 'checks': checks, 'refusals': refusals, 'warnings': [c for c in checks if c['level'] == 'warn'],
            'ports': locked, 'address': address, 'dependents': deps}


# ── batches and plans ────────────────────────────────────────────────
def controller_machine(conn: Conn, network: dict | None = None) -> str | None:
    """The scanned host the controller runs on: the member it runs on (sfnetwork.controller_on), or the one named in the settings."""
    from . import sfcontroller, sfnetwork
    network = sfnetwork.load(conn) if network is None else network
    ctl = (network or {}).get('controller')
    if ctl and ctl != sfcontroller.NAME:
        return ctl
    return settings(conn).get('controller_machine')


def leans_on(conn: Conn, network: dict | None, host: str) -> set[str]:
    """The members this host has no other way through than: its only relay to a peer, its only access hub besides itself, its
    break-glass hypervisor or BMC gateway."""
    out: set[str] = set()
    by_pair: dict = {}
    for x in (network or {}).get('allocations') or []:
        if isinstance(x, dict) and host in str(x.get('pair') or '').split('\n'):
            by_pair.setdefault(x['pair'], set()).add(x.get('relay'))
    for relays in by_pair.values():
        if len(relays) == 1:
            out |= relays
    hubs = {d.get(f'hub_{s}') for d in (network or {}).get('devices') or [] if not d.get('revoked') for s in ('a', 'b')} - {None, host}
    if len(hubs) == 1:
        out |= hubs
    topo_hubs = {m['host'] for m in (network or {}).get('members') or [] if m.get('hub') and m.get('state') == 'active'} - {host}
    if (network or {}).get('topology') == 'hub' and len(topo_hubs) == 1:
        out |= topo_hubs
    for b in (get(conn, host) or {}).get('breakglass') or []:
        if b['kind'] == 'hypervisor':
            out.add(b['host'])
    return {x for x in out if x}


def batch_refusals(conn: Conn, hosts: list[str], network: dict | None = None) -> list[dict]:
    """Order rules of a batch: the controller's machine alone, and never two hosts that are each other's only relay, hub or console."""
    from . import sfnetwork
    network = sfnetwork.load(conn) if network is None else network
    out = []
    cm = controller_machine(conn, network)
    if cm and any(h.lower() == cm.lower() for h in hosts) and len(hosts) > 1:
        out.append({'code': 'controller-machine', 'text': f'{cm} runs the controller: it is never in a batch with other hosts, and goes last, alone'})
    for i, a in enumerate(hosts):
        for b in hosts[i + 1:]:
            if b in leans_on(conn, network, a) and a in leans_on(conn, network, b):
                out.append({'code': 'mutual', 'text': f'{a} and {b} are each other\'s only relay, access hub or break-glass console: put them in different batches'})
    return out


def _order(conn: Conn, hosts: list[str]) -> list[str]:
    """Guests before the hypervisor their console goes through."""
    from . import console
    hv = {h: (console.serial_via(conn, h) or {}).get('host') for h in hosts}
    return sorted(hosts, key=lambda h: (any((hv.get(g) or '').lower() == h.lower() for g in hosts if g != h), hosts.index(h)))


def plan(conn: Conn, hosts, mode: str, rollback, exempt=None, *, actor: str, include_controller: bool = False, probe=None) -> dict:
    """Save a change plan with one mgmt-lockdown step per host: {'plan_id', 'tasks', 'name', 'hosts'}. mode observe or absent
    (enforce: refused, it comes with a later version). exempt: {host: [entries]} to store with the plan (else each host's own).
    Refused (LockdownError, with each refusal) while a precondition fails for any host, or the batch breaks an order rule."""
    from . import changes, sfnet, sfnetwork
    from .when import now_text
    if mode == 'enforce':
        raise LockdownError(ENFORCE_LATER, [{'code': 'enforce', 'text': ENFORCE_LATER}])
    if mode not in PLANNED:
        raise LockdownError('the mode is observe or absent')
    minutes = str(rollback if rollback not in (None, '') else settings(conn)['default_rollback']).strip()
    if not re.fullmatch(r'[1-9]\d{0,3}', minutes):
        raise LockdownError('a lockdown needs a rollback timer of 1 to 9999 minutes')
    names = []
    for h in hosts or []:
        n = _host(conn, h)
        if n not in names:
            names.append(n)
    if not names:
        raise LockdownError('name at least one host')
    network = sfnetwork.load(conn)
    if not network:
        raise LockdownError('there is no storage network yet', [{'code': 'controller', 'text': 'there is no storage network yet'}])
    cm = controller_machine(conn, network)
    if mode == 'observe' and cm and not include_controller and any(n.lower() == cm.lower() for n in names):
        raise LockdownError(f'{cm} runs the controller: it is left out unless named alone, last', [{'code': 'controller-machine', 'text': f'{cm} runs the controller'}])
    refusals = batch_refusals(conn, names, network) if mode == 'observe' else []
    iface = sfnet.iface_of(network)
    tasks = []
    if mode == 'absent':
        names = list(reversed(names))
    for n in (_order(conn, names) if mode == 'observe' else names):
        row = get(conn, n) or {}
        locked = ports_of(conn, n, row=row)
        ex = [exempt_entry(e, locked) for e in (exempt or {}).get(n, row.get('exempt') or [])]
        if mode == 'observe':
            pf = preflight(conn, n, exempt=ex, ports=locked, probe=probe, network=network)
            refusals += [{**r, 'host': n, 'text': f'{n}: {r["text"]}'} for r in pf['refusals']]
            # first the storage network rules again, with the admin rule for these ports: the controller and the operator devices
            # reach them over the network from then on (the host's lockdown step refuses without it)
            tasks.append({'host': n, 'type': 'sfnet-rules', 'params': {'state': 'present', 'rollback': minutes, 'lockports': ','.join(str(p) for p in locked)}})
        tasks.append({'host': n, 'type': 'mgmt-lockdown', 'params': {'mode': mode, 'iface': iface, 'ports': ','.join(str(p) for p in locked),
                                                                     'exempt': exempt_lines(ex), 'rollback': minutes, 'lifeline': bool(row.get('lifeline', True))}})
    if refusals:
        raise LockdownError('; '.join(r['text'] for r in refusals), refusals)
    name = f'Lockdown {mode} {now_text(seconds=True)}'
    pid = changes.save_plan(conn, {'name': name, 'tasks': tasks}, actor, origin=ORIGIN)
    mine = [t for t in tasks if t['type'] == 'mgmt-lockdown']
    for t in mine:              # the mode changes only when the host confirms the step (confirmed): a plan never deployed changes nothing
        _put(conn, t['host'], actor, plan_id=pid, exempt_json=json.dumps(parse_exempt_lines(t['params']['exempt'])))
    return {'plan_id': pid, 'tasks': len(tasks), 'name': name, 'hosts': [t['host'] for t in mine]}


def off_plan(conn: Conn, hosts, rollback, *, actor: str) -> dict:
    """The lockdown taken off the hosts given (absent), in reverse order, each under its own rollback timer."""
    return plan(conn, hosts, 'absent', rollback, actor=actor)


def verify(conn: Conn, host: str) -> dict:
    """Stub until enforce: that exposure rates every locked listener vpn or loopback once enforce is confirmed."""
    return {'host': host, 'checked': False, 'why': ENFORCE_LATER}


def lifeline_findings(conn: Conn, host: str) -> list[dict]:
    """Stub until enforce: the lifeline only opens under an enforced table."""
    return []


def state(conn: Conn, host: str | None = None) -> dict:
    """Every member's lockdown, or one host's: {'hosts': [{host, member, mode (as its host last confirmed it), on_host (what its last reading shows),
    observe_since, observe_hours, observe_ready (24 h), pending, local_off, ports, panels, exempt, breakglass, acks, lifeline,
    would_cut: {'loaded', 'counters', 'sources'}}], 'settings', 'enforce': False}."""
    from . import inframeasure, sfcontroller, sfnetwork
    network = sfnetwork.load(conn)
    now = time.time()
    names = [host] if host else sorted({*(m['host'] for m in (network or {}).get('members') or [] if m.get('state') == 'active' and m['host'] != sfcontroller.NAME),
                                        *(r[0] for r in conn.all('SELECT host FROM lockdown'))})
    out = []
    for n in names:
        try:
            n = _host(conn, n)
        except LookupError:
            continue
        reading = inframeasure.reading(conn, n)
        row = get(conn, n) or {'mode': 'absent', 'ports': [], 'exempt': [], 'breakglass': [], 'acks': {}, 'lifeline': True, 'observe_since': None, 'since': None,
                               'plan_id': None, 'confirmed_at': None}
        fw = (reading or {}).get('fwrules') or {}
        obs = row.get('observe_since')
        out.append({'host': n, 'member': bool(_member(network, n)), 'mode': row['mode'], 'on_host': table_on_host(reading), 'since': row.get('since'),
                    'observe_since': obs, 'observe_hours': round((now - obs) / 3600, 1) if obs else None, 'observe_ready': bool(obs and now - obs >= OBSERVE_MIN),
                    'pending': 'sf-lock-rollback' in (fw.get('pending') or {}), 'local_off': fw.get('local_off'), 'fwrules': fw.get('version'),
                    'ports': ports_of(conn, n, reading, row), 'panels': panels_of(reading, _ssh_port(conn, n)), 'added_ports': row['ports'],
                    'exempt': row['exempt'], 'breakglass': row['breakglass'], 'acks': row['acks'], 'lifeline': row['lifeline'], 'plan_id': row.get('plan_id'),
                    'tailnet': tailnet_ifaces(reading), 'would_cut': would_cut(conn, n, reading)})
    return {'hosts': out, 'settings': settings(conn), 'controller_machine': controller_machine(conn, network), 'enforce': False, 'acks': ACKS}
