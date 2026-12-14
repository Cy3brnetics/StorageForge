"""Lockdown: SSH and the administration panels of a host answer only over the storage network (the ring design, section 2).

Three stages, each a plan of its own (review, a fresh second factor, the audit log): observe (who would be cut is logged and
counted, nothing dropped), enforce (dropped, canary first, confirmed over the storage network alone), and the controller's flag
(hosts.require_sfnet, set only once an enforce is confirmed: no connection to such a host ever goes to its LAN address). absent
takes it all back, over the storage network, under the same rollback timer. The last stage, an explicit option, is the controller's
own web UI (uilock, below): its port answers over the storage network to the operator devices alone, kept only once a request from one
of them, over sf0, confirmed it.

    PANELS            which scanned listener is an administration panel, and its port
    ports_of()        the ports a host's last reading shows such a panel on, and the ones the operator added
    nft_text()        the table inet storageforge_lockdown a host loads: observe counts and logs, enforce drops too (input, and
                      Docker-published panels in forward), with the lifeline's one rule ahead of the drop
    preflight()       every precondition for a host, each a refusal or a warning with its reason (each refusal is also enforced by
                      the plan check and, where the host can tell, by the step's script: steps_lockdown.py)
    dependents()      what reaches the host's admin ports from outside the storage network today, with a fix to review for each
    would_cut()       the observe table's counters and its log, as "would have been cut" per source and port
    plan()            a change plan with one mgmt-lockdown step per host (observe, enforce or absent), refused while a precondition
                      or an order rule (the canary, batches of at most 3, hypervisors after their guests) fails
    off_plan()        absent on every host given, in reverse canary order, over the storage network
    confirm_sequence() what changes.py runs instead of the generic confirm for an enforce (or the absent of a locked host): the
                      unit's state over the storage network alone, a new connection to every locked port there, the negative test
                      from the controller's LAN address, and only then the confirm; lock-back when the negative test connects
    verify()          that exposure rates every locked listener vpn or loopback after a confirmed enforce, else a finding
    lifeline_conf()   the host-local lifeline's configuration (storageforge-lifeline, steps_lockdown.py)
    heard()           what a new reading says: the lifeline opened or closed, a lockdown taken off at a console, the verify due
    guard()           the dependency guard: a relay, an allocation, relaying, an operator device or an access hub is not taken
                      away while a locked host would drop below two paths or lose its last way in
    keep_for_locked() the network plan's own part of it: an allocation a locked host's second path rests on is kept, not dropped,
                      when choose() no longer ranks its relay (refusing the plan would hold up every other change of the network)
    relay_refusals()  at deploy time: a plan that stops a relay a locked host's second path rests on is refused
    ui_*()            the controller's own UI (stage D): ui_state, ui_start (the window), ui_confirm (only from an operator device's
                      address, over sf0, as the link's own table saw it), ui_off
    problems()        the findings, as alerts
    state()           each host's row, with what its last reading shows of the table

Nothing here reaches a host except preflight's probes of the admin ports over the storage network (a TCP connect, and a TLS handshake
for an HTTPS panel) and the confirm sequence. The step loads the table through storageforge-fwrules under its own rollback unit,
sf-lock-rollback.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import time

from . import alerts
from .db import Conn

TABLE = 'storageforge_lockdown'
PRIORITY = -145                     # after storageforge-fwrules' own (-150), before the storage network's default deny (-140)
FORWARD_PRIORITY = -5               # enforce's forward chain: ahead of Docker's (filter, 0), so a published panel is fenced too
LOG_PREFIX = 'sf-lockdown '
LOG_RATE = '10/minute'             # every source together: what the log can grow by
LOG_PER_SOURCE = '2/minute'        # one source: a flood from a few sources cannot fill the log's share alone
LOG_SOURCES = 4096                 # sources remembered for that, each for 10 minutes; one more is not logged, and is still counted
MODES = ('observe', 'enforce', 'absent')
PLANNED = MODES
DRILL_FRESH = 24 * 3600             # a path drill counts for a day
OBSERVE_MIN = 24 * 3600             # what an enforce waits for (observe_since), unless skip_observe was typed
CANARY_MIN = 24 * 3600              # the canary's time enforced, without findings, before a batch
BATCH_MAX = 3                       # hosts in one enforce batch, whatever the setting says
LIFELINE_SET = 'lifeline'           # the lockdown table's set the lifeline writes into: inet_proto, so it can only open its own rule
LIFELINE_FILE = '/var/lib/storageforge/lockdown-lifeline.json'
LAN_TIMEOUT = 5.0                   # the negative test: a new connection from the controller's LAN address must fail within this
CONSOLE_OFF = 'storageforge-fwrules lock-off'
NOT_REACHED = 'reverted: the controller could not reach {host} over the private network'
FINDING_FRESH = 24 * 3600           # how long a refused connection, or a confirm that failed, stays a finding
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
def lifeline_sources(v) -> list[str]:
    """The addresses the lifeline may open SSH to: each one address (the controller's LAN addresses, the break-glass /32s), never a
    network. Given as a list or as text separated by commas or spaces."""
    if isinstance(v, str):
        v = [x for x in re.split(r'[,\s]+', v) if x]
    out = []
    for x in v or []:
        try:
            a = ipaddress.ip_interface(str(x).strip())
        except ValueError:
            raise LockdownError(f'{x!r} is not an address the lifeline may open to') from None
        if a.network.num_addresses != 1 or a.ip.is_unspecified or a.ip.is_loopback or a.ip.is_multicast:
            raise LockdownError(f'the lifeline opens to single addresses only, never to {x}')
        if a.ip.compressed not in out:
            out.append(a.ip.compressed)
    return out


def nft_text(iface: str, ports: list[int], exempt: list[dict], mode: str = 'observe', *, ssh_port: int | None = None,
             lifeline_from=None) -> str:
    """The table, whole. Observe: who is not on the storage network interface and not exempted is logged (at most LOG_RATE) and
    counted per port, and let through: no drop. Enforce: the same, then dropped, and in a forward chain a connection DNATed to a
    Docker-published port that was one of the locked ports before (ct original proto-dst) is dropped too, unless it came over the
    interface or from an exemption. lifeline_from (enforce only): the one rule the host's lifeline opens, ahead of the drop:
    those single addresses to ssh_port, and only while the set `lifeline` holds tcp; the set is all the lifeline ever writes, so it
    can open nothing wider (a set of protocols, matched after `tcp dport`: any other element matches nothing)."""
    if mode not in ('observe', 'enforce'):
        raise LockdownError('absent loads no table')
    if not IFACE.fullmatch(iface or ''):
        raise LockdownError(f'{iface!r} is not an interface name')
    ports = _ports(ports)
    if not ports:
        raise LockdownError('no port to fence')
    exempt = [exempt_entry(e, ports) for e in exempt]
    life = lifeline_sources(lifeline_from) if mode == 'enforce' and lifeline_from else []
    if life and (ssh_port is None or int(ssh_port) not in ports):
        raise LockdownError('the lifeline opens SSH only: name the SSH port, one of the locked ports')
    pset = lambda p: '{ ' + ', '.join(str(x) for x in (p or ports)) + ' }'      # noqa: E731
    body = ['iifname "lo" accept',
            'ct state established,related accept',
            f'iifname "{iface}" return comment "lock-sfnet"']
    fwd = ['ct state established,related accept', f'iifname "{iface}" return comment "lock-sfnet"']
    for i, e in enumerate(exempt, 1):
        if e.get('iface'):
            body.append(f'iifname "{e["iface"]}" return comment "lock-exempt-{i}"' if not e['ports']
                        else f'iifname "{e["iface"]}" tcp dport {pset(e["ports"])} accept comment "lock-exempt-{i}"')
            fwd.append(f'iifname "{e["iface"]}" meta l4proto tcp ct status dnat ct original proto-dst {pset(e["ports"])} accept comment "lock-exempt-{i}"')
        else:
            fam = 'ip6' if ':' in e['cidr'] else 'ip'
            body.append(f'{fam} saddr {e["cidr"]} tcp dport {pset(e["ports"])} accept comment "lock-exempt-{i}"')
            fwd.append(f'{fam} saddr {e["cidr"]} meta l4proto tcp ct status dnat ct original proto-dst {pset(e["ports"])} accept comment "lock-exempt-{i}"')
    for fam, key in (('ip', 4), ('ip6', 6)):
        mine = [a for a in life if ipaddress.ip_address(a).version == key]
        if mine:
            body.append(f'{fam} saddr {{ {", ".join(mine)} }} tcp dport {int(ssh_port)} meta l4proto @{LIFELINE_SET} accept comment "lock-lifeline"')
    # the log: at most LOG_PER_SOURCE from one source (remembered in a set of its own), then at most LOG_RATE from all of them
    for fam, key in (('4', 'ip saddr'), ('6', 'ip6 saddr')):
        body.append(f'tcp dport {pset(None)} update @lock_src{fam} {{ {key} limit rate {LOG_PER_SOURCE} burst 3 packets }} '
                    f'limit rate {LOG_RATE} burst 20 packets counter log prefix "{LOG_PREFIX}" level info comment "lock-log{fam}"')
    body += [f'tcp dport {p} counter comment "lock-port-{p}"' for p in ports]
    if mode == 'enforce':
        body.append(f'tcp dport {pset(None)} counter drop comment "mgmt-lockdown"')
        fwd.append(f'meta l4proto tcp ct status dnat ct original proto-dst {pset(None)} counter drop comment "mgmt-lockdown-fwd"')
    if mode == 'observe':
        head = ['# Lockdown in observe mode, written by the controller (lockdown.py): who reaches an administration port other than over',
                f'# {iface} is logged and counted, and let through. Nothing is dropped. Change it with a plan: a change made here is undone.']
    else:
        head = ['# Lockdown, enforced, written by the controller (lockdown.py): an administration port answers over',
                f'# {iface} and to the exemptions only; anyone else is logged (rate-limited), counted and dropped. Change it with a plan:',
                '# a change made here is undone. At the console, storageforge-fwrules lock-off takes it away.']
    head.append(f'table inet {TABLE} {{')
    sets = [f'  set lock_src{fam} {{ type {t}; size {LOG_SOURCES}; flags dynamic,timeout; timeout 10m; }}' for fam, t in (('4', 'ipv4_addr'), ('6', 'ipv6_addr'))]
    if life:
        sets.append(f'  set {LIFELINE_SET} {{ type inet_proto; size 1; }}')
    chain = ['  chain input {', f'    type filter hook input priority {PRIORITY}; policy accept;']
    out = head + sets + chain + [f'    {x}' for x in body] + ['  }']
    if mode == 'enforce':
        out += ['  chain forward {', f'    type filter hook forward priority {FORWARD_PRIORITY}; policy accept;'] + [f'    {x}' for x in fwd] + ['  }']
    return '\n'.join(out + ['}']) + '\n'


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
    out['enforced_at'] = d.get('enforced_at')
    out['events'] = json.loads(d.get('events_json') or '{}')
    return out


COLS = ('host, mode, ports_json, exempt_json, breakglass_json, acks_json, lifeline, since, observe_since, plan_id, confirmed_at, lifeline_at, '
        'updated_by, updated_at, enforced_at, events_json')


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
    """After a plan's lockdown step was confirmed on the host (changes' on_confirmed): its mode since now, and the first observe.
    Enforce, confirmed by the sequence over the storage network: stage C, hosts.require_sfnet, and the exposure check is due on the
    next reading. Absent, confirmed over the storage network: require_sfnet is cleared, which only this does (a lockdown taken off
    at a console leaves it set, and says so as a finding)."""
    from . import hostpaths
    now = int(time.time() if now is None else now)
    row = get(conn, host) or {}
    cols: dict = {'confirmed_at': now}
    if row.get('mode') != mode or not row.get('since'):
        cols['since'] = now
    cols['mode'] = mode
    if mode == 'observe' and not row.get('observe_since'):
        cols['observe_since'] = now
    events = dict(row.get('events') or {})
    if mode == 'enforce':
        if not row.get('enforced_at') or row.get('mode') != 'enforce':
            cols['enforced_at'] = now
        events['verify'] = {'due': now, 'ok': None}
        hostpaths.set_require_sfnet(conn, host, True)
    if mode == 'absent':
        cols['observe_since'] = None
        cols['enforced_at'] = None
        events.pop('verify', None)
        hostpaths.set_require_sfnet(conn, host, False)
    cols['events_json'] = json.dumps(events)
    return _put(conn, host, 'plan', **cols)


def note_event(conn: Conn, host: str, kind: str, value: dict | None) -> None:
    """One event of a host's lockdown (events_json[kind]), the last of its kind; None takes it away. A host with no row gets one."""
    row = get(conn, host)
    if row is None:
        if value is None:
            return
        _put(conn, host, 'system')
        row = get(conn, host)
    events = dict(row.get('events') or {})
    if value is None:
        if kind not in events:
            return
        events.pop(kind)
    else:
        events[kind] = value
    with conn.tx():
        conn.execute('UPDATE lockdown SET events_json = :e WHERE host = :h', {'e': json.dumps(events), 'h': row['host']})


def no_path(conn: Conn, host: str, what: str, now: float | None = None) -> None:
    """A connection to a host under lockdown was refused for want of the storage network (remote.NoManagementPath): a finding."""
    now = int(time.time() if now is None else now)
    name = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': str(host)})
    if not name:
        return
    was = (get(conn, name) or {}).get('events', {}).get('no_path') or {}
    note_event(conn, name, 'no_path', {'at': now, 'what': str(what)[:40], 'count': int(was.get('count') or 0) + 1, 'first': was.get('first') or now})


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


def _sfnet_allows(conn: Conn, network: dict | None, runner: str, host: str, port: int) -> bool:
    """Whether the storage network's rules on host (its own rules first, then the stored ones, then the default deny) let a new SSH
    connection in from the runner's address there."""
    from . import accessrules, sfnet
    m = sfnet.member(network, runner) if network else None
    if not m or m.get('state') != 'active' or not m.get('address'):
        return False
    try:
        got = accessrules.sfnet_evaluate(network, host, accessrules.rules_of(conn, 'sfnet'),
                                         {'source': str(ipaddress.ip_interface(m['address']).ip), 'protocol': 'tcp', 'port': int(port)},
                                         accessrules.entries_of(conn), ssh_port=int(port))
    except Exception:                 # noqa: BLE001  a rule out of shape proves nothing
        return False
    return got['action'] == 'allow'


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
            if _sfnet_allows(conn, network, _canonical(conn, j['runner']) or j['runner'], host, ssh):
                out.append({'kind': 'moves', 'text': f'move plan "{j["plan"]}" step {j["step"]}: {j["runner"]} reaches {host} over the storage network',
                            'fix': None, 'resolved': True})
            else:
                out.append({'kind': 'moves', 'text': f'move plan "{j["plan"]}" step {j["step"]}: {j["runner"]} is pointed at the storage network, and its '
                                                     f'rules do not let {j["runner"]} in on SSH ({ssh}) at {host}: add an access rule for it',
                            'fix': None, 'resolved': False})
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
    """Every precondition of observe (or enforce) for one host: {'host', 'ok', 'checks': [{'code', 'level' (ok, refuse, warn), 'text'}], 'refusals',
    'warnings', 'ports', 'address', 'dependents'}. exempt and ports: what a plan would load, instead of the stored ones. probe(address,
    port, tls) raises OSError when the port does not answer over the storage network.

    mode observe: the storage network rules let the controller in on SSH only until the lockdown plan's own sfnet-rules step loads
    them with the admin rule (sfnet-self-admin) for the locked ports, so SSH must answer now and another port that does not is a
    warning: that step opens it, and the host's lockdown step refuses unless the rule is loaded. mode enforce: every port answers,
    two admin accounts, every dependant resolved, the lifeline can run, and 24 hours of observe or the typed acknowledgement."""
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
    # 13. two admin-capable accounts (the vault is checked by the plans that stage keys, not by the lockdown)
    n = _admins(conn)
    enforce = mode == 'enforce'
    say('accounts', n >= 2, f'{n} accounts may administer security' if n >= 2 else f'only {n} account may administer security: make a second before enforce',
        level='refuse' if enforce else 'warn')
    # 10. dependants: shown for review in observe; before enforce each is resolved, but for sources observe saw, which enforce cuts
    # unless exempted (a warning: cutting them may be the point), and the serial-console note
    deps = dependents(conn, host, reading, row, network)
    open_ = [d for d in deps if not d['resolved']]
    must = [d for d in open_ if enforce and d['kind'] != 'seen' and not d.get('warn')]
    say('dependents', not must if enforce else not open_,
        'nothing outside the storage network depends on the admin ports' if not open_ else
        f'{len(must)} dependant(s) not resolved: {"; ".join(d["text"] for d in must[:3])}' if must else
        f'{len(open_)} dependant(s) to review: ' + ('enforce cuts what observe saw unless it is exempted' if enforce else 'observe shows what else reaches the ports'),
        level='refuse' if must else 'warn')
    if enforce:
        # the lifeline is a systemd timer on the host; a host that opted out has none
        if row.get('lifeline', True) and (reading or {}).get('init') == 'other':
            say('lifeline', False, 'the lifeline runs as a systemd timer, and this host does not run systemd: turn the lifeline off for it, knowing '
                                   'that only its break-glass method gets in when the private network is down')
        # 24 hours of observe first, or a typed acknowledgement (decision 12)
        obs, skip = row.get('observe_since'), (row.get('acks') or {}).get('skip_observe')
        if obs and now - obs >= OBSERVE_MIN:
            say('observe', True, f'it has observed since {time.strftime("%Y-%m-%d %H:%M", time.gmtime(obs))} UTC')
        elif skip:
            say('observe', False, f'observe skipped, acknowledged by {skip["by"]}: "{skip["typed"]}"', level='warn')
        else:
            say('observe', False, (f'it has observed for {round((now - obs) / 3600, 1)} hours of the 24 an enforce waits for' if obs else 'it has not observed yet')
                + f': observe first, or type the acknowledgement "{ACKS["skip_observe"].format(host=host)}"')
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


def _rows(conn: Conn) -> list[dict]:
    return [_row(d) for d in conn.dicts(f'SELECT {COLS} FROM lockdown')]


def enforced(conn: Conn) -> list[dict]:
    """The rows of the hosts whose enforce was confirmed, the canary (the first) first."""
    return sorted((r for r in _rows(conn) if r['mode'] == 'enforce'), key=lambda r: (r.get('enforced_at') or 0, r['host']))


def locked_hosts(conn: Conn) -> list[str]:
    """The hosts under lockdown for the controller: enforce confirmed, or require_sfnet still set (a console unlock leaves it)."""
    out = {r['host'] for r in enforced(conn)}
    out |= {r[0] for r in conn.all('SELECT hostname FROM hosts WHERE require_sfnet = 1')}
    return sorted(out)


def _batch_size(conn: Conn) -> int:
    try:
        n = int(settings(conn).get('batch_size') or BATCH_MAX)
    except (TypeError, ValueError):
        n = BATCH_MAX
    return max(1, min(n, BATCH_MAX))


def canary_refusals(conn: Conn, names: list[str], now: float | None = None) -> list[dict]:
    """The order of enforce: the first is one host alone (the canary); after it, batches of at most BATCH_MAX (the setting's
    batch_size, never more), and only once the canary has been enforced CANARY_MIN without a finding and its exposure check passed;
    a hypervisor after the guests whose console goes through it, when they are planned for a lockdown too."""
    from . import console
    now = time.time() if now is None else now
    lower = {n.lower() for n in names}
    before = [r for r in enforced(conn) if r['host'].lower() not in lower]
    out = []
    if not before:
        if len(names) > 1:
            out.append({'code': 'canary', 'text': f'the first enforce is one host alone, the canary: plan {names[0]} by itself, and the others once it has '
                                                  'been enforced for 24 hours without a finding'})
    else:
        canary = before[0]
        size = _batch_size(conn)
        if len(names) > size:
            out.append({'code': 'batch', 'text': f'an enforce batch holds at most {size} hosts: this one holds {len(names)}'})
        age = now - (canary.get('enforced_at') or now)
        if age < CANARY_MIN:
            out.append({'code': 'canary-young', 'text': f'the canary, {canary["host"]}, has been enforced for {round(age / 3600, 1)} hours of the 24 a batch waits for'})
        found = host_findings(conn, canary['host'], now)
        if found:
            out.append({'code': 'canary-findings', 'text': f'the canary, {canary["host"]}, has a finding: {found[0]["title"]}. A batch waits until it has none'})
        v = (canary.get('events') or {}).get('verify') or {}
        if v.get('ok') is not True:
            out.append({'code': 'canary-verify', 'text': f'the canary, {canary["host"]}, has not passed its exposure check yet (every locked port private-network only on its next reading)'})
    planned = {r['host'].lower() for r in _rows(conn) if r['mode'] == 'observe'}
    hosts = [r[0] for r in conn.all('SELECT hostname FROM hosts')]
    for n in names:
        guests = sorted(g for g in hosts if g.lower() != n.lower() and g.lower() in planned and g.lower() not in lower
                        and ((console.serial_via(conn, g) or {}).get('host') or '').lower() == n.lower())
        if guests:
            out.append({'code': 'guests-first', 'text': f'{n} is the hypervisor of {", ".join(guests[:6])}, which observe a lockdown too: enforce them first'})
    return out


def _lifeline_from(conn: Conn, host: str, exempt: list[dict]) -> list[str]:
    """The addresses the host's lifeline may open SSH to: the controller's LAN addresses towards it, and the break-glass /32s (the
    exempted single addresses that cover SSH)."""
    ssh = _ssh_port(conn, host)
    out = list(_controller_lan(conn, host))
    for e in exempt:
        if e.get('cidr') and ipaddress.ip_network(e['cidr']).num_addresses == 1 and _covers(e, ssh):
            a = ipaddress.ip_network(e['cidr']).network_address.compressed
            if a not in out:
                out.append(a)
    return out


def _names(conn: Conn, hosts) -> list[str]:
    names = []
    for h in hosts or []:
        n = _host(conn, h)
        if n not in names:
            names.append(n)
    return names


def plan(conn: Conn, hosts, mode: str, rollback, exempt=None, *, actor: str, include_controller: bool = False, probe=None,
         now: float | None = None, over_lan=()) -> dict:
    """Save a change plan with one mgmt-lockdown step per host: {'plan_id', 'tasks', 'name', 'hosts'}. mode observe, enforce or
    absent (absent in the order given: off_plan orders it). exempt: {host: [entries]} to store with the plan (else each host's own).
    Refused (LockdownError, with each refusal) while a precondition fails for any host, or the batch breaks an order rule. Enforce
    never takes the controller's own machine (a later part: the UI lock); its rollback timer is the setting's default, 10 minutes."""
    from . import changes, sfnet, sfnetwork
    from .when import now_text
    if mode not in PLANNED:
        raise LockdownError('the mode is observe, enforce or absent')
    minutes = str(rollback if rollback not in (None, '') else settings(conn)['default_rollback']).strip()
    if not re.fullmatch(r'[1-9]\d{0,3}', minutes):
        raise LockdownError('a lockdown needs a rollback timer of 1 to 9999 minutes')
    names = _names(conn, hosts)
    if not names:
        raise LockdownError('name at least one host')
    network = sfnetwork.load(conn)
    if not network:
        raise LockdownError('there is no storage network yet', [{'code': 'controller', 'text': 'there is no storage network yet'}])
    cm = controller_machine(conn, network)
    mine_cm = bool(cm and any(n.lower() == cm.lower() for n in names))
    if mode == 'enforce' and mine_cm:
        raise LockdownError(f'{cm} runs the controller: it is never enforced with this plan (its own lockdown is a later stage)',
                            [{'code': 'controller-machine', 'text': f'{cm} runs the controller'}])
    if mode == 'observe' and mine_cm and not include_controller:
        raise LockdownError(f'{cm} runs the controller: it is left out unless named alone, last', [{'code': 'controller-machine', 'text': f'{cm} runs the controller'}])
    refusals = batch_refusals(conn, names, network) if mode in ('observe', 'enforce') else []
    if mode == 'enforce':
        refusals += canary_refusals(conn, names, now)
    iface = sfnet.iface_of(network)
    tasks = []
    for n in (_order(conn, names) if mode != 'absent' else names):
        row = get(conn, n) or {}
        locked = ports_of(conn, n, row=row)
        ex = [exempt_entry(e, locked) for e in (exempt or {}).get(n, row.get('exempt') or [])]
        params = {'mode': mode, 'iface': iface, 'ports': ','.join(str(p) for p in locked), 'exempt': exempt_lines(ex), 'rollback': minutes,
                  'lifeline': bool(row.get('lifeline', True))}
        if mode in ('observe', 'enforce'):
            pf = preflight(conn, n, exempt=ex, ports=locked, probe=probe, network=network, mode=mode, now=now)
            refusals += [{**r, 'host': n, 'text': f'{n}: {r["text"]}'} for r in pf['refusals']]
            # first the storage network rules again, with the admin rule for these ports: the controller and the operator devices
            # reach them over the network from then on (the host's lockdown step refuses without it)
            tasks.append({'host': n, 'type': 'sfnet-rules', 'params': {'state': 'present', 'rollback': minutes, 'lockports': ','.join(str(p) for p in locked)}})
        if mode == 'absent' and n in over_lan:
            params['over'] = 'lan'             # off_plan(lan=True): its confirm goes over the LAN address that answered
        if mode == 'enforce':
            params['sshport'] = str(_ssh_port(conn, n))
            params['lifeline_from'] = ','.join(_lifeline_from(conn, n, ex)) if params['lifeline'] else ''
        tasks.append({'host': n, 'type': 'mgmt-lockdown', 'params': params})
    if refusals:
        raise LockdownError('; '.join(r['text'] for r in refusals), refusals)
    name = f'Lockdown {mode} {now_text(seconds=True)}'
    pid = changes.save_plan(conn, {'name': name, 'tasks': tasks}, actor, origin=ORIGIN)
    mine = [t for t in tasks if t['type'] == 'mgmt-lockdown']
    for t in mine:              # the mode changes only when the host confirms the step (confirmed): a plan never deployed changes nothing
        _put(conn, t['host'], actor, plan_id=pid, exempt_json=json.dumps(parse_exempt_lines(t['params']['exempt'])))
    return {'plan_id': pid, 'tasks': len(tasks), 'name': name, 'hosts': [t['host'] for t in mine], 'over_lan': list(over_lan)}


def deploy_refusals(conn: Conn, plan: dict, probe=None) -> list[dict]:
    """What refuses an enforce plan at deploy time, checked again on the server: the canary order (other plans may have been saved
    or deployed since this one), and each host's enforce preconditions now."""
    names = []
    for t in plan.get('tasks') or []:
        if t.get('type') == 'mgmt-lockdown' and (t.get('params') or {}).get('mode') == 'enforce':
            n = _host(conn, t['host'])
            if n not in names:
                names.append(n)
    if not names:
        return []
    out = [{**r, 'host': ', '.join(names)} for r in canary_refusals(conn, names)]
    cm = controller_machine(conn)
    for n in names:
        if cm and n.lower() == cm.lower():
            out.append({'code': 'controller-machine', 'host': n, 'text': f'{n} runs the controller'})
        pf = preflight(conn, n, probe=probe, mode='enforce')
        out += [{**r, 'host': n, 'text': f'{n}: {r["text"]}'} for r in pf['refusals']]
    return out


def off_order(conn: Conn, names: list[str]) -> list[str]:
    """Reverse canary order: the host enforced last goes first, the canary last; hosts never enforced after them, the
    order they were given in reversed (the mirror of the plan that put them on)."""
    at = {r['host']: r.get('enforced_at') or 0 for r in enforced(conn)}
    return sorted(names, key=lambda n: (n not in at, -at.get(n, 0), -names.index(n)))


def off_plan(conn: Conn, hosts, rollback, *, actor: str, reach=None, lan: bool = False, lan_probe=None) -> dict:
    """The lockdown taken off the hosts given (absent; '*' or 'all': every host with one), in reverse canary order, each under its
    own rollback timer whose undo locks it again. A host under lockdown is reached over the storage network alone, so the plan is
    refused for one the network does not reach now, with the console command to use instead. Its confirm goes over the storage
    network too, and only then is require_sfnet cleared (confirmed). reach(conn, host): the address that answers, or None.

    lan: for a locked host the storage network does not reach, after "lock-off" at its console (or with its lifeline open): the plan
    goes over its LAN address and takes the plain confirm there, refused unless SSH answers at that address now (lan_probe(address,
    port), one bounded connection). The route asks for the second factor again and audits it."""
    from . import sfnetwork
    if hosts in ('*', 'all') or hosts == ['*'] or hosts == ['all']:
        names = [r['host'] for r in _rows(conn) if r['mode'] != 'absent'] + [h for h in locked_hosts(conn)]
        names = list(dict.fromkeys(names))
        if not names:
            raise LockdownError('no host has a lockdown')
    else:
        names = _names(conn, hosts)
    locked = set(locked_hosts(conn))
    reach = reach or (lambda c, h: sfnetwork.via(c, h))
    cut = [n for n in names if n in locked and not reach(conn, n)]
    over_lan = []
    if lan and cut:
        probe = lan_probe or lan_answers
        over_lan = [n for n in cut if probe(_address_of(conn, n), _ssh_port(conn, n))]
        cut = [n for n in cut if n not in over_lan]
    if cut:
        raise LockdownError('; '.join(f'{n}: the private network does not reach it now, and it takes administration over it only. At its console '
                                      f'(local, BMC or hypervisor), run "{CONSOLE_OFF}"' for n in cut),
                            [{'code': 'no-path', 'host': n, 'text': f'{n}: the private network does not reach it now: at its console, run "{CONSOLE_OFF}"'} for n in cut])
    return plan(conn, off_order(conn, names), 'absent', rollback, actor=actor, over_lan=over_lan)


# ── the confirm of an enforce, over the storage network alone ────────
FW = '/usr/local/sbin/storageforge-fwrules'
CHECK_SCRIPT = ('#!/usr/bin/env bash\n# Written by StorageForge: the lockdown unit, its table and counters, read over the private network before '
                'anything is confirmed.\nset -u\n' + FW + ' confirm-check sf-lock-rollback\n')
BACK_SCRIPT = ('#!/usr/bin/env bash\n# Written by StorageForge: the lockdown did not hold (the negative test connected), so it is taken back '
               'now, over the private network; its timer is the backstop.\nset -u\n' + FW + ' revert sf-lock-rollback\n')


def confirm_script(fw_too: bool) -> str:
    """The confirm itself, run only over the storage network once every check passed: the lockdown unit, and the storage network
    rules unit when the same plan armed it (the generic confirm is not run for such a plan)."""
    return ('#!/usr/bin/env bash\n# Written by StorageForge, over the private network, once the controller reached every locked port there '
            'and not the LAN. Each unit says its own result.\nset -u\necho "UNIT sf-lock-rollback"\n' + FW + ' confirm sf-lock-rollback\n'
            + ('echo "UNIT sf-fw-rollback"\n' + FW + ' confirm sf-fw-rollback\n' if fw_too else ''))


def unit_results(output: str) -> dict:
    """{unit: 'confirmed' | 'nothing-pending' | None} from the confirm script's output: what each unit said after its UNIT line."""
    out: dict = {}
    unit = None
    for line in (output or '').splitlines():
        if line.startswith('UNIT '):
            unit = line.split()[1]
            out.setdefault(unit, None)
        elif unit and 'FW-ROLLBACK confirmed' in line:
            out[unit] = 'confirmed'
        elif unit and 'FW-ROLLBACK nothing-pending' in line:
            out[unit] = 'nothing-pending'
    return out


def _lan_connects(address: str, port: int, source: str | None, timeout: float = LAN_TIMEOUT) -> str:
    """A new TCP connection to address:port from the controller's LAN address (source) when this process has it; in a container
    whose address is translated on the way out, from the address it has, which the host sees as the controller's LAN address.
    'connected', 'timeout' (what the table's drop does), or 'inconclusive: <why>' for anything else (refused, no route, unreachable
    network), which proves nothing about the table."""
    s = socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if source:
            try:
                s.bind((source, 0))
            except OSError:
                pass
        s.connect((address, int(port)))
        return 'connected'
    except (TimeoutError, socket.timeout):
        return 'timeout'
    except OSError as exc:
        return f'inconclusive: {exc.strerror or exc}'
    finally:
        s.close()


def lan_answers(address: str | None, port: int, timeout: float = 2.0) -> bool:
    """One bounded TCP connection to the host's own (LAN) address: whether its SSH answers there now. For a host under lockdown that
    is its lifeline open (or its table taken off at a console), since the table drops every other connection to that port."""
    if not address:
        return False
    try:
        with socket.create_connection((str(address).strip('[]'), int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def confirm_sequence(db, host: str, mode: str, ports, *, name: str, actor: str, fw_too: bool = False, run=None, probe=None,
                     lan_connect=None, record=None) -> dict:
    """What changes.py runs on a host instead of the generic confirm when its lockdown unit was armed by an enforce (or the absent
    of a locked host): {'confirmed', 'failed', 'text', 'lines'}.

    1. `storageforge-fwrules confirm-check sf-lock-rollback`, over the storage network alone (deploy.run(require_sfnet=True): no
       LAN fallback). The unit must be pending, and the table there (enforce: with its drop; absent: gone).
    2. enforce: a new TCP connection over the storage network to every locked port, with a TLS handshake for an HTTPS panel.
    3. enforce, the negative test: a new TCP connection to ssh_port at the host's LAN address, from the controller's LAN address,
       must be refused or time out within LAN_TIMEOUT.
    4. only then the confirm, over the storage network.
    If 1, 2 or 4 fails nothing is confirmed and the timer reverts: "reverted: the controller could not reach HOST over the private
    network". If 3 connects the plan fails, lock-back runs over the storage network (revert sf-lock-rollback), and the timer is the
    backstop. Each outcome is recorded (a run of the plan, and the host's confirm event).

    run(script, ref) -> {'status', 'output'}, probe(address, port, tls) raising OSError, lan_connect(address, port, source, timeout)
    -> bool and record(lines, ok) are for the tests."""
    from . import deploy, sfnetwork
    conn = db.connect()
    lines: list[str] = []
    try:
        host = _host(conn, host)
        ports = _ports(ports)
        ssh = _ssh_port(conn, host)
        run = run or (lambda script, ref: deploy.run(db, host, script, [], kind='changes', ref=f'{name}: {ref}', mode='apply', actor=actor,
                                                     timeout=60, require_sfnet=True))
        probe = probe or _answers
        lan_connect = lan_connect or _lan_connects

        def done(ok: bool, failed: bool, text: str) -> dict:
            lines.append(text)
            note_event(conn, host, 'confirm', {'at': int(time.time()), 'ok': ok, 'failed': failed, 'mode': mode, 'text': text[:300]})
            (record or _record(db, host, name, actor))(lines, ok)
            return {'confirmed': ok, 'failed': failed, 'text': text, 'lines': lines}
        reverted = NOT_REACHED.format(host=host)
        # 1. the unit's state, over the storage network only
        got = run(CHECK_SCRIPT, 'the lockdown, read over the private network')
        out = got.get('output') or ''
        want = 'TABLE storageforge_lockdown loaded' if mode == 'enforce' else 'TABLE storageforge_lockdown absent'
        if got.get('status') != 'ok' or 'UNIT sf-lock-rollback pending' not in out or want not in out \
                or (mode == 'enforce' and 'comment "mgmt-lockdown"' not in out):
            lines.append('1. the lockdown unit and its table could not be read over the private network as the plan left them'
                         + (f': {out.strip().splitlines()[-1][:200]}' if out.strip() else ''))
            return done(False, False, reverted)
        lines.append('1. read over the private network: the lockdown unit is pending, and the table is ' + ('loaded with its drop' if mode == 'enforce' else 'gone'))
        if mode == 'enforce':
            # 2. a new connection to every locked port over the storage network
            address = sfnetwork.route(conn, host)
            if not address:
                lines.append('2. the controller has no route to it over the private network now')
                return done(False, False, reverted)
            for p in ports:
                try:
                    probe(address, p, p in TLS_PORTS)
                except OSError as exc:
                    lines.append(f'2. port {p} at {address} did not answer a new connection over the private network: {exc}')
                    return done(False, False, reverted)
            lines.append(f'2. every locked port answered a new connection at {address}: {", ".join(str(p) for p in ports)}')
            # 3. the negative test: the LAN must not answer SSH from the controller's LAN address
            lan, src = _address_of(conn, host), (_controller_lan(conn, host) or [None])[0]
            if not lan or not src:
                lines.append('3. the host\'s LAN address or the controller\'s LAN address is not known: the lockdown cannot be shown to work')
                return done(False, False, reverted)
            neg = lan_connect(lan, ssh, src, LAN_TIMEOUT)
            if neg is True:
                neg = 'connected'
            elif neg is False:
                neg = 'timeout'
            if neg != 'timeout' and neg != 'connected':
                lines.append(f'3. a new connection from {src} to {lan}:{ssh} ended {neg}: only a time-out shows the table drops, so nothing is confirmed')
                return done(False, False, f'reverted: the negative test on {host} was inconclusive ({neg.split(": ", 1)[-1]}): nothing was confirmed, '
                                          'and its timer takes the lockdown back')
            if neg == 'connected':
                back = run(BACK_SCRIPT, 'take the lockdown back: the LAN still answered')
                said = 'it was taken back over the private network' if 'FW-ROLLBACK reverted' in (back.get('output') or '') else \
                    'taking it back over the private network did not succeed: its timer takes it back'
                lines.append(f'3. a new connection from {src} to {lan}:{ssh} was answered: the table does not drop')
                return done(False, True, f'failed: {host} still answers SSH at its LAN address {lan} from the controller\'s LAN address {src}: '
                                         f'the lockdown does not hold. {said[0].upper()}{said[1:]}, and its timer is the backstop')
            lines.append(f'3. a new connection from {src} to {lan}:{ssh} timed out within {int(LAN_TIMEOUT)} s, as it should')
        # 4. the confirm, over the storage network
        fin = run(confirm_script(fw_too), 'confirm the lockdown over the private network')
        units = unit_results(fin.get('output') or '')
        lock_ok = units.get('sf-lock-rollback') == 'confirmed'
        fw_ok = not fw_too or units.get('sf-fw-rollback') == 'confirmed'
        if lock_ok and not fw_ok:
            # the lockdown unit is confirmed: the host IS in this mode now, whatever the plan's other unit did. Say so, and set it.
            confirmed(conn, host, mode)
            lines.append('4. the lockdown was confirmed over the private network, and the storage network rules were not '
                         f'({units.get("sf-fw-rollback") or "no answer"}): their timer takes those back')
            return done(False, False, f'{host}: the lockdown is confirmed ({"administration only over the private network" if mode == "enforce" else "off"}), '
                                      'and the storage network rules of the same plan were not: their own timer takes them back. Deploy the plan again')
        if not lock_ok:
            lines.append('4. the confirm did not get through over the private network' + (f' ({units.get("sf-lock-rollback")})' if units.get('sf-lock-rollback') else ''))
            return done(False, False, reverted)
        lines.append('4. confirmed over the private network')
        return done(True, False, f'{host}: ' + ('administration only over the private network, confirmed' if mode == 'enforce'
                                               else 'the lockdown is off, confirmed over the private network'))
    finally:
        conn.close()


def _record(db, host: str, name: str, actor: str):
    """A run of the plan in the controller, for its page: what each check of the confirm sequence said."""
    def record(lines: list[str], ok: bool):
        from . import deploy

        def work(conn, out):
            out.extend(line + '\n' for line in lines)
            return 0 if ok else 1
        deploy.run_in_controller(db, host, work, kind='changes', ref=f'{name}: the lockdown confirm over the private network', mode='apply', actor=actor)
    return record


def confirm_kind(conn: Conn, host: str, tasks: list[dict]) -> str | None:
    """Which confirm a host's run takes when its lockdown unit was armed: 'enforce' for an enforce step, 'absent' for the absent of a
    host under lockdown (both over the storage network alone, confirm_sequence), else None (the plain confirm)."""
    mine = [t for t in tasks if t.get('type') == 'mgmt-lockdown']
    if not mine:
        return None
    m = (mine[-1].get('params') or {}).get('mode')
    if m == 'enforce':
        return 'enforce'
    if m == 'absent' and (mine[-1].get('params') or {}).get('over') != 'lan' \
            and conn.scalar('SELECT max(require_sfnet) FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host}):
        return 'absent'
    return None


# ── after the confirm: the exposure check, the lifeline, a console unlock ──
def _exempt_rule(item: dict, exempt: list[dict]) -> bool:
    """A listener rated lan only because an exemption lets its source in (the rule that let it in names that source)."""
    rule = str(item.get('rule') or '')
    for e in exempt:
        if e.get('cidr') and _covers(e, item['port']):
            net = ipaddress.ip_network(e['cidr'])
            if f'from {e["cidr"]}' in rule or (net.num_addresses == 1 and f'from {net.network_address}' in rule):
                return True
    return False


def verify(conn: Conn, host: str, reading: dict | None = None, report: dict | None = None, now: float | None = None) -> dict:
    """After a confirmed enforce: exposure rates every locked TCP listener vpn (only over a private network) or loopback; one an
    exemption lets in is lan, and passes. Anything else is a finding. {'host', 'checked', 'ok', 'bad': [{'port', 'level', 'rule'}]},
    recorded as the host's verify event."""
    from . import exposure, inframeasure, netfacts, workloads
    host = _host(conn, host)
    reading = inframeasure.reading(conn, host) if reading is None else reading
    row = get(conn, host) or {}
    if report is None:
        report = exposure.host_report(netfacts.reading(conn, host), reading, workloads.containers_of(conn, host), host)
    locked = set(ports_of(conn, host, reading, row))
    if not report.get('read'):
        return {'host': host, 'checked': False, 'ok': None, 'bad': [], 'why': 'no network reading yet'}
    bad = []
    for i in report.get('items') or []:
        if i.get('proto') != 'tcp' or i.get('port') not in locked:
            continue
        if i['level'] in ('vpn', 'loopback') or (i['level'] == 'lan' and _exempt_rule(i, row.get('exempt') or [])):
            continue
        bad.append({'port': i['port'], 'level': i['level'], 'rule': i.get('rule'), 'kind': i.get('kind')})
    ok = not bad
    note_event(conn, host, 'verify', {'due': ((row.get('events') or {}).get('verify') or {}).get('due'), 'ok': ok, 'at': int(time.time() if now is None else now),
                                      'bad': bad[:20]})
    return {'host': host, 'checked': True, 'ok': ok, 'bad': bad}


def lifeline_of(reading: dict | None) -> dict:
    """{'open': {...} | None, 'last': {...} | None}: the lifeline file the host's last reading found, and the one it last closed."""
    got = ((reading or {}).get('lockdown') or {}).get('lifeline') or {}
    return {'open': got.get('open'), 'last': got.get('last')}


def lifeline_open(conn: Conn, host: str) -> bool:
    """Whether the host's last reading shows its lifeline open: the controller may then use its LAN address, for that host alone."""
    from . import security
    return bool(lifeline_of(security.measurement(conn, host, 'infra'))['open'])


def lifeline_conf(conn: Conn, host: str, network: dict | None = None, minutes: int | None = None) -> str:
    """storageforge-lifeline's configuration on one host: the interface, the controller's key and storage network address (it pings
    that, so a pair that works keeps a fresh handshake), the next key of a rotation, and the minutes. Only the controller's keys decide.
    No address it opens to is here: those are in the table, which the controller wrote and the plan reviewed. A rotation of the
    controller's key, or a move of the controller, is refused while hosts are locked (sfnetwork), so this never goes stale."""
    from . import sfnet, sfnetwork
    network = sfnetwork.load(conn) if network is None else network
    if not network or not network.get('controller'):
        raise LockdownError('there is no storage network with the controller on it')
    del host
    ctl = sfnet.member(network, network['controller'])
    if not ctl or not sfnet.WGKEY.fullmatch(ctl.get('public_key') or ''):
        raise LockdownError('the controller has no key on the storage network')
    minutes = int(minutes or settings(conn).get('lifeline_minutes') or 30)
    lines = ['# storageforge-lifeline: written by the controller (lockdown.py). It opens the lockdown table\'s lifeline rule when the',
             '# controller has had no handshake under its keys below for the minutes below, or the interface has been gone that long;',
             '# it closes it 10 minutes after one of those keys handshakes again.',
             f'iface {sfnet.iface_of(network)}', f'controller {ctl["public_key"]} {ipaddress.ip_address(ctl["address"])}']
    if ctl.get('next_public_key') and sfnet.WGKEY.fullmatch(ctl['next_public_key']):
        lines.append(f'next {ctl["next_public_key"]}')
    # no relay's own key: traffic the controller sends through a relay still handshakes with the controller's key, so a relay's own
    # handshake (its keepalive) proves nothing about the controller and would keep the lifeline shut for good
    lines += [f'minutes {max(1, min(minutes, 1440))}', 'close 10', 'fresh 180']
    return '\n'.join(lines) + '\n'


def _audit(db, conn: Conn, action: str, outcome: str, host: str, detail: dict) -> None:
    from .vault import AuditLog, Vault
    try:
        with Vault(db, conn).unlock() as v:
            AuditLog(db, conn, v.audit_key).append('reading', action, outcome, host, None, detail)
    except Exception:                         # noqa: BLE001  a locked vault still gets the entry, hash-chained without its MAC
        AuditLog(db, conn, None).append('reading', action, outcome, host, None, detail)


def heard(db, conn: Conn, host: str, reading: dict | None, now: float | None = None) -> list[str]:
    """What a new reading of a host says about its lockdown, each once, into the audit log and its events: the lifeline opened (a crit
    finding until it closes) or closed, the lockdown taken off at a console, and the exposure check when one is due. The actions."""
    now = int(time.time() if now is None else now)
    row = get(conn, host)
    if row is None or reading is None:
        return []
    ev, said = row.get('events') or {}, []
    life = lifeline_of(reading)
    was = ev.get('lifeline') or {}
    if life['open'] and (not was or was.get('closed_at') is not None or life['open'].get('opened_at') != was.get('opened_at')):
        note_event(conn, host, 'lifeline', {'opened_at': life['open'].get('opened_at'), 'reason': life['open'].get('reason'), 'seen_at': now, 'closed_at': None})
        _audit(db, conn, 'lockdown.lifeline.open', 'info', host, {'opened_at': life['open'].get('opened_at'), 'reason': life['open'].get('reason')})
        said.append('lifeline-opened')
    elif not life['open'] and life['last'] and was.get('opened_at') == life['last'].get('opened_at') and not was.get('closed_at'):
        note_event(conn, host, 'lifeline', {**was, 'closed_at': life['last'].get('closed_at'), 'seen_at': now})
        _audit(db, conn, 'lockdown.lifeline.close', 'info', host, {'opened_at': was.get('opened_at'), 'closed_at': life['last'].get('closed_at')})
        said.append('lifeline-closed')
    off = ((reading or {}).get('fwrules') or {}).get('local_off')
    if off and (ev.get('local_off') or {}).get('at') != off:
        note_event(conn, host, 'local_off', {'at': off, 'seen_at': now})
        _audit(db, conn, 'lockdown.local_off', 'info', host, {'at': off})
        said.append('local-off')
    v = ev.get('verify') or {}
    if row['mode'] == 'enforce' and v.get('due') and v.get('ok') is None:
        got = verify(conn, host, reading)
        if got['checked']:
            _audit(db, conn, 'lockdown.verify', 'ok' if got['ok'] else 'failed', host, {'bad': got['bad'][:10]})
            said.append('verified' if got['ok'] else 'verify-failed')
    return said


def host_findings(conn: Conn, host: str, now: float | None = None, row: dict | None = None, reading: dict | None = None) -> list[dict]:
    """The findings of one host's lockdown: [{'key', 'level', 'title', 'message'}]."""
    from . import security
    now = time.time() if now is None else now
    row = get(conn, host) if row is None else row
    if row is None:
        return []
    reading = security.measurement(conn, host, 'infra') if reading is None else reading
    h, ev, out = row['host'], row.get('events') or {}, []
    locked = bool(conn.scalar('SELECT max(require_sfnet) FROM hosts WHERE lower(hostname) = lower(:h)', {'h': h}))
    life = lifeline_of(reading)['open']
    if life:
        out.append({'key': f'lockdown-lifeline:{h}', 'level': 'crit', 'title': f'{h} opened its lifeline: SSH answers the controller\'s LAN address',
                    'message': f'For {settings(conn).get("lifeline_minutes", 30)} minutes it had no handshake with the controller nor through a relay '
                               f'({life.get("reason") or "no handshake"}), so it let SSH in from the controller\'s LAN addresses and its break-glass addresses '
                               'only. The controller may use its LAN address for this host alone until it closes, 10 minutes after handshakes return. '
                               'Find out why the private network is down'})
    off = ((reading or {}).get('fwrules') or {}).get('local_off')
    if off and (row['mode'] in ('enforce', 'observe') or locked):
        out.append({'key': f'lockdown-local-off:{h}', 'level': 'crit' if locked or row['mode'] == 'enforce' else 'warn',
                    'title': f'{h} was locally unlocked at its console',
                    'message': f'"{CONSOLE_OFF}" took its lockdown table away at {time.strftime("%Y-%m-%d %H:%M", time.gmtime(off))} UTC: its administration ports '
                               'answer on every interface again. ' + ('The controller still reaches it over the private network only, until an off plan '
                                                                     'clears that or an enforce plan locks it again' if locked else 'Plan it again, or take it off with a plan')})
    v = ev.get('verify') or {}
    if row['mode'] == 'enforce' and v.get('ok') is False:
        out.append({'key': f'lockdown-verify:{h}', 'level': 'crit', 'title': f'{h}: a locked port is not private-network only',
                    'message': 'After the enforce was confirmed, the exposure of ' + ', '.join(f'{b["port"]} ({b["level"]})' for b in v.get('bad') or [])
                               + ' is wider than the private network. Look at its firewall rules and exemptions'})
    np = ev.get('no_path') or {}
    if np.get('at') and now - np['at'] < FINDING_FRESH and locked:
        out.append({'key': f'lockdown-no-path:{h}', 'level': 'warn', 'title': f'{h} could not be reached over the private network',
                    'message': f'{np.get("count", 1)} connection(s) were refused since {time.strftime("%Y-%m-%d %H:%M", time.gmtime(np.get("first") or np["at"]))} UTC: '
                               'it takes administration over the private network only, and that did not answer'})
    lan = ev.get('lan_used') or {}
    if lan.get('at') and now - lan['at'] < 3600 and locked:
        out.append({'key': f'lockdown-lan:{h}', 'level': 'crit', 'title': f'{h} was reached at its LAN address',
                    'message': f'The private network did not answer, and SSH answered at {lan.get("address")}, which the lockdown lets through only while '
                               'its lifeline is open or after it was taken off at its console: the controller used that address for this host alone. '
                               'Find out why the private network is down'})
    c = ev.get('confirm') or {}
    if c.get('at') and not c.get('ok') and now - c['at'] < FINDING_FRESH:
        out.append({'key': f'lockdown-confirm:{h}', 'level': 'warn', 'title': f'{h}: a lockdown change was not confirmed', 'message': c.get('text') or ''})
    return out


def problems(conn: Conn) -> dict:
    """The lockdown's findings, as alerts (alerts._sources): {key: (kind, ref, title, message, level)}. With hosts locked, no operator
    device in use is one too."""
    out = {}
    rows = _rows(conn)
    for r in rows:
        for f in host_findings(conn, r['host'], row=r):
            out[f['key']] = ('lockdown', r['host'], f['title'], f['message'], f['level'])
    st = _ui(conn)
    if _ui_phase(st, time.time()) in ('window', 'locked'):
        from . import sfnetwork
        if not ui_operators(sfnetwork.load(conn)):
            out['lockdown-ui-no-device'] = ('lockdown', 'controller', 'The web UI is locked and no operator device is in use',
                                            'The lock is not written while no operator device could reach the UI over the private network: the UI '
                                            'answers the LAN again. Enrol a device, then start the UI lock again', 'crit')
    if any(r['mode'] == 'enforce' for r in rows):
        from . import sfnet, sfnetwork
        network = sfnetwork.load(conn)
        if network is not None and not sfnet.devices(network):
            out['lockdown-no-device'] = ('lockdown', 'storageforge', 'Hosts are locked and no operator device is in use',
                                         'A person gets into a locked host over the private network from an operator device, or at its console. '
                                         'Enrol a device', 'crit')
    return out


# ── the dependency guard ─────────────────────────────────────────────
def direct_way(network: dict | None, host: str, relayed=frozenset()) -> bool:
    """Whether the pair of this host and the controller has a direct path that counts as a way in: it is not relayed now (relayed
    holds such pair keys), and at least one of its two ends can be called by the other, at a fixed endpoint or a forwarded port
    (ringpath.callable_). Two ends that are both behind NAT (no endpoint, or only one STUN found) have no direct way: each can call
    only the other's NAT, which lets nothing in that its own side did not send out first, so nothing holds such a path open but luck,
    and a learning relay is the only way the network gives such a pair (ringpath.learns)."""
    from . import ringpath, sfnet
    ctl = (network or {}).get('controller')
    m = sfnet.member(network, host) if network and ctl else None
    me = sfnet.member(network, ctl) if network and ctl else None
    if not m or not me or sfnet.pair_key(host, ctl) in relayed:
        return False
    return ringpath.callable_(m) or ringpath.callable_(me)


def ways(network: dict | None, host: str, relayed=frozenset()) -> int:
    """How many independent ways the controller has to a host over the storage network: the direct path (direct_way: unless the pair
    is relayed now, or both its ends are behind NAT) and one per failure domain of the relays that may carry it while the network
    relays. A pair with both ends behind NAT and no relay has none."""
    from . import sfcontroller, sfnet, sfnetwork
    ctl = (network or {}).get('controller')
    m = sfnet.member(network, host) if network and ctl else None
    me = sfnet.member(network, ctl) if network and ctl else None
    if not m or m.get('state') != 'active' or not me or me.get('state') != 'active':
        return 0                     # the controller off the network, or on none: no way in at all
    n = 1 if direct_way(network, host, relayed) else 0
    if sfnetwork.relaying(network):
        n += len({x.get('domain') or x['host'] for x in network.get('members') or []
                  if x.get('relay') and x.get('state') == 'active' and x['host'] not in (host, ctl, sfcontroller.NAME)})
    return n


def _carriers(network: dict, host: str) -> set[str]:
    """The relays that hold an allocation for the pair of this host and the controller and can carry it now: active members with the
    relay role, while the network relays."""
    from . import sfnet, sfnetwork
    ctl = (network or {}).get('controller')
    if not ctl or not sfnetwork.relaying(network):
        return set()
    key = sfnet.pair_key(host, ctl)
    out = set()
    for x in network.get('allocations') or []:
        if isinstance(x, dict) and x.get('pair') == key:
            r = sfnet.member(network, x.get('relay') or '')
            if r and r.get('state') == 'active' and r.get('relay') and r['host'] not in (host, ctl):
                out.add(r['host'])
    return out


def proven(network: dict | None, host: str, relayed=frozenset()) -> int:
    """The ways in that are in place, not only possible: the direct path (direct_way: unless relayed now, or both ends are behind NAT)
    and one per failure domain of the relays that hold an allocation for the pair of this host and the controller (what the drill
    proves). 0 with no way in at all."""
    from . import sfnet
    if not ways(network, host, relayed):
        return 0
    n = 1 if direct_way(network, host, relayed) else 0
    return n + len({(sfnet.member(network, r) or {}).get('domain') or r for r in _carriers(network, host)})


def _need(conn: Conn, host: str) -> int:
    return 1 if ((get(conn, host) or {}).get('acks') or {}).get('single_path') else 2


def _relayed(conn: Conn) -> set:
    from . import alerts as _alerts
    from .sfnetwork import RING_KEY
    kept = _alerts.get_setting(conn, RING_KEY) or {}
    choice = kept.get('choice') if isinstance(kept, dict) else None
    return {k for k, c in (choice or {}).items() if isinstance(c, dict) and c.get('mode') == 'relay'}


def _drops(was: int, now: int, need: int) -> bool:
    return now < was and (now < need or now == 0)


def guard(conn: Conn, before: dict | None, after: dict | None, what: str) -> None:
    """The dependency guard: LockdownError when the change from before to after (two states of the network) takes a locked host
    below two ways in (or, with a single path acknowledged, below one), counted both by the relays that may carry it and by the
    allocations in place for it (a relay role, an allocation, relaying), or leaves locked hosts with no operator device or no hub.
    what: the change, for the message."""
    from . import sfnet
    locked = locked_hosts(conn)
    if not locked or before is None:
        return
    relayed, bad = _relayed(conn), []
    for h in locked:
        need = _need(conn, h)
        was, now = ways(before, h, relayed), ways(after, h, relayed)
        if _drops(was, now, need):
            bad.append(f'{h} would have {now} way{"s" if now != 1 else ""} in over the private network (it has {was})')
            continue
        was, now = proven(before, h, relayed), proven(after, h, relayed)
        if _drops(was, now, need):
            bad.append(f'{h} would have {now} proven path{"s" if now != 1 else ""} with the controller (it has {was}): a relay that carries its pair '
                       'would stop carrying it')
    if sfnet.devices(before) and not sfnet.devices(after or {}):
        bad.append(f'no operator device would be in use, and {", ".join(locked[:5])} take{"s" if len(locked) == 1 else ""} administration over the private network only')
    if (before or {}).get('topology') == 'hub':
        hubs = lambda n: {m['host'] for m in (n or {}).get('members') or [] if m.get('hub') and m.get('state') == 'active'}     # noqa: E731
        if hubs(before) and not hubs(after):
            bad.append('the last hub of the network would go, and locked hosts are reached through it')
    for h in locked:
        m = sfnet.member(after, h) if after else None
        if not m or m.get('state') != 'active':
            bad.append(f'{h} is under lockdown: it cannot leave the private network until an off plan unlocks it')
    if bad:
        text = f'{what} is refused while hosts are under lockdown: ' + '; '.join(dict.fromkeys(bad))
        raise LockdownError(text, [{'code': 'guard', 'text': b} for b in dict.fromkeys(bad)])


def keep_for_locked(conn: Conn, network: dict, had: list[dict], want: list[dict]) -> tuple[list[dict], list[dict]]:
    """(the allocations the network plan stages, those of them kept for a locked host): the automatic side of the guard. When
    choose() stops ranking a relay for the pair of a locked host and the controller (its probe missed, its endpoint changed), the
    allocation it had is kept, port and generation, rather than dropped, while dropping it would take that host below two proven
    paths (below one with a single path acknowledged). The plan is never refused for it, since that would hold up every other change
    of the network; the relay keeps carrying the pair until the host is unlocked, or another relay in place makes up for it. Only a
    relay that is still an active member with the relay role, and whose port nothing else took, is kept."""
    from . import sfnet
    locked = locked_hosts(conn)
    ctl = (network or {}).get('controller')
    if not locked or not ctl:
        return want, []
    out, kept = list(want), []
    relayed = _relayed(conn)
    for h in locked:
        key, need = sfnet.pair_key(h, ctl), _need(conn, h)
        was = proven({**network, 'allocations': had}, h, relayed)
        for x in had:
            now = proven({**network, 'allocations': out}, h, relayed)
            if not _drops(was, now, need):
                break
            if not isinstance(x, dict) or x.get('pair') != key or any(y.get('pair') == key and y.get('relay') == x.get('relay') for y in out):
                continue
            r = sfnet.member(network, x.get('relay') or '')
            if not r or r.get('state') != 'active' or not r.get('relay') or any(y.get('relay') == x['relay'] and y.get('port') == x.get('port') for y in out):
                continue
            out.append(dict(x))
            kept.append({'host': h, 'relay': x['relay'], 'port': x.get('port')})
    return out, kept


def relay_refusals(conn: Conn, plan: dict) -> list[str]:
    """At deploy time: a plan that stops a relay (sfnet-relay absent) is refused while that takes a locked host below two proven
    paths. A plan saved before the host was locked could hold one."""
    from . import sfnetwork
    gone = {t.get('host') for t in plan.get('tasks') or [] if t.get('type') == 'sfnet-relay' and (t.get('params') or {}).get('state') == 'absent'}
    if not gone or not locked_hosts(conn):
        return []
    network = sfnetwork.load(conn)
    if network is None:
        return []
    after = {**network, 'allocations': [x for x in network.get('allocations') or [] if not isinstance(x, dict) or x.get('relay') not in gone]}
    try:
        guard(conn, network, after, f'stopping the relay on {", ".join(sorted(h for h in gone if h))}')
    except LockdownError as exc:
        return [str(exc)]
    return []


# ── the controller's own UI (stage D, uilock) ────────────────────────
# The last stage, and an explicit option (decision 8: offered only once an operator device is confirmed over the storage network).
# The link, which has CAP_NET_ADMIN where the controller has none, loads table inet storageforge_ui in the network it runs in from the
# want file's uilock section (sfcontroller.ui_lines): the UI's port answers on sf0 to the operator devices' /32s, to the break-glass
# addresses recorded here, on loopback, and to nobody else; nothing but that port is touched, so the machine's own SSH and the
# network's own UDP stay as they are. The section carries a sequence number and a deadline: the link takes the table away at the
# deadline unless the controller wrote that sequence number as confirmed, which it does only for a request (authenticated, with a
# fresh second factor) that came from an operator device's address over sf0. Where the request came from is the address the server
# saw: the peer of its own socket, or the address the trusted proxy met (the last X-Forwarded-For entry, which it appends, and only
# from a proxy identity headers are believed from), never a header a client could set; and the link's table must have seen that
# address open a connection to the UI's port on sf0 (its set `seen`), so a request that came any other way confirms nothing.
UI_KEY = 'lockdown.ui'
UI_MINUTES = 10                     # the window before the deadline, unless another is given
UI_MAX_MINUTES = 120
UI_SEEN_WAIT = 7.0                  # what the confirm waits for the link's report (it writes one every 5 s) to list the address


def ui_port() -> int:
    """The UI's port where the link runs: the one the stack's front listens on (STORAGEFORGE_HTTPS_PORT, 8443 by default)."""
    try:
        p = int(os.environ.get('STORAGEFORGE_HTTPS_PORT') or 8443)
    except ValueError:
        p = 8443
    return p if 1 <= p <= 65535 else 8443


def _ui(conn: Conn) -> dict:
    got = alerts.get_setting(conn, UI_KEY) or {}
    return dict(got) if isinstance(got, dict) else {}


def ui_operators(network: dict | None) -> list[str]:
    """The addresses of every operator device in use, both paths: what the UI answers over sf0."""
    from . import sfnet
    out = []
    for d in sfnet.devices(network or {}):
        for side in ('a', 'b'):
            a = d.get(f'address_{side}')
            if a and a not in out:
                out.append(a)
    return sorted(out, key=lambda a: ipaddress.ip_address(a))


def _ui_phase(st: dict, now: float) -> str:
    if not st.get('seq') or st.get('off'):
        return 'off'
    if st.get('confirmed') == st['seq']:
        return 'locked'
    return 'window' if now < int(st.get('deadline') or 0) else 'expired'


def ui_section(conn: Conn, network: dict | None = None, now: float | None = None) -> dict | None:
    """The uilock section of the link's want file, or None: none while the UI lock is off, and none with no operator device in use
    (a lock that answers nobody over sf0 is never written: the UI answers the LAN again, and that is a finding)."""
    st = _ui(conn)
    if _ui_phase(st, time.time() if now is None else now) == 'off':
        return None
    if network is None:
        from . import sfnetwork
        network = sfnetwork.load(conn)
    ops = ui_operators(network)
    if not ops:
        return None
    return {'seq': int(st['seq']), 'deadline': int(st['deadline']), 'port': int(st.get('port') or ui_port()),
            'confirmed': int(st['seq']) if st.get('confirmed') == st['seq'] else None, 'operators': ops, 'breakglass': list(st.get('breakglass') or [])}


def ui_refusals(conn: Conn, network: dict | None = None, report: dict | None = None, now: float | None = None) -> list[dict]:
    """Why the UI lock is not offered now, each {'code', 'text'}; [] when it is. The controller must be a member through its own
    link (version 5 or later, running), the UI's port must listen where the link runs or be forwarded there by a DNAT rule, and not be
    carried by Docker's userland proxy alone (whose connections reach the UI from Docker's own address); in the stock Docker stack the
    front is the proxy container, in a network of its own, and the UI is not reached over sf0 at all. The link must have nothing else pending,
    and an operator device in use must have had a handshake with its hub in the last 10 minutes."""
    from . import sfcontroller, sfnet, sfnetdevices, sfnetwork
    network = sfnetwork.load(conn) if network is None else network
    report = sfcontroller.report() if report is None else report
    out = []

    def no(code, text):
        out.append({'code': code, 'text': text})
    ctl = (network or {}).get('controller')
    if not network or not ctl:
        no('no-network', 'the controller is not a member of the private network')
        return out
    if ctl != sfcontroller.NAME:
        no('no-link', f'the controller runs on {ctl}, a host of its own, which a lockdown plan locks like any other: its UI is locked there, not by a link')
        return out
    me = sfnet.member(network, ctl)
    if not me or me.get('state') != 'active':
        no('no-link', 'the controller\'s link is not an active member of the private network')
    if not report.get('running'):
        no('link-down', 'the controller\'s link is not running')
    elif (report.get('version') or 0) < sfcontroller.LINK_UI_SAFE:
        no('link-old', 'the controller\'s link is from an earlier release, whose lock would stay in place if the link were killed before the '
                       f'confirm: {sfcontroller.OLD_LINK}')
    else:
        port = ui_port()
        listening, forwarded, userland = (set(report.get(k) or ()) for k in ('listening', 'forwarded', 'userland'))
        if port in userland and port not in forwarded:
            no('userland-proxy', f'Docker\'s userland proxy (docker-proxy) carries port {port} where the link runs, and no rule there forwards '
                                 'it: each connection it carries reaches the UI from Docker\'s own address, so the lock could not tell an operator '
                                 'device from anyone else, and no confirm could come from one. Let Docker forward the port itself ("userland-proxy": '
                                 'false in /etc/docker/daemon.json, with Docker\'s own firewall rules on, as they are by default), then restart Docker')
        elif port not in listening and port not in forwarded:
            no('no-front', f'nothing listens on port {port} where the link runs, and no rule there forwards it, so the UI cannot be reached over '
                           'the private network there. In the stock Docker stack the link shares the server container\'s network and the UI\'s '
                           'front is the proxy container, in a network of its own, which the link cannot filter: to lock the UI, run the link as a '
                           'service on the Docker host, where the proxy\'s port is published (docs/security.md, "The controller\'s own UI")')
    if not ui_operators(network):
        no('no-device', 'no operator device is in use: the UI would answer nobody over the private network')
    elif not sfnetdevices.fresh_handshake(conn, now):
        no('no-device', 'no operator device had a handshake with its hub in the last 10 minutes: confirm one over the private network first')
    try:
        wanted = sfcontroller.wanted()
        due = sfnetwork._controller_want(network, sfnetwork.seen(conn, network), sfnetwork._psk_of(conn).get(sfcontroller.NAME))
        if wanted is None or due is None or sfcontroller.with_ui(due, None) != sfcontroller.with_ui(wanted, None):
            no('pending', 'the controller\'s link has changes waiting: apply the controller first')
    except Exception as exc:                       # noqa: BLE001  a want file that cannot be read or made is a refusal, said
        no('pending', f'what the controller asks of its link cannot be worked out now: {exc}')
    return out


def _ui_write(conn: Conn, network: dict | None = None) -> None:
    """The want file with the uilock section as the settings have it now, and nothing else in it changed."""
    from . import sfcontroller
    text = sfcontroller.wanted()
    if text is None:
        raise LockdownError('the controller has asked its link for nothing yet: apply the controller first')
    sfcontroller.write(sfcontroller.with_ui(text, ui_section(conn, network)))


def ui_state(conn: Conn, report: dict | None = None, now: float | None = None) -> dict:
    """{'phase': off | window | locked | expired, 'offered', 'refusals', 'seq', 'deadline', 'port', 'breakglass', 'started_at',
    'started_by', 'confirmed_at', 'confirmed_by', 'source', 'link': what the link last said of its table, 'operators', 'findings'}."""
    from . import sfcontroller, sfnetwork
    now = time.time() if now is None else now
    report = sfcontroller.report() if report is None else report
    network = sfnetwork.load(conn)
    st = _ui(conn)
    phase = _ui_phase(st, now)
    refusals = ui_refusals(conn, network, report, now)
    link = report.get('ui') if report.get('running') else None
    findings = []
    if phase in ('window', 'locked') and not ui_operators(network):
        findings.append({'level': 'crit', 'text': 'the UI is locked and no operator device is in use: the lock is not written, and the UI answers the LAN again'})
    if phase in ('window', 'locked') and link is not None and (link.get('seq') != st.get('seq') or link.get('state') not in ('window', 'locked')):
        findings.append({'level': 'warn', 'text': f'the link has not loaded the lock as asked: it says {link.get("state")}'})
    return {'phase': phase, 'offered': not refusals, 'refusals': refusals, 'seq': st.get('seq'), 'deadline': st.get('deadline'), 'port': st.get('port') or ui_port(),
            'breakglass': list(st.get('breakglass') or []), 'started_at': st.get('started_at'), 'started_by': st.get('started_by'),
            'confirmed_at': st.get('confirmed_at'), 'confirmed_by': st.get('confirmed_by'), 'source': st.get('source'), 'link': link,
            'operators': ui_operators(network), 'findings': findings, 'minutes': UI_MINUTES}


def ui_start(conn: Conn, actor: str, minutes=None, breakglass=None, *, report: dict | None = None, now: float | None = None) -> dict:
    """Start the window: a new sequence number and a deadline, written for the link, which loads the table at once and takes it away at
    the deadline unless ui_confirm() came first. breakglass: single addresses the UI answers besides the operator devices (a LAN
    address of the person's own, for a console). Refused unless ui_refusals() is empty."""
    from . import sfcontroller, sfnetwork
    now = time.time() if now is None else now
    try:
        minutes = UI_MINUTES if minutes in (None, '') else int(minutes)
    except (TypeError, ValueError):
        raise LockdownError(f'the window is 1 to {UI_MAX_MINUTES} minutes') from None
    if not 1 <= minutes <= UI_MAX_MINUTES:
        raise LockdownError(f'the window is 1 to {UI_MAX_MINUTES} minutes')
    bg = lifeline_sources(breakglass or [])
    network = sfnetwork.load(conn)
    report = sfcontroller.report() if report is None else report
    bad = ui_refusals(conn, network, report, now)
    if bad:
        raise LockdownError('the UI cannot be locked now: ' + '; '.join(r['text'] for r in bad), bad)
    st = _ui(conn)
    seq = int(st.get('seq') or 0) + 1
    new = {'seq': seq, 'deadline': int(now) + minutes * 60, 'port': ui_port(), 'breakglass': bg, 'confirmed': None, 'off': False,
           'started_at': int(now), 'started_by': actor, 'confirmed_at': None, 'confirmed_by': None, 'source': None}
    alerts.set_setting(conn, UI_KEY, new, actor)
    try:
        _ui_write(conn, network)
    except Exception:
        alerts.set_setting(conn, UI_KEY, st or {'off': True}, actor)
        raise
    return ui_state(conn, report, now)


def request_source(environ, trusted) -> str:
    """The address a request came from, as the server saw it: the peer of its own socket, or, when that peer is a proxy identity
    headers are believed from (identity.from_trusted: the named proxy, with its secret where there is one), the address that proxy
    met, which it appends as the last X-Forwarded-For entry. Never an earlier entry, and never the header from anyone else."""
    from . import identity
    raw = identity.peer(environ)
    if trusted is not None and identity.from_trusted(environ, trusted):
        last = (environ.get('HTTP_X_FORWARDED_FOR') or '').rsplit(',', 1)[-1].strip()
        if last:
            return last
    return raw


def ui_confirm(conn: Conn, actor: str, source: str, *, report=None, wait: float = UI_SEEN_WAIT, sleep=time.sleep, now: float | None = None) -> dict:
    """Keep the lock: write the window's sequence number as confirmed. Only for a request from an operator device's address (source,
    request_source()) that the link's table saw open a connection to the UI's port over sf0, and only inside the window. report: a
    function giving sfcontroller.report(), asked again for up to wait seconds while the link has not listed the address yet."""
    from . import sfcontroller, sfnetwork
    report = report or sfcontroller.report
    now = time.time() if now is None else now
    st = _ui(conn)
    phase = _ui_phase(st, now)
    if phase != 'window':
        raise LockdownError({'off': 'the UI lock was not started: start it first, then confirm it from an operator device',
                             'locked': 'the UI lock is confirmed already',
                             'expired': 'the window is over: the link took the lock away. Start it again'}[phase])
    network = sfnetwork.load(conn)
    try:
        src = ipaddress.ip_address(str(source or '').split('%')[0]).compressed
    except ValueError:
        src = None
    if src is None or src not in ui_operators(network):
        raise LockdownError(f'this request came from {source or "an unknown address"}, which is not an operator device\'s address on the private network: '
                            'open the UI from an operator device over the private network, and confirm there')
    until = time.time() + max(0.0, wait)
    said = None
    while True:
        r = report()
        said = r.get('ui') if r.get('running') else None
        if said and said.get('seq') == st['seq'] and said.get('state') == 'window' and src in (said.get('seen') or []):
            break
        if time.time() >= until:
            why = ('the link is not running' if not r.get('running') else
                   f'the link has not loaded this lock (it says {said.get("state") if said else "nothing of it"})' if not said or said.get('seq') != st['seq'] or said.get('state') != 'window'
                   else f'the link\'s table has not seen {src} open a connection to port {st.get("port") or ui_port()} over the private network')
            raise LockdownError(f'not confirmed: {why}. The lock is taken away at its deadline unless it is confirmed')
        sleep(1.0)
    st.update(confirmed=st['seq'], confirmed_at=int(now), confirmed_by=actor, source=src)
    alerts.set_setting(conn, UI_KEY, st, actor)
    _ui_write(conn, network)
    return ui_state(conn, report(), now)


def ui_off(conn: Conn, actor: str, *, report: dict | None = None) -> dict:
    """Take the UI lock away: the section leaves the want file and the link removes the table at its next pass (5 s)."""
    st = _ui(conn)
    st['off'] = True
    alerts.set_setting(conn, UI_KEY, st, actor)
    from . import sfcontroller
    text = sfcontroller.wanted()
    if text is not None and any(line.split('\t', 1)[0] in ('u', 'o', 'g') for line in text.splitlines()):
        try:
            sfcontroller.write(sfcontroller.with_ui(text, None))
        except Exception:                     # noqa: BLE001  no interface line: strip the section all the same
            sfcontroller.write('\n'.join(line for line in text.splitlines() if line.split('\t', 1)[0] not in ('u', 'o', 'g')) + '\n')
    return ui_state(conn, report)


# ── what the Lockdown tab shows ──────────────────────────────────────
def runbook(conn: Conn, host: str, row: dict | None = None) -> list[str]:
    """What a person does when the private network is down, for the host's card: the console command, and its break-glass method."""
    row = get(conn, host) if row is None else row
    out = [f'At a console of {host} (local, BMC or hypervisor), as root: {CONSOLE_OFF}. It takes the lockdown table away and says so; the next '
           'reading reports it as a finding, and the controller still reaches the host over the private network only until an off plan clears that.']
    for b in (row or {}).get('breakglass') or []:
        out.append({'hypervisor': f'Its console through the hypervisor {b.get("host")}' + ('' if not b.get('note') else f': {b["note"]}'),
                    'bmc': f'Its BMC console at {b.get("address")}' + (' (reachable without the private network)' if b.get('reachable') else '')
                           + ('' if not b.get('note') else f': {b["note"]}'),
                    'physical': f'At the machine: {b.get("note")}'}.get(b['kind'], b['kind']))
    for e in (row or {}).get('exempt') or []:
        if e.get('cidr') and ipaddress.ip_network(e['cidr']).num_addresses == 1 and _covers(e, _ssh_port(conn, host)):
            out.append(f'SSH from the exempted address {ipaddress.ip_network(e["cidr"]).network_address}: {e["why"]}')
    if (row or {}).get('lifeline', True):
        out.append(f'The lifeline: after {settings(conn).get("lifeline_minutes", 30)} minutes without the private network the host opens SSH to the '
                   'controller\'s LAN addresses and the exempted break-glass addresses, and nothing else.')
    return out


def state(conn: Conn, host: str | None = None) -> dict:
    """Every member's lockdown, or one host's: {'hosts': [{host, member, mode (as its host last confirmed it), on_host (what its last reading shows),
    observe_since, observe_hours, observe_ready (24 h), pending, local_off, ports, panels, exempt, breakglass, acks, lifeline, lifeline_state,
    require_sfnet, enforced_at, canary, findings, runbook, would_cut: {'loaded', 'counters', 'sources'}}], 'settings', 'enforce': True}."""
    from . import inframeasure, sfcontroller, sfnetwork
    network = sfnetwork.load(conn)
    now = time.time()
    names = [host] if host else sorted({*(m['host'] for m in (network or {}).get('members') or [] if m.get('state') == 'active' and m['host'] != sfcontroller.NAME),
                                        *(r[0] for r in conn.all('SELECT host FROM lockdown'))})
    first = (enforced(conn) or [{}])[0].get('host')
    out = []
    for n in names:
        try:
            n = _host(conn, n)
        except LookupError:
            continue
        reading = inframeasure.reading(conn, n)
        row = get(conn, n) or {'mode': 'absent', 'ports': [], 'exempt': [], 'breakglass': [], 'acks': {}, 'lifeline': True, 'observe_since': None, 'since': None,
                               'plan_id': None, 'confirmed_at': None, 'enforced_at': None, 'events': {}, 'host': n}
        fw = (reading or {}).get('fwrules') or {}
        obs = row.get('observe_since')
        out.append({'host': n, 'member': bool(_member(network, n)), 'mode': row['mode'], 'on_host': table_on_host(reading), 'since': row.get('since'),
                    'observe_since': obs, 'observe_hours': round((now - obs) / 3600, 1) if obs else None, 'observe_ready': bool(obs and now - obs >= OBSERVE_MIN),
                    'pending': 'sf-lock-rollback' in (fw.get('pending') or {}), 'local_off': fw.get('local_off'), 'fwrules': fw.get('version'),
                    'ports': ports_of(conn, n, reading, row), 'panels': panels_of(reading, _ssh_port(conn, n)), 'added_ports': row['ports'],
                    'exempt': row['exempt'], 'breakglass': row['breakglass'], 'acks': row['acks'], 'lifeline': row['lifeline'], 'plan_id': row.get('plan_id'),
                    'lifeline_state': lifeline_of(reading), 'enforced_at': row.get('enforced_at'), 'canary': n == first,
                    'require_sfnet': bool(conn.scalar('SELECT require_sfnet FROM hosts WHERE hostname = :h', {'h': n})),
                    'verify': (row.get('events') or {}).get('verify'), 'confirm': (row.get('events') or {}).get('confirm'),
                    'findings': host_findings(conn, n, now, row if row.get('host') else None, reading) if row.get('host') else [],
                    'runbook': runbook(conn, n, row), 'tailnet': tailnet_ifaces(reading), 'would_cut': would_cut(conn, n, reading)})
    return {'hosts': out, 'settings': settings(conn), 'controller_machine': controller_machine(conn, network), 'enforce': True, 'acks': ACKS,
            'batch_size': _batch_size(conn), 'canary': first, 'ui': ui_state(conn, now=now)}
