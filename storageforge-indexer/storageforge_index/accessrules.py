"""Access rules: ordered lists of rules, the first that matches decides, and when none matches the answer is deny. One engine for the
storage network (`sfnet`, the `sf0` interface of each member) on main, and for SF Edge's resources on the proxy branch.

A rule is a dict:

    {'action': 'allow' | 'allow-no-login' | 'require-group' | 'deny',
     'match': {...what it matches, every key optional...},
     'groups': [...],          # require-group only: the Authelia groups let through
     'close': True,            # deny on an HTTP resource only: the connection is closed with no answer (nginx's 444), not a 403
     'comment': '...'}

and match holds, each condition and-ed with the others:

    source      ['any' | an address | a network | a range a-b | '@list' | 'member:<host>']   who it comes from
    to          [member hosts]                       sfnet only: which members the rule is for (none: every member)
    protocol    'tcp' | 'udp' | 'icmp' | 'any'       sfnet only
    ports       ['445', '8000-8100']                 tcp and udp
    days        ['mon', ..., 'sun']                  in the receiving host's own time zone
    hours       'HH:MM-HH:MM'                        the same; a window that ends before it starts runs past midnight
    country     ['DE', 'FR']   asn [3320]   crowdsec 'banned' | 'not-banned'                SF Edge only (the exit's GeoIP and CrowdSec)
    path 'prefix'   path_exact '/health'   path_regex '^/api/'   methods ['GET']   hosts ['a.example']   HTTP only
    users ['alice']   groups ['admins']                                                     HTTP only, once Authelia has logged them in
    device ['alex-phone', 'group:family']   user ['alex']                                   SF Edge only: a remote device on an exit's
                                                    client network, by its WireGuard key (machine identity, not a sign-in): the device
                                                    itself or one of its groups, and the person it belongs to. HTTP, TCP and UDP

A target has a kind: 'sfnet' (packets on a member's sf0), 'http', 'tcp' or 'udp' (an SF Edge resource). validate() refuses a field
the kind cannot match on, because a condition that would be silently left out turns a narrow allow into a wide one: a TCP rule with a
path, or an sfnet rule with a country (sfnet has no GeoIP), or an sfnet rule with a device (sfnet has no remote devices). The model
holds every field, so SF Edge reuses it whole. A rule with a device or a user needs no source: the devices are where it comes from.

Named, shared rule lists ('home-addresses', 'the-office', 'eu-only') hold addresses, networks, ranges, `country:XX` and `asn:N`. A rule
names one with '@name' in its source; changing the list changes every rule that names it, through one plan.

There is no built-in rule that allows everyone. An allow from source 'any' has to be written, and findings() marks it public to everyone.

On sfnet the rules the network needs for itself come first and are generated, never stored, so no stored rule can come before them:
replies to connections the member opened, SSH from the controller (scans, deploys and the web console's sessions), the agent's
receiver port on the member the controller is, echo requests from inside the network at 10 a second from each source (the path
probe), the administration ports from the operator devices' own /32s (sfnetdevices.py), and the ICMP errors path MTU discovery needs. sfnet_ruleset() writes all of it as one nftables table for `storageforge-fwrules` (steps_sfnetrules.py
loads it, with a rollback timer and no other way): counters per rule and per member, then a rate-limited `log` and the final drop. The
same table holds a forward chain that drops everything between the interface and SF Edge's `sfe-*`, both ways, so a member that also
runs a site connector never joins the two networks; on an access hub it also forwards the operator devices homed there to the members'
administration ports, with TCP's MSS clamped, and drops whatever else they send or would be sent, and on a management gateway
(mgmtgw.py) it forwards the controller and the operator devices into its subnets on their administration ports, masqueraded by a NAT
chain of the same table, and drops everything else between the interface and those subnets.

Pure functions here, and the tables (access_lists, access_rules, access_counters, migration 099) below them.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
import time

TABLE = 'storageforge_sfnet'
OURS = (f'inet {TABLE}', TABLE)       # as firewall.py names it in a reading ('family name'), and bare
LOG_PREFIX = 'sf-sfnet-drop '
LOG_RATE = '10/minute'            # what the drop log writes at most, per member: a flood is counted, and only sampled into the journal
PRIORITY = -140                   # after the share fences (-190), the address-list drops (-160) and storageforge-fwrules' own (-150)
ECHO_RATE = '10/second'           # in-range echo requests let in from each source: the path probe pings each peer every 2 s, the rest falls to the deny
ECHO_SETS = {4: 'sfnet_echo4', 6: 'sfnet_echo6'}   # a bucket per source address, so no one member can use up another's probes
FWD_KEYS = {'fwd-to-edge': 'to', 'fwd-from-edge': 'from'}   # the forward chain's counters, as record_counters keeps them
# an access hub's forward counters for operator devices (_operator_forward): what each is, as the Traffic tab names it
OPERATOR_FWD = {'fwd-operator': ('allow', 'admin'), 'fwd-operator-reply': ('allow', 'reply'), 'fwd-operator-drop': ('deny', 'other'),
                'fwd-mesh-drop': ('deny', 'mesh'), 'fwd-operator-mss': ('allow', 'mss')}
# a management gateway's forward counters (_gateway_forward): what each is, as the Traffic tab names it
GATEWAY_FWD = {'fwd-gw': ('allow', 'admin'), 'fwd-gw-reply': ('allow', 'reply'), 'fwd-gw-drop': ('deny', 'other')}
OPEN_INPUT = 'sfnet-open-input'    # the last rule of an access hub's table that has no default deny (operators_ruleset)
EDGE_IFACES = 'sfe-*'             # SF Edge's interfaces (sfe-<8 hex>): nothing is forwarded between them and the storage network
KINDS = ('sfnet', 'http', 'tcp', 'udp')
ACTIONS = ('allow', 'allow-no-login', 'require-group', 'deny')
ALLOWS = ('allow', 'allow-no-login', 'require-group')
DAYS = ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun')
NFT_DAYS = {'mon': 'Monday', 'tue': 'Tuesday', 'wed': 'Wednesday', 'thu': 'Thursday', 'fri': 'Friday', 'sat': 'Saturday', 'sun': 'Sunday'}
PROTOCOLS = ('any', 'tcp', 'udp', 'icmp')
HTTP_ONLY = ('path', 'path_exact', 'path_regex', 'methods', 'hosts', 'users', 'groups')
EDGE_ONLY = ('country', 'asn', 'crowdsec')
CLIENT_ONLY = ('device', 'user')    # SF Edge's remote devices (phase 6a): who a client network address is, by its WireGuard key
SFNET_ONLY = ('to', 'protocol')
FIELDS = ('source', 'to', 'protocol', 'ports', 'days', 'hours', *EDGE_ONLY, *CLIENT_ONLY, *HTTP_ONLY)
METHODS = ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS')
UNMATCHED_DAYS = 30
MAX_RULES, MAX_ENTRIES, MAX_ITEMS = 500, 4096, 256

LIST_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
DEVICE_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
DEVICE_GROUP = re.compile(r'group:[a-z0-9][a-z0-9-]{0,39}')
SCOPE = re.compile(r'sfnet|edge:[a-z0-9][a-z0-9.-]{0,252}')
HOST = re.compile(r'[A-Za-z0-9]([A-Za-z0-9_.-]{0,252})?')
WORD = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}')
DOMAIN = re.compile(r'(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*')
COUNTRY = re.compile(r'[A-Z]{2}')
HOURS = re.compile(r'([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)')
PORT = re.compile(r'(\d{1,5})(?:-(\d{1,5}))?')
PATH = re.compile(r'/[\x21-\x7e]{0,500}')
SAFE_NAME = re.compile(r'[A-Za-z0-9_.:-]{1,100}')


class AccessError(ValueError):
    """A rule, a list or a ruleset that cannot be taken, said plainly."""


# ── validation ──────────────────────────────────────────────────────
def _strings(v, what: str) -> list[str]:
    if v is None or v == '':
        return []
    if isinstance(v, str):
        v = [x for x in re.split(r'[\s,]+', v) if x]
    if not isinstance(v, (list, tuple)):
        raise AccessError(f'{what} is a list')
    out = []
    for x in v:
        if not isinstance(x, (str, int)) or isinstance(x, bool):
            raise AccessError(f'{what} holds text only')
        x = str(x).strip()
        if x and x not in out:
            out.append(x)
    if len(out) > MAX_ITEMS:
        raise AccessError(f'{what} holds at most {MAX_ITEMS} entries')
    return out


def _address(text: str):
    """An address, a network or a range a-b, as a list of networks; AccessError when it is none."""
    try:
        if '-' in text and '/' not in text:
            lo, hi = (ipaddress.ip_address(x) for x in text.split('-', 1))
            if lo.version != hi.version or int(hi) < int(lo):
                raise ValueError
            return list(ipaddress.summarize_address_range(lo, hi))
        return [ipaddress.ip_network(text, strict=False)]
    except ValueError:
        raise AccessError(f'{text!r} is not an address, a network or a range') from None


def list_entry(text: str) -> str:
    """One entry of a rule list, as it is stored: an address, network or range, country:XX or asn:N."""
    t = str(text).strip()
    low = t.lower()
    if low.startswith('country:'):
        c = t.split(':', 1)[1].upper()
        if not COUNTRY.fullmatch(c):
            raise AccessError(f'{t!r}: a country is its two-letter code, as country:DE')
        return f'country:{c}'
    if low.startswith('asn:'):
        n = low.split(':', 1)[1].removeprefix('as')
        if not n.isdigit() or not 0 < int(n) < 2 ** 32:
            raise AccessError(f'{t!r}: an ASN is a number, as asn:3320')
        return f'asn:{int(n)}'
    _address(t)
    return t


def validate_list(name: str, entries, comment: str = '') -> dict:
    if not isinstance(name, str) or not LIST_NAME.fullmatch(name):
        raise AccessError('a list is named by lower-case letters, digits and -, at most 40, as home-addresses')
    if isinstance(entries, str):
        entries = [x for x in re.split(r'[\s,]+', entries) if x]
    if not isinstance(entries, (list, tuple)):
        raise AccessError('the entries of a list are a list')
    out = []
    for e in entries:
        e = list_entry(e)
        if e not in out:
            out.append(e)
    if len(out) > MAX_ENTRIES:
        raise AccessError(f'a list holds at most {MAX_ENTRIES} entries')
    comment = ' '.join(str(comment or '').split())[:200]
    return {'name': name, 'entries': out, 'comment': comment}


def _ports(v) -> list[str]:
    out = []
    for p in _strings(v, 'ports'):
        p = p.replace(':', '-')
        m = PORT.fullmatch(p)
        if not m or not 0 < int(m[1]) < 65536 or (m[2] and not int(m[1]) <= int(m[2]) < 65536):
            raise AccessError(f'{p!r} is not a port or a range of ports')
        out.append(p if m[2] and m[2] != m[1] else m[1])
    return out


def validate(rule: dict, kind: str = 'sfnet', lists: dict | None = None) -> dict:
    """The rule as it is stored, or AccessError saying what is wrong with it. lists: {name: entries}, to check a named list exists
    and, for sfnet, that it holds only addresses."""
    if kind not in KINDS:
        raise AccessError(f'a target is one of {", ".join(KINDS)}')
    if not isinstance(rule, dict):
        raise AccessError('a rule is an object')
    action = rule.get('action')
    if action not in ACTIONS:
        raise AccessError(f'the action is one of {", ".join(ACTIONS)}')
    if kind != 'http' and action in ('allow-no-login', 'require-group'):
        raise AccessError(f'{action} needs a login, which only an HTTP resource has')
    m = rule.get('match') or {}
    if not isinstance(m, dict):
        raise AccessError('match is an object')
    unknown = sorted(set(m) - set(FIELDS))
    if unknown:
        raise AccessError(f'a rule does not match on {", ".join(unknown)}')
    out: dict = {}
    for f in HTTP_ONLY:
        if m.get(f) not in (None, '', []) and kind != 'http':
            raise AccessError(f'{f} is for HTTP resources only: a {"packet" if kind == "sfnet" else kind.upper() + " connection"} has no {f.replace("_", " ")}')
    for f in EDGE_ONLY:
        if m.get(f) not in (None, '', []) and kind == 'sfnet':
            raise AccessError(f'{f} is matched by SF Edge only: the storage network has no GeoIP or CrowdSec to ask')
    for f in CLIENT_ONLY:
        if m.get(f) not in (None, '', []) and kind == 'sfnet':
            raise AccessError(f'{f} matches SF Edge\'s remote devices, by their WireGuard key: the storage network has none')
    for f in SFNET_ONLY:
        if m.get(f) not in (None, '', [], 'any') and kind != 'sfnet':
            raise AccessError(f'{f} is for storage network rules: an SF Edge resource has its own')

    src = []
    for s in _strings(m.get('source'), 'source'):
        if s.lower() == 'any':
            s = 'any'
        elif s.startswith('@'):
            name = s[1:]
            if not LIST_NAME.fullmatch(name):
                raise AccessError(f'{s!r} is not the name of a list')
            if lists is not None:
                if name not in lists:
                    raise AccessError(f'there is no list named {name}')
                if kind == 'sfnet':
                    other = [e for e in lists[name] if e.startswith(('country:', 'asn:'))]
                    if other:
                        raise AccessError(f'list {name} holds {other[0]}, which only SF Edge can match: the storage network matches addresses')
        elif s.startswith('member:'):
            if kind != 'sfnet':
                raise AccessError('member: names a member of the storage network, and only its rules can')
            if not HOST.fullmatch(s[7:]):
                raise AccessError(f'{s!r} is not a member')
        else:
            _address(s)
        if s not in src:
            src.append(s)
    if 'any' in src and len(src) > 1:
        raise AccessError('a source of any already takes every address: leave the others out')
    devices = _strings(m.get('device'), 'device')
    for d in devices:
        if not (DEVICE_NAME.fullmatch(d) or DEVICE_GROUP.fullmatch(d)):
            raise AccessError(f'{d[:60]!r} is not a device: its name, or group:<name> for a group of devices')
    owners = _strings(m.get('user'), 'user')
    if any(not WORD.fullmatch(x) for x in owners):
        raise AccessError('user names the person a device belongs to: letters, digits and . _ @ + -')
    if action in ALLOWS and not src and not devices and not owners:
        raise AccessError('an allow names where it comes from: an address, a list, a member, any for every address, or a device or a user')
    if src:
        out['source'] = src
    if devices:
        out['device'] = devices
    if owners:
        out['user'] = owners
    to = _strings(m.get('to'), 'to')
    for h in to:
        if not HOST.fullmatch(h):
            raise AccessError(f'{h!r} is not a member')
    if to:
        out['to'] = to
    proto = str(m.get('protocol') or 'any').lower()
    if proto not in PROTOCOLS:
        raise AccessError(f'the protocol is one of {", ".join(PROTOCOLS)}')
    ports = _ports(m.get('ports'))
    if ports and kind == 'http':
        raise AccessError('an HTTP resource has its own port: a rule on it matches the request, not the port')
    if ports and kind == 'sfnet' and proto not in ('tcp', 'udp'):
        raise AccessError('a port needs the protocol tcp or udp')
    if proto != 'any':
        out['protocol'] = proto
    if ports:
        out['ports'] = ports
    days = [d.lower()[:3] for d in _strings(m.get('days'), 'days')]
    bad = [d for d in days if d not in DAYS]
    if bad:
        raise AccessError(f'{bad[0]!r} is not a day: mon, tue, wed, thu, fri, sat or sun')
    if days and len(days) < 7:
        out['days'] = [d for d in DAYS if d in days]
    hours = str(m.get('hours') or '').replace(' ', '')
    if hours:
        h = HOURS.fullmatch(hours)
        if not h:
            raise AccessError('hours are HH:MM-HH:MM, as 08:00-18:00')
        if hours[:5] == hours[6:]:
            raise AccessError('a window of hours that starts when it ends is empty')
        out['hours'] = hours
    country = [c.upper() for c in _strings(m.get('country'), 'country')]
    if any(not COUNTRY.fullmatch(c) for c in country):
        raise AccessError('a country is its two-letter code, as DE')
    if country:
        out['country'] = country
    asn = _strings(m.get('asn'), 'asn')
    if any(not a.lower().removeprefix('as').isdigit() for a in asn):
        raise AccessError('an ASN is a number, as 3320')
    if asn:
        out['asn'] = [int(a.lower().removeprefix('as')) for a in asn]
    cs = m.get('crowdsec')
    if cs not in (None, '', 'banned', 'not-banned'):
        raise AccessError('crowdsec is banned or not-banned')
    if cs:
        out['crowdsec'] = cs
    for f in ('path', 'path_exact'):
        v = str(m.get(f) or '')
        if v:
            if not PATH.fullmatch(v):
                raise AccessError(f'{f.replace("_", " ")} starts with / and holds printable characters only, no space')
            out[f] = v
    rx = str(m.get('path_regex') or '')
    if rx:
        if len(rx) > 500:
            raise AccessError('a path regular expression is at most 500 characters')
        try:
            re.compile(rx)
        except re.error as exc:
            raise AccessError(f'the path regular expression does not compile: {exc}') from None
        out['path_regex'] = rx
    methods = [x.upper() for x in _strings(m.get('methods'), 'methods')]
    if any(x not in METHODS for x in methods):
        raise AccessError(f'a method is one of {", ".join(METHODS)}')
    if methods:
        out['methods'] = methods
    hosts = [x.lower() for x in _strings(m.get('hosts'), 'hosts')]
    if any(not DOMAIN.fullmatch(x) for x in hosts):
        raise AccessError('a Host is a domain name, as files.example.com or *.example.com')
    if hosts:
        out['hosts'] = hosts
    for f in ('users', 'groups'):
        v = _strings(m.get(f), f)
        if any(not WORD.fullmatch(x) for x in v):
            raise AccessError(f'{f} are Authelia names: letters, digits and . _ @ + -')
        if v:
            out[f] = v
    groups = _strings(rule.get('groups'), 'groups')
    if action == 'require-group':
        if not groups:
            raise AccessError('require-group names the Authelia groups it lets through')
        if any(not WORD.fullmatch(x) for x in groups):
            raise AccessError('groups are Authelia names: letters, digits and . _ @ + -')
    elif groups:
        raise AccessError('only require-group names groups to let through')
    close = rule.get('close')
    if close not in (None, False, True):
        raise AccessError('close is true or false')
    if close and action != 'deny':
        raise AccessError('only a deny can close the connection without an answer')
    if close and kind != 'http':
        raise AccessError('close is for HTTP resources: a refused TCP or UDP connection is always dropped without an answer')
    rec = {'action': action, 'match': out}
    if groups:
        rec['groups'] = groups
    if close:
        rec['close'] = True
    comment = ' '.join(str(rule.get('comment') or '').split())[:200]
    if comment:
        rec['comment'] = comment
    return rec


def validate_rules(rules, kind: str = 'sfnet', lists: dict | None = None) -> list[dict]:
    if not isinstance(rules, list):
        raise AccessError('the rules are a list, in the order they are tried')
    if len(rules) > MAX_RULES:
        raise AccessError(f'at most {MAX_RULES} rules')
    out = []
    for i, r in enumerate(rules, 1):
        try:
            out.append(validate(r, kind, lists))
        except AccessError as exc:
            raise AccessError(f'rule {i}: {exc}') from None
    return out


def kind_of(scope: str, protocol: str | None = None) -> str:
    """sfnet for the storage network; an SF Edge resource's kind is its protocol (http unless it says tcp or udp)."""
    if scope == 'sfnet':
        return 'sfnet'
    return protocol if protocol in ('tcp', 'udp') else 'http'


def rule_key(rule: dict) -> str:
    """A rule's name for its counters: the same rule keeps it when others move around it, and an edited rule is a new one."""
    body = json.dumps({'action': rule['action'], 'match': rule.get('match') or {}, 'groups': rule.get('groups') or []}, sort_keys=True)
    return 'r-' + hashlib.sha256(body.encode()).hexdigest()[:12]


# ── first match, default deny ───────────────────────────────────────
def _seconds(text: str) -> int:
    parts = [int(x) for x in str(text).split(':')] + [0, 0]
    return parts[0] * 3600 + parts[1] * 60 + parts[2]


def in_window(hours: str, at: str) -> bool:
    """Whether HH:MM[:SS] is inside HH:MM-HH:MM, both ends included, as nftables' meta hour has it; across midnight when it ends first."""
    lo, hi, s = _seconds(hours[:5]), _seconds(hours[6:]), _seconds(at)
    return lo <= s <= hi if lo < hi else (s >= lo or s <= hi)


def _in_any(addr, nets) -> bool:
    return any(addr.version == n.version and addr in n for n in nets)


def _members(network: dict | None) -> dict:
    """{host: [its addresses]} of the members that hold one: active and pending, never revoked."""
    out = {}
    for m in (network or {}).get('members') or []:
        if m.get('state') == 'revoked' or '(revoked' in str(m.get('host')):
            continue
        out[m['host']] = [a for a in (m.get('address'), m.get('address6')) if a]
    return out


def _source_matches(src: list[str], packet: dict, lists: dict, members: dict) -> bool:
    try:
        addr = ipaddress.ip_address(packet.get('source'))
    except ValueError:
        addr = None
    for s in src:
        if s == 'any':
            return True
        if s.startswith('@'):
            for e in lists.get(s[1:]) or []:
                if e.startswith('country:'):
                    if packet.get('country') and e[8:] == str(packet['country']).upper():
                        return True
                elif e.startswith('asn:'):
                    if packet.get('asn') is not None and int(e[4:]) == int(packet['asn']):
                        return True
                elif addr is not None and _in_any(addr, _address(e)):
                    return True
        elif s.startswith('member:'):
            if addr is not None and str(addr) in {str(ipaddress.ip_address(a)) for a in members.get(s[7:], [])}:
                return True
        elif addr is not None and _in_any(addr, _address(s)):
            return True
    return False


def _port_in(ports: list[str], port) -> bool:
    if port is None:
        return False
    for p in ports:
        lo, _, hi = p.partition('-')
        if int(lo) <= int(port) <= int(hi or lo):
            return True
    return False


def matches(rule: dict, packet: dict, lists: dict | None = None, members: dict | None = None) -> bool:
    """Whether every condition of the rule holds for the packet or request. A condition on something the packet does not carry (a user
    before a login, a country without GeoIP) does not hold."""
    m, lists, members = rule.get('match') or {}, lists or {}, members or {}
    if m.get('ct') and packet.get('state', 'new') not in m['ct']:
        return False
    if m.get('source') and not _source_matches(m['source'], packet, lists, members):
        return False
    if m.get('to') and packet.get('to') not in m['to']:
        return False
    if m.get('protocol') and m['protocol'] != packet.get('protocol'):
        return False
    if m.get('ports') and not _port_in(m['ports'], packet.get('port')):
        return False
    day = str(packet.get('day') or '').lower()[:3]
    if m.get('days') and day not in m['days']:
        return False
    if m.get('hours') and (not packet.get('time') or not in_window(m['hours'], packet['time'])):
        return False
    if m.get('country') and str(packet.get('country') or '').upper() not in m['country']:
        return False
    if m.get('asn') and packet.get('asn') not in m['asn']:
        return False
    if m.get('crowdsec') and (m['crowdsec'] == 'banned') != bool(packet.get('crowdsec')):
        return False
    path = packet.get('path')
    if m.get('path') and (path is None or not str(path).startswith(m['path'])):
        return False
    if m.get('path_exact') and path != m['path_exact']:
        return False
    if m.get('path_regex') and (path is None or not re.search(m['path_regex'], str(path))):
        return False
    if m.get('methods') and str(packet.get('method') or '').upper() not in m['methods']:
        return False
    if m.get('hosts'):
        h = str(packet.get('host') or '').lower()
        if not any(h == x or (x.startswith('*.') and h.endswith(x[1:])) for x in m['hosts']):
            return False
    if m.get('device') and not (packet.get('device') in m['device']
                                or {f'group:{g}' for g in packet.get('device_groups') or []} & set(m['device'])):
        return False
    if m.get('user') and (not packet.get('device') or packet.get('device_owner') not in m['user']):
        return False
    if m.get('users') and packet.get('user') not in m['users']:
        return False
    if m.get('groups') and not set(packet.get('groups') or []) & set(m['groups']):
        return False
    return True


def evaluate(rules: list[dict], packet: dict, lists: dict | None = None, members: dict | None = None) -> dict:
    """The first rule that matches decides; none matching is deny. {'action', 'index' (0-based, None by default), 'rule', 'default'}.
    A require-group rule lets through only a request whose user is in one of its groups: anyone else is refused by it."""
    for i, r in enumerate(rules):
        if matches(r, packet, lists, members):
            action = r['action']
            if action == 'require-group' and not set(packet.get('groups') or []) & set(r.get('groups') or []):
                action = 'login' if not packet.get('user') else 'deny'
            return {'action': action, 'index': i, 'rule': r, 'default': False}
    return {'action': 'deny', 'index': None, 'rule': None, 'default': True}


# ── the rules the network needs for itself, on sfnet ───────────────
def self_rules(network: dict, host: str, ssh_port: int = 22, controller_addresses=(), agent_port: int = 7843, locked_ports=()) -> list[dict]:
    """Generated for each member, ahead of every stored rule, and named as such: a stored deny cannot come before them.
    locked_ports: the ports a lockdown fences on this member (lockdown.py); on the network they are let in from the controller's own
    addresses and the operator devices' /32s only, never the whole range, so one member does not administer another by default."""
    members = _members(network)
    ctl = network.get('controller')
    ctl_addr = list(members.get(ctl, [])) if ctl else []
    ctl_addr += [a for a in controller_addresses or () if a not in ctl_addr]
    out = [{'self': 'established', 'name': 'Replies to connections this member opened', 'action': 'allow', 'match': {'ct': ['established', 'related']}}]
    if ctl_addr:
        out.append({'self': 'ssh', 'name': 'SSH from the controller: scans, deploys and the web console', 'action': 'allow',
                    'match': {'source': ctl_addr, 'protocol': 'tcp', 'ports': [str(int(ssh_port))]}})
    if ctl and ctl == host:
        rng = [r for r in (network.get('range'), network.get('range6')) if r]
        out.append({'self': 'agent', 'name': "The agent receiver's port, from every member", 'action': 'allow',
                    'match': {'source': rng, 'protocol': 'tcp', 'ports': [str(int(agent_port))]}})
    rng = [r for r in (network.get('range'), network.get('range6')) if r]
    if rng:
        out.append({'self': 'echo', 'name': f'Echo requests from inside the network, at most {ECHO_RATE} from each source: the path probe of each member', 'action': 'allow',
                    'match': {'source': rng, 'protocol': 'icmp', 'echo': True}})
    out.append({'self': 'icmp', 'name': 'ICMP errors, which path MTU discovery needs', 'action': 'allow', 'match': {'protocol': 'icmp', 'icmp_errors': True}})
    ops = operator_sources(network)
    if locked_ports and (ctl_addr or ops):
        out.append({'self': 'admin', 'name': 'Administration from operators: the locked ports, from the controller and the operator devices only', 'action': 'allow',
                    'match': {'source': [*ctl_addr, *ops], 'protocol': 'tcp', 'ports': [str(int(p)) for p in sorted({int(p) for p in locked_ports})]}})
    if ops:
        out.append({'self': 'operators', 'name': 'Administration from the operator devices: their own addresses, to the administration ports only', 'action': 'allow',
                    'match': {'source': ops, 'protocol': 'tcp', 'ports': operator_ports((ssh_port,))}})
    return out


def operator_sources(network: dict) -> list[str]:
    """The /32s of every operator device in use, both paths (sfnet.devices): never the slice, so an address not yet given is nobody's."""
    from . import sfnet
    return [f'{d[f"address_{side}"]}/32' for d in sfnet.devices(network) for side in ('a', 'b')]


def operator_ports(ssh_ports=()) -> list[str]:
    """The administration ports an operator device reaches: sfnet.OPERATOR_PORTS and the members' own SSH ports, in order."""
    from . import sfnet
    return [str(p) for p in sorted({*sfnet.OPERATOR_PORTS, *(int(p) for p in ssh_ports if p)})]


def rules_for(rules: list[dict], host: str) -> list[dict]:
    """The stored sfnet rules that are for this member, in their order."""
    return [r for r in rules if not (r.get('match') or {}).get('to') or host in r['match']['to']]


def sfnet_evaluate(network: dict, host: str, rules: list[dict], packet: dict, lists: dict | None = None, **self_kw) -> dict:
    """evaluate() as the member's sf0 runs it: its own rules first, then the stored ones for it, then deny. An ICMP error is the
    packet {'protocol': 'icmp', 'icmp_error': True}, an echo request {'protocol': 'icmp', 'echo': True, 'source': ...}."""
    own = self_rules(network, host, **self_kw)
    ordered = own + rules_for(rules, host)
    pk = {**packet, 'to': host}
    for i, r in enumerate(ordered):
        if r.get('match', {}).get('icmp_errors'):
            if pk.get('protocol') == 'icmp' and pk.get('icmp_error'):
                return {'action': 'allow', 'index': i, 'rule': r, 'default': False}
            continue
        if r.get('match', {}).get('echo') and not (pk.get('protocol') == 'icmp' and pk.get('echo')):
            continue
        if matches(r, pk, lists, _members(network)):
            return {'action': r['action'], 'index': i, 'rule': r, 'default': False}
    return {'action': 'deny', 'index': None, 'rule': None, 'default': True}


# ── nftables for one member's sf0 ───────────────────────────────────
def _set_name(name: str, fam: int) -> str:
    return f'l_{name}_v{fam}'


def _split(nets) -> tuple[list[str], list[str]]:
    v4 = [str(n) for n in ipaddress.collapse_addresses(n for n in nets if n.version == 4)]
    v6 = [str(n) for n in ipaddress.collapse_addresses(n for n in nets if n.version == 6)]
    strip = lambda xs, full: [x[:-len(full)] if x.endswith(full) else x for x in xs]       # noqa: E731
    return strip(v4, '/32'), strip(v6, '/128')


def _l4(m: dict) -> str:
    proto, ports = m.get('protocol'), m.get('ports') or []
    if proto == 'icmp':
        return 'meta l4proto { icmp, ipv6-icmp } '
    if proto in ('tcp', 'udp'):
        if ports:
            return f'{proto} dport {{ {", ".join(ports)} }} '
        return f'meta l4proto {proto} '
    return ''


def _when(m: dict) -> list[str]:
    """The day and hour matches, as one or two pieces of a rule: a window across midnight is two."""
    day = f'meta day {{ {", ".join(chr(34) + NFT_DAYS[d] + chr(34) for d in m["days"])} }} ' if m.get('days') else ''
    h = m.get('hours')
    if not h:
        return [day]
    lo, hi = h[:5], h[6:]
    if lo < hi:
        return [f'{day}meta hour "{lo}"-"{hi}" ']
    return [f'{day}meta hour "{lo}"-"23:59:59" ', f'{day}meta hour "00:00"-"{hi}" ']


def _sources(m: dict, lists: dict, members: dict) -> list[str] | None:
    """The source matches of a rule, one per family and per list: a packet matching any of them is a match. [''] for any source,
    and None when the rule can match nothing here (a member with no address, a list with no entry of either family)."""
    src = m.get('source') or []
    if not src or 'any' in src:
        return ['']
    nets, named = [], []
    for s in src:
        if s.startswith('@'):
            named.append(s[1:])
        elif s.startswith('member:'):
            nets += [ipaddress.ip_network(a) for a in members.get(s[7:], [])]
        else:
            nets += _address(s)
    out = []
    v4, v6 = _split(nets)
    if v4:
        out.append(f'ip saddr {{ {", ".join(v4)} }} ')
    if v6:
        out.append(f'ip6 saddr {{ {", ".join(v6)} }} ')
    for name in named:
        n4, n6 = _split([n for e in lists.get(name) or [] if not e.startswith(('country:', 'asn:')) for n in _address(e)])
        if n4:
            out.append(f'ip saddr @{_set_name(name, 4)} ')
        if n6:
            out.append(f'ip6 saddr @{_set_name(name, 6)} ')
    return out or None


def _lines(r: dict, comment: str, lists: dict, members: dict) -> list[str]:
    m = r.get('match') or {}
    verdict = 'accept' if r['action'] in ALLOWS else 'drop'
    if m.get('ct'):
        return [f'ct state {{ {", ".join(m["ct"])} }} counter accept comment "{comment}"']
    if m.get('echo'):
        v4, v6 = _split([n for a in m.get('source') or [] for n in _address(a)])
        out = []
        if v4:
            out.append(f'ip saddr {{ {", ".join(v4)} }} icmp type echo-request update @{ECHO_SETS[4]} {{ ip saddr limit rate {ECHO_RATE} }} counter accept comment "{comment}"')
        if v6:
            out.append(f'ip6 saddr {{ {", ".join(v6)} }} icmpv6 type echo-request update @{ECHO_SETS[6]} {{ ip6 saddr limit rate {ECHO_RATE} }} counter accept '
                       f'comment "{comment}"')
        return out
    if m.get('icmp_errors'):
        return [f'icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} counter accept comment "{comment}"',
                f'icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem }} counter accept comment "{comment}"']
    srcs = _sources(m, lists, members)
    if srcs is None:
        return [f'# {comment}: its source has no address here, so it matches nothing']
    out = []
    for s in srcs:
        for w in _when(m):
            out.append(f'{s}{_l4(m)}{w}counter {verdict} comment "{comment}"'.replace('  ', ' '))
    return out


def _operator_forward(network: dict, host: str, iface: str, ssh_ports=()) -> list[str]:
    """An access hub's forward rules for the operator devices homed to it: their /32s to the members' administration ports and the
    replies, with TCP's MSS clamped both ways; any other packet from or to the operator slice is dropped, and in a mesh, where a
    member forwards nothing else, so is every other packet between two peers. ssh_ports: (member address, its SSH port) pairs.
    Nothing for a member that is no access hub."""
    from . import sfnet
    mine = [a[:-3] for a in sfnet.homed(network, host)]
    cut = sfnet.operator_slice(network)
    if not mine or not cut:
        return []
    members = sorted({m['address'] for m in network['members'] if m.get('state') != 'revoked' and '(revoked' not in str(m.get('host')) and m.get('address')},
                     key=ipaddress.ip_address)
    # a member's own SSH port, when it is no shared administration port, is let through to that member alone: another member may
    # run a database on it
    own = sorted({(a, int(p)) for a, p in ssh_ports if a in members and p and int(p) not in sfnet.OPERATOR_PORTS},
                 key=lambda x: (ipaddress.ip_address(x[0]), x[1]))
    both = f'iifname "{iface}" oifname "{iface}"'
    out = ['# operator devices homed here reach the members\' administration ports, and nothing else (sfnetdevices.py)',
           f'{both} ip saddr {cut} tcp flags syn tcp option maxseg size set {sfnet.MSS} comment "sfnet-fwd-operator-mss"',
           f'{both} ip daddr {cut} tcp flags syn tcp option maxseg size set {sfnet.MSS} comment "sfnet-fwd-operator-mss"',
           f'{both} ip daddr {{ {", ".join(mine)} }} ct state established,related counter accept comment "sfnet-fwd-operator-reply"']
    if members:
        out.append(f'{both} ip saddr {{ {", ".join(mine)} }} ip daddr {{ {", ".join(members)} }} tcp dport {{ {", ".join(operator_ports())} }} '
                   'counter accept comment "sfnet-fwd-operator"')
    if own:
        out.append(f'{both} ip saddr {{ {", ".join(mine)} }} ip daddr . tcp dport {{ {", ".join(f"{a} . {p}" for a, p in own)} }} '
                   'counter accept comment "sfnet-fwd-operator"')
    # the management subnets a gateway carries (mgmtgw.py), on their administration ports: the hub routes them to that gateway
    for rec in sorted((r for r in sfnet.mgmt_subnets(network) if r['carried']), key=lambda r: ipaddress.ip_network(r['subnet'])):
        tcp, udp = gateway_ports(rec)
        for proto, ports in (('tcp', tcp), ('udp', udp)):
            if ports:
                out.append(f'{both} ip saddr {{ {", ".join(mine)} }} ip daddr {rec["subnet"]} {proto} dport {{ {", ".join(map(str, ports))} }} '
                           'counter accept comment "sfnet-fwd-operator"')
    out += [f'{both} ip saddr {cut} counter drop comment "sfnet-fwd-operator-drop"',
            f'{both} ip daddr {cut} counter drop comment "sfnet-fwd-operator-drop"']
    if network.get('topology') != 'hub':
        out.append(f'{both} counter drop comment "sfnet-fwd-mesh-drop"')
    return out


def gateway_ports(rec: dict) -> tuple[list[int], list[int]]:
    """(TCP ports, UDP ports) a management subnet's gateway forwards to: the record's own, else sfnet.GATEWAY_TCP and GATEWAY_UDP."""
    from . import sfnet
    tcp = sorted({int(p) for p in rec.get('tcp') or sfnet.GATEWAY_TCP})
    udp = sorted({int(p) for p in (rec.get('udp') if rec.get('udp') is not None else sfnet.GATEWAY_UDP)})
    return tcp, udp


def gateway_sources(network: dict, controller_addresses=()) -> list[str]:
    """Who a management gateway forwards for: the controller's own addresses on the network and the operator devices' /32s. Never
    the range: no other member reaches a management subnet."""
    members = _members(network)
    ctl = network.get('controller')
    out = [f'{a}/32' for a in (members.get(ctl, []) if ctl else []) if ':' not in a]
    out += [f'{a}/32' for a in controller_addresses or () if ':' not in str(a) and f'{a}/32' not in out]
    return out + [s for s in operator_sources(network) if s not in out]


def _gateway_forward(network: dict, host: str, iface: str, controller_addresses=()) -> list[str]:
    """A management gateway's forward rules (mgmtgw.py): from the controller and the operator devices, arriving on the interface, to
    each subnet it is a gateway of (active or standby), on that subnet's administration ports, and the replies; anything else between
    the interface and those subnets is dropped, both ways. Nothing for a member that is no gateway."""
    from . import sfnet
    recs = sfnet.gateway_records(network, host)
    if not recs:
        return []
    srcs = gateway_sources(network, controller_addresses)
    nets = sorted({r['subnet'] for r in recs}, key=lambda n: ipaddress.ip_network(n))
    into, back = f'iifname "{iface}" oifname != "{iface}"', f'iifname != "{iface}" oifname "{iface}"'
    out = ['# a management gateway: the controller and the operator devices reach these subnets\' administration ports, and nothing else (mgmtgw.py)',
           f'{back} ip saddr {{ {", ".join(nets)} }} ct state established,related counter accept comment "sfnet-fwd-gw-reply"']
    if srcs:
        for r in sorted(recs, key=lambda x: ipaddress.ip_network(x['subnet'])):
            tcp, udp = gateway_ports(r)
            if tcp:
                out.append(f'{into} ip saddr {{ {", ".join(srcs)} }} ip daddr {r["subnet"]} tcp dport {{ {", ".join(map(str, tcp))} }} counter accept '
                           'comment "sfnet-fwd-gw"')
            if udp:
                out.append(f'{into} ip saddr {{ {", ".join(srcs)} }} ip daddr {r["subnet"]} udp dport {{ {", ".join(map(str, udp))} }} counter accept '
                           'comment "sfnet-fwd-gw"')
    out += [f'{into} ip daddr {{ {", ".join(nets)} }} counter drop comment "sfnet-fwd-gw-drop"',
            f'{back} ip saddr {{ {", ".join(nets)} }} counter drop comment "sfnet-fwd-gw-drop"']
    return out


def _gateway_nat(network: dict, host: str, iface: str) -> list[str]:
    """The NAT chain of a management gateway: what it forwards from the interface into its subnets leaves with the gateway's own LAN
    address, so a device there answers the gateway, and its own access list (ros-service-from) names the gateways alone."""
    from . import sfnet
    nets = sorted({r['subnet'] for r in sfnet.gateway_records(network, host)}, key=lambda n: ipaddress.ip_network(n))
    if not nets:
        return []
    return ['  chain postrouting {', '    type nat hook postrouting priority srcnat; policy accept;',
            f'    iifname "{iface}" oifname != "{iface}" ip daddr {{ {", ".join(nets)} }} counter masquerade comment "sfnet-gw-masq"', '  }']


def operators_ruleset(network: dict, host: str, iface: str = 'sf0', ssh_port: int = 22, member_ports=(), controller_addresses=()) -> str:
    """The table an access hub with no storage network rules loaded gets from the operator device plan: the same forward chain, and
    an input chain that lets the devices' /32s in on the administration ports, drops the rest of the operator slice, and lets
    everything else in as before, so no default deny comes with it (OPEN_INPUT marks it, and loaded() reads it as no table). The
    storage network rules plan replaces it with the whole table."""
    if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,15}', iface or ''):
        raise AccessError(f'{iface!r} is not an interface name')
    from . import sfnet
    members = _members(network)
    if host not in members:
        raise AccessError(f'{host} is not a member of the storage network')
    cut = sfnet.operator_slice(network)
    body = [f'iifname != "{iface}" return']
    ops = operator_sources(network)
    if ops:
        body.append('# operator devices, to the administration ports')
        body += _lines({'action': 'allow', 'match': {'source': ops, 'protocol': 'tcp', 'ports': operator_ports((ssh_port,))}}, 'sfnet-self-operators', {}, members)
    if cut:
        body.append(f'ip saddr {cut} counter drop comment "sfnet-operator-in-drop"')
    body.append(f'counter accept comment "{OPEN_INPUT}"')
    head = [f'# Operator device rules for {host} on {iface}: written by the controller (accessrules.py, sfnetdevices.py). No default deny:',
            '# the storage network rules plan loads the whole table in its place.',
            f'table inet {TABLE} {{', '  chain input {', f'    type filter hook input priority {PRIORITY}; policy accept;']
    head += [f'    {line}' for line in body]
    head += ['  }', '  chain forward {', f'    type filter hook forward priority {PRIORITY}; policy accept;',
             f'    iifname "{iface}" oifname "{EDGE_IFACES}" counter drop comment "sfnet-fwd-to-edge"',
             f'    iifname "{EDGE_IFACES}" oifname "{iface}" counter drop comment "sfnet-fwd-from-edge"']
    head += [f'    {line}' for line in _operator_forward(network, host, iface, member_ports)]
    head += [f'    {line}' for line in _gateway_forward(network, host, iface, controller_addresses)]
    head += ['  }', *_gateway_nat(network, host, iface), '}']
    return '\n'.join(head) + '\n'


def sfnet_ruleset(network: dict, host: str, rules: list[dict], lists: dict, iface: str = 'sf0', ssh_port: int = 22,
                  controller_addresses=(), agent_port: int = 7843, member_ports=(), locked_ports=()) -> str:
    """The table for one member, whole, as storageforge-fwrules loads it: first what the network needs for itself, then a counter per
    member it can hear from, then the stored rules for this member in order, then a rate-limited log and the drop. Each rule is counted
    under its comment: sfnet-self-<what>, sfnet-rule-<key>, sfnet-from-<member>, sfnet-default-deny. A forward chain beside it drops
    whatever would cross between the interface and SF Edge's (sfnet-fwd-to-edge, sfnet-fwd-from-edge), and on an access hub of operator
    devices lets their /32s through to the members' administration ports and nothing else (_operator_forward; member_ports: each
    member's (address, SSH port), beside sfnet.OPERATOR_PORTS)."""
    if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,15}', iface or ''):
        raise AccessError(f'{iface!r} is not an interface name')
    members = _members(network)
    if host not in members:
        raise AccessError(f'{host} is not a member of the storage network')
    mine = rules_for(rules, host)
    used = sorted({s[1:] for r in mine for s in (r.get('match') or {}).get('source') or [] if s.startswith('@')})
    for name in used:
        if name not in lists:
            raise AccessError(f'a rule names list {name}, and there is no such list')
    head = [f'# Storage network rules for {host} on {iface}: written by the controller (accessrules.py). Change them on the storage',
            '# network page, and load them with a plan: a change made here is undone by the next one.',
            f'table inet {TABLE} {{']
    for name in used:
        n4, n6 = _split([n for e in lists[name] if not e.startswith(('country:', 'asn:')) for n in _address(e)])
        for fam, els in ((4, n4), (6, n6)):
            head.append(f'  set {_set_name(name, fam)} {{')
            head.append(f'    type ipv{fam}_addr; flags interval; auto-merge;')
            if els:
                head.append(f'    elements = {{ {", ".join(els)} }}')
            head.append('  }')
    for fam, name in ECHO_SETS.items():          # the echo rule's buckets, one per source; one not heard from for a minute goes
        head.append(f'  set {name} {{ type ipv{fam}_addr; size 65535; flags dynamic,timeout; timeout 1m; }}')
    body = [f'iifname != "{iface}" return']
    for other, addrs in sorted(members.items()):
        if other == host:
            continue
        if not SAFE_NAME.fullmatch(other):
            continue                                    # a name nft's comment could not carry as it is: the member is still under its rules
        for a in addrs:
            fam = 'ip6' if ':' in a else 'ip'
            body.append(f'{fam} saddr {a} counter comment "sfnet-from-{other}"')
    body.append('ct state invalid counter drop comment "sfnet-self-invalid"')
    for r in self_rules(network, host, ssh_port, controller_addresses, agent_port, locked_ports):
        body.append(f'# the network needs this itself: {r["name"]}')
        body += _lines(r, f'sfnet-self-{r["self"]}', lists, members)
    for i, r in enumerate(mine, 1):
        body.append(f'# rule {i}: {r["action"]}' + (f' ({r["comment"]})' if r.get('comment') else ''))
        body += _lines(r, f'sfnet-rule-{rule_key(r)}', lists, members)
    body.append(f'limit rate {LOG_RATE} burst 20 packets log prefix "{LOG_PREFIX}" level warn comment "sfnet-drop-log"')
    body.append('counter drop comment "sfnet-default-deny"')
    head.append('  chain input {')
    head.append(f'    type filter hook input priority {PRIORITY}; policy accept;')
    head += [f'    {line}' for line in body]
    head.append('  }')
    # a member that also runs an SF Edge connector keeps the two networks apart: nothing crosses between sf0 and sfe-*, either way
    head.append('  chain forward {')
    head.append(f'    type filter hook forward priority {PRIORITY}; policy accept;')
    head.append(f'    iifname "{iface}" oifname "{EDGE_IFACES}" counter drop comment "sfnet-fwd-to-edge"')
    head.append(f'    iifname "{EDGE_IFACES}" oifname "{iface}" counter drop comment "sfnet-fwd-from-edge"')
    head += [f'    {line}' for line in _operator_forward(network, host, iface, member_ports)]
    head += [f'    {line}' for line in _gateway_forward(network, host, iface, controller_addresses)]
    head.append('  }')
    head += _gateway_nat(network, host, iface)
    head.append('}')
    return '\n'.join(head) + '\n'


# ── what the readings say back ──────────────────────────────────────
DROP = re.compile(re.escape(LOG_PREFIX.strip()) + r' (?P<rest>.*)$')
KV = re.compile(r'\b(IN|OUT|SRC|DST|PROTO|SPT|DPT|LEN)=(\S*)')


def parse_drop(message: str) -> dict | None:
    """A kernel log line of the drop log, as nftables' log writes it: 'sf-sfnet-drop IN=sf0 OUT= SRC=10.203.0.5 DST=10.203.0.2 LEN=60
    ... PROTO=TCP SPT=40000 DPT=3306 ...'. None for any other line."""
    m = DROP.search(str(message or ''))
    if not m:
        return None
    kv = dict(KV.findall(m['rest']))
    if not kv.get('SRC'):
        return None
    port = kv.get('DPT')
    return {'iface': kv.get('IN') or None, 'source': kv['SRC'], 'dest': kv.get('DST'), 'protocol': (kv.get('PROTO') or '').lower() or None,
            'port': int(port) if port and port.isdigit() and int(port) < 65536 else None}


def counters_of(reading: dict | None) -> dict:
    """{comment: {'packets', 'bytes'}} of the sfnet table in an infra reading (inframeasure.py reads every nft table as JSON, and
    firewall.py keeps each rule's anonymous counter). The lines of a rule written as several add up."""
    out: dict = {}
    for r in ((reading or {}).get('firewall') or {}).get('rules') or []:
        if r.get('table') not in OURS or not str(r.get('comment') or '').startswith('sfnet-'):
            continue
        c = out.setdefault(r['comment'], {'packets': 0, 'bytes': 0})
        c['packets'] += int(r.get('packets') or 0)
        c['bytes'] += int(r.get('bytes') or 0)
    return out


def loaded(reading: dict | None) -> bool | None:
    """Whether the reading shows the table, with its default deny, on the host: None when there is no reading, or its firewall
    could not be read. An access hub's table without the default deny (operators_ruleset) is no table here."""
    fw = (reading or {}).get('firewall')
    if not fw or not fw.get('readable'):
        return None
    if any(r.get('table') in OURS and r.get('comment') == OPEN_INPUT for r in fw.get('rules') or []):
        return False
    return any(c.get('table') in OURS for c in fw.get('chains') or []) or any(r.get('table') in OURS for r in fw.get('rules') or [])


# ── findings ────────────────────────────────────────────────────────
def findings(scope: str, rules: list[dict], lists: dict, hits: dict | None = None, now: float | None = None) -> list[dict]:
    """What wants a look, per rule: {'level', 'rule' (1-based or None), 'code', 'text'}.
    hits: {rule_key: {'first_seen', 'last_hit'}} from the counters, for rules that matched nothing for 30 days."""
    out = []
    now = now if now is not None else time.time()
    open_ = None
    for i, r in enumerate(rules, 1):
        m = r.get('match') or {}
        if open_ is not None:
            out.append({'level': 'warn', 'rule': i, 'code': 'shadowed', 'text': f'rule {i} comes after rule {open_}, which matches everything: it never decides anything'})
        if r['action'] in ALLOWS and 'any' in (m.get('source') or []) and not (m.get('device') or m.get('user')):
            what = 'every member of the storage network' if scope == 'sfnet' else 'everyone on the internet'
            out.append({'level': 'warn', 'rule': i, 'code': 'public', 'text': f'rule {i} is public to everyone: it allows {what}'})
        if r['action'] == 'allow-no-login' and not (m.get('path_exact') and not m.get('path') and not m.get('path_regex')):
            out.append({'level': 'warn', 'rule': i, 'code': 'no-login-wide',
                        'text': f'rule {i} lets requests past the login on more than one path: give it one exact path, as /health'})
        for s in m.get('source') or []:
            if s.startswith('@') and not lists.get(s[1:]):
                out.append({'level': 'warn', 'rule': i, 'code': 'empty-list', 'text': f'rule {i} names list {s[1:]}, which is empty: it matches nobody by it'})
        if open_ is None and set(m) <= {'source'} and (not m.get('source') or 'any' in m['source']):
            open_ = i
        if hits is not None:
            h = hits.get(rule_key(r))
            cutoff = now - UNMATCHED_DAYS * 86400
            if h and h.get('first_seen') and h['first_seen'] <= cutoff and (not h.get('last_hit') or h['last_hit'] < cutoff):
                out.append({'level': 'note', 'rule': i, 'code': 'unmatched',
                            'text': f'rule {i} has matched nothing for {UNMATCHED_DAYS} days: take it out if nothing needs it'})
    return out


# ── the tables ──────────────────────────────────────────────────────
def lists_of(conn) -> dict:
    """{name: {'name', 'entries', 'comment', 'updated_at', 'updated_by'}}"""
    out = {}
    for name, entries, comment, at, by in conn.all('SELECT name, entries_json, comment, updated_at, updated_by FROM access_lists ORDER BY name'):
        out[name] = {'name': name, 'entries': json.loads(entries or '[]'), 'comment': comment or '', 'updated_at': at, 'updated_by': by}
    return out


def entries_of(conn) -> dict:
    return {k: v['entries'] for k, v in lists_of(conn).items()}


def rules_of(conn, scope: str) -> list[dict]:
    out = []
    for pos, match, action, groups, comment in conn.all('SELECT position, match_json, action, groups_json, comment FROM access_rules WHERE scope = :s ORDER BY position',
                                                         {'s': scope}):
        r = {'action': action, 'match': json.loads(match or '{}')}
        g = json.loads(groups or '[]')
        if g:
            r['groups'] = g
        if comment:
            r['comment'] = comment
        out.append(r)
    return out


def scopes_of(conn) -> list[str]:
    return [r[0] for r in conn.all('SELECT DISTINCT scope FROM access_rules ORDER BY scope')]


def _check_scope(scope: str):
    if not isinstance(scope, str) or not SCOPE.fullmatch(scope):
        raise AccessError('a scope is sfnet, or edge:<resource>')


def save_list(conn, name: str, entries, comment: str, actor: str) -> dict:
    rec = validate_list(name, entries, comment)
    now = int(time.time())
    with conn.tx():
        conn.execute('DELETE FROM access_lists WHERE name = :n', {'n': name})
        conn.execute('INSERT INTO access_lists (name, entries_json, comment, updated_at, updated_by) VALUES (:n, :e, :c, :t, :b)',
                     {'n': name, 'e': json.dumps(rec['entries']), 'c': rec['comment'], 't': now, 'b': actor[:60]})
    return {**rec, 'updated_at': now, 'updated_by': actor[:60]}


def used_by(conn, name: str) -> list[str]:
    """The scopes with a rule that names this list."""
    return sorted({scope for scope, match in conn.all('SELECT scope, match_json FROM access_rules')
                   if f'@{name}' in (json.loads(match or '{}').get('source') or [])})


def delete_list(conn, name: str) -> bool:
    users = used_by(conn, name)
    if users:
        raise AccessError(f'list {name} is named by the rules of {", ".join(users)}: take it out of them first')
    return bool(conn.execute('DELETE FROM access_lists WHERE name = :n', {'n': name}).rowcount)


def save_rules(conn, scope: str, rules, actor: str, protocol: str | None = None) -> list[dict]:
    """The scope's rules replaced whole, in the order given, after every one is valid. Nothing reaches a host: a plan does that."""
    _check_scope(scope)
    clean = validate_rules(rules, kind_of(scope, protocol), entries_of(conn))
    now = int(time.time())
    with conn.tx():
        conn.execute('DELETE FROM access_rules WHERE scope = :s', {'s': scope})
        for i, r in enumerate(clean, 1):
            conn.execute("""INSERT INTO access_rules (scope, position, match_json, action, groups_json, comment, updated_at, updated_by)
                            VALUES (:s, :p, :m, :a, :g, :c, :t, :b)""",
                         {'s': scope, 'p': i, 'm': json.dumps(r['match'], sort_keys=True), 'a': r['action'], 'g': json.dumps(r.get('groups') or []),
                          'c': r.get('comment') or '', 't': now, 'b': actor[:60]})
    return clean


def record_counters(conn, scope: str, host: str, counters: dict, now: int | None = None) -> int:
    """Keep each counter's last value, when it was first seen, and when it last went up. A table loaded again starts its counters at
    0, so a value below the last one is a fresh start, and a hit when it is above 0."""
    now = int(now if now is not None else time.time())
    have = {k: (p, first, last) for k, p, first, last in conn.all('SELECT rule_key, packets, first_seen, last_hit FROM access_counters WHERE scope = :s AND host = :h',
                                                                    {'s': scope, 'h': host})}
    n = 0
    with conn.tx():
        for comment, c in counters.items():
            key = comment.removeprefix('sfnet-rule-') if comment.startswith('sfnet-rule-') else comment.removeprefix('sfnet-')
            p, b = int(c.get('packets') or 0), int(c.get('bytes') or 0)
            old = have.get(key)
            hit = p > 0 and (old is None or p != old[0])
            if old is None:
                conn.execute("""INSERT INTO access_counters (scope, host, rule_key, packets, bytes, first_seen, last_hit, read_at)
                                VALUES (:s, :h, :k, :p, :b, :t, :l, :t)""", {'s': scope, 'h': host, 'k': key, 'p': p, 'b': b, 't': now, 'l': now if hit else None})
            else:
                conn.execute("""UPDATE access_counters SET packets = :p, bytes = :b, read_at = :t, last_hit = :l
                                WHERE scope = :s AND host = :h AND rule_key = :k""",
                             {'s': scope, 'h': host, 'k': key, 'p': p, 'b': b, 't': now, 'l': now if hit else old[2]})
            n += 1
    return n


def ingest(conn, host: str, reading: dict | None, now: int | None = None) -> int:
    """After an infra reading of a host (inframeasure.py): the sfnet table's counters, if it is loaded there."""
    c = counters_of(reading)
    return record_counters(conn, 'sfnet', host, c, now) if c else 0


def hits(conn, scope: str) -> dict:
    """{rule_key: {'first_seen', 'last_hit', 'packets', 'bytes'}} over every host: the earliest first sighting and the latest hit."""
    out: dict = {}
    for key, first, last, p, b in conn.all('SELECT rule_key, first_seen, last_hit, packets, bytes FROM access_counters WHERE scope = :s', {'s': scope}):
        h = out.setdefault(key, {'first_seen': first, 'last_hit': last, 'packets': 0, 'bytes': 0})
        h['first_seen'] = min(h['first_seen'] or first, first)
        h['last_hit'] = max(h['last_hit'] or 0, last or 0) or None
        h['packets'] += p or 0
        h['bytes'] += b or 0
    return out


def drops(conn, since: float, limit: int = 2000) -> list[dict]:
    """The drop log lines the scans and the agent's log plugin brought in (hostlogs.py), newest first: host, when, from, to, port."""
    rows = conn.all("""SELECT host, at_us, message FROM host_log_lines WHERE at_us >= :since AND message LIKE :like
                       ORDER BY at_us DESC LIMIT :n""", {'since': int(since * 1e6), 'like': f'%{LOG_PREFIX.strip()}%', 'n': limit})
    out = []
    for host, at_us, msg in rows:
        d = parse_drop(msg)
        if d:
            out.append({'host': host, 'at': at_us / 1e6, **d})
    return out


def _who(members: dict) -> dict:
    return {str(ipaddress.ip_address(a)): h for h, addrs in members.items() for a in addrs}


def traffic(conn, now: float | None = None, days: int = 7) -> dict:
    """The Traffic tab: per member and rule, what was let in and from whom; what was dropped and from where; rules unmatched for 30
    days. Counters are since each table was last loaded; the drop log is sampled (LOG_RATE per member)."""
    from . import sfnetwork
    now = now if now is not None else time.time()
    network = sfnetwork.load(conn) or {}
    members = _members(network)
    who = _who(members)
    rules = rules_of(conn, 'sfnet')
    by_key = {rule_key(r): (i, r) for i, r in enumerate(rules, 1)}
    flows, talk = [], []
    for host, key, p, b, first, last, read in conn.all("""SELECT host, rule_key, packets, bytes, first_seen, last_hit, read_at FROM access_counters
                                                          WHERE scope = 'sfnet' ORDER BY host, rule_key"""):
        if key.startswith('from-'):
            talk.append({'from': key[5:], 'to': host, 'packets': p, 'bytes': b, 'last_hit': last, 'read_at': read})
            continue
        row = {'host': host, 'key': key, 'packets': p, 'bytes': b, 'first_seen': first, 'last_hit': last, 'read_at': read}
        if key in by_key:
            i, r = by_key[key]
            m = r['match']
            row.update(rule=i, action=r['action'], source=m.get('source') or ['any'], protocol=m.get('protocol') or 'any', ports=m.get('ports') or [],
                       comment=r.get('comment') or '')
        elif key.startswith('self-'):
            row.update(rule=None, action='allow' if key != 'self-invalid' else 'deny', self=key[5:])
        elif key == 'default-deny':
            row.update(rule=None, action='deny', default=True)
        elif key in FWD_KEYS:                           # the forward chain: what would have crossed between the network and SF Edge
            row.update(rule=None, action='deny', edge=FWD_KEYS[key])
        elif key in OPERATOR_FWD:                       # an access hub forwarding for operator devices, or dropping what they may not reach
            row.update(rule=None, action=OPERATOR_FWD[key][0], operator=OPERATOR_FWD[key][1])
        elif key in GATEWAY_FWD:                        # a management gateway forwarding into its subnets, or dropping what may not go there
            row.update(rule=None, action=GATEWAY_FWD[key][0], gateway=GATEWAY_FWD[key][1])
        elif key == 'gw-masq':
            continue
        elif key == 'operator-in-drop':                 # an access hub with no default deny, dropping the operator slice's other ports
            row.update(rule=None, action='deny', operator='other')
        elif key in ('drop-log', OPEN_INPUT[6:]):
            continue
        else:
            row.update(rule=None, gone=True)            # a rule since changed or taken out: its counter is history
        flows.append(row)
    dropped: dict = {}
    for d in drops(conn, now - days * 86400):
        k = (d['source'], d['host'], d['protocol'], d['port'])
        e = dropped.setdefault(k, {'source': d['source'], 'source_member': who.get(d['source']), 'host': d['host'], 'protocol': d['protocol'],
                                   'port': d['port'], 'count': 0, 'last': d['at']})
        e['count'] += 1
        e['last'] = max(e['last'], d['at'])
    h = hits(conn, 'sfnet')
    unmatched = [f for f in findings('sfnet', rules, entries_of(conn), h, now) if f['code'] == 'unmatched']
    return {'members': sorted(members), 'talk': talk, 'flows': flows,
            'dropped': sorted(dropped.values(), key=lambda e: (-e['count'], e['source'])), 'unmatched': unmatched, 'days': days,
            'log_rate': LOG_RATE, 'now': now}


def at_time(when: dt.datetime) -> dict:
    """The day and time keys of a packet, from a datetime: {'day': 'mon', 'time': 'HH:MM:SS'}."""
    return {'day': DAYS[when.weekday()], 'time': when.strftime('%H:%M:%S')}


# ── a member's table, and the plan that loads it ────────────────────
ROLLBACK_MAX = 9999                  # minutes: the most the host script takes (four digits), as the other firewall steps


def member_ruleset(conn, host: str, scope: str = '', lock_ports=None) -> tuple[str, int]:
    """(the nft table for this member, how many stored rules are in it), from the network, the rules and the lists as they are now.
    scope 'operators': the access hub's table without the default deny (operators_ruleset), and no stored rule in it. lock_ports:
    the ports a lockdown plan is about to fence (its sfnet-rules step's lockports), which the admin rule lets in from the controller
    and the operator devices before the host has confirmed the lockdown; each must be one the lockdown fences on this host. Without
    them, the admin rule is there once the host has confirmed observe (lockdown.confirmed)."""
    from . import agenttunnel, sfnet, sfnetwork
    network = sfnetwork.load(conn)
    if not network:
        raise AccessError('there is no storage network yet')
    rules, lists = rules_of(conn, 'sfnet'), entries_of(conn)
    validate_rules(rules, 'sfnet', lists)            # a list changed since the rules were saved: refused here, not loaded half-right
    port = conn.scalar('SELECT ssh_port FROM hosts WHERE hostname = :h', {'h': host}) or 22
    extra = []
    if not network.get('controller'):
        # the controller is no member: whatever reaches this member on its sfnet interface from the controller has an address in the range
        from . import security
        ranges = [ipaddress.ip_network(r) for r in (network.get('range'), network.get('range6')) if r]
        extra = [a for a in security.controller_ips(conn, host) if any(_in_any(ipaddress.ip_address(a), [n]) for n in ranges)]
    ports = []
    if sfnet.homed(network, host):                   # an access hub forwards to each member's own SSH port too, on that member
        at = {m['host']: m.get('address') for m in network['members']}
        names = set(_members(network))
        ports = [(at[h], p) for h, p in conn.all('SELECT hostname, ssh_port FROM hosts WHERE ssh_port IS NOT NULL') if h in names and at.get(h)]
    if scope == 'operators':
        return operators_ruleset(network, host, sfnet.iface_of(network), int(port), ports, extra), 0
    from . import lockdown
    row = lockdown.get(conn, host)
    if lock_ports:
        try:
            locked = lockdown._ports(lock_ports)
        except lockdown.LockdownError as exc:
            raise AccessError(f'lockports: {exc}') from None
        fenced = lockdown.ports_of(conn, host, row=row)
        if any(p not in fenced for p in locked):
            raise AccessError(f'lockports names ports the lockdown does not fence on {host}: {", ".join(str(p) for p in locked if p not in fenced)}')
    else:
        locked = lockdown.ports_of(conn, host, row=row) if row and row['mode'] != 'absent' else []
    text = sfnet_ruleset(network, host, rules, lists, sfnet.iface_of(network), int(port), extra, agenttunnel.DEFAULT_PORT, ports, locked)
    return text, len(rules_for(rules, host))


def plan_hosts(conn) -> list[str]:
    """The members a plan writes rules to: every member that is a scanned host, not the controller's link, not removed."""
    from . import sfcontroller, sfnetwork
    network = sfnetwork.load(conn) or {}
    known = {r[0] for r in conn.all('SELECT hostname FROM hosts')}
    return sorted(h for h in _members(network) if h != sfcontroller.NAME and h in known)


def plan(conn, actor: str, rollback, state: str = 'present') -> dict:
    """Save a change plan with one sfnet-rules step per member, each with this rollback timer: {'plan_id', 'tasks', 'name'}."""
    from . import changes
    from .when import now_text
    try:
        minutes = int(str(rollback or '').strip())
    except ValueError:
        minutes = 0
    if not 0 < minutes <= ROLLBACK_MAX:
        raise AccessError(f'a change to the storage network rules needs a rollback timer: 1 to {ROLLBACK_MAX} minutes')
    if state not in ('present', 'absent'):
        raise AccessError('state is present or absent')
    hosts = plan_hosts(conn)
    if not hosts:
        raise AccessError('no member of the storage network is a scanned host yet')
    if state == 'present':
        for h in hosts:
            member_ruleset(conn, h)              # every member's table builds before a plan names any
    tasks = [{'type': 'sfnet-rules', 'host': h, 'params': {'state': state, 'rollback': str(minutes)}} for h in hosts]
    name = f'Storage network rules {now_text(seconds=True)}'
    return {'plan_id': changes.save_plan(conn, {'name': name, 'tasks': tasks}, actor), 'tasks': len(tasks), 'name': name}
