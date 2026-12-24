"""The exit's configuration, compiled from resources and their access rules into stock nginx, ModSecurity, nftables and Authelia
configuration (the SF Edge design, "Access rules (deny by default)" and "The exit"). Pure functions: no database, no files. The
controller compiles (edgeexits.py) and signs the result into the exit's bundle; the exit fills in where things are on its own disk
(render) and checks it with nft -c and nginx -t before it is swapped in (exit.py).

**Rules into nginx.** Each rule of a resource becomes one flag, "1" when every condition of the rule holds. Each condition is a geo or
map block of its own (a source address, a country or ASN from GeoIP2, a path, a method, a Host, a day, a time of day), and a rule
with several is a map over the concatenated condition flags that is "1" only for all of them. A final map over every rule's flag, in
rule order, picks the first rule that matched with regular expressions tried in the order they are written (^1, ^01, ^001, ...), and
its `default` is deny: no rule matching is a refusal. Its value is the verdict:

    allow   on to the WAF, then the targets
    login   the rule needs a sign-in (a require-group, a users or groups match, or any allow on a resource whose login is authelia).
            nginx asks the exit's Authelia (auth_request): not signed in is a redirect to the portal, signed in but not one of the
            rule's users or groups is a 403, and only Authelia's yes goes on to the WAF and the targets. On an exit with no
            sign-in portal set (login-set), a login verdict is refused like deny
    deny    403, with a plain page that names nothing
    close   444: nginx closes the connection without an answer (a deny with close: true)

There is no built-in rule that allows everyone: an allow with source any has to be written, and findings() marks it public to
everyone. A resource with no allow rule serves nobody.

**What nginx cannot see, and how it fails.** A country or ASN is "" when the exit has no GeoIP database yet or the address is in
none: a deny that names a country or ASN then matches (fail closed), an allow does not. CrowdSec's bans are dropped by nftables
before nginx sees the request, so `crowdsec: banned` never matches in nginx and `not-banned` always does. Users and groups are
Authelia's to check: in nginx such a rule's verdict is login. Days come from $sfe_day, which the exit writes for the next year and
the year past (clock_conf), and hours from $time_iso8601, both in the exit's time zone.

**Addresses and CrowdSec into nftables.** The exit's table (nft_ruleset) holds CrowdSec's decisions (two sets the exit's bouncer
fills, with timeouts) and drops those addresses before nginx; and when every allow rule of every resource on the exit names its
addresses (no any, no country or ASN), the union of them as two more sets: on 443 and the stream ports, an address in none of them
is dropped there, since no rule could ever let it through. Port 80 stays open to all: certificates are proved over it (HTTP-01),
and everything else on it is a redirect to https or a closed connection.

**Users and groups into Authelia** (authelia_access_control). nginx alone picks the rule. Authelia reads a request's path in its own
way (with the query string, its dots resolved, past a #) and sees no country, network list or time of day: matching the rule a
second time there could pick another one, for other people. So nginx tells it who the rule it picked asks for: ${stem}_ask is a key
made from those users and groups (_ask_key), put at the very end of the URL Authelia is asked about, where nothing the visitor sends
can follow it. Authelia's rules are one per domain and key, two_factor for those people; default_policy is deny, so a request with
no key, or one of another set of rules, lets nobody in. The key is taken out of the address the portal sends the visitor back to.

**The sign-in (phase 6).** An exit with a portal (login_conf) serves Authelia's portal on that domain, with its own WAF, rate limit
and access (the sources of the exit's sign-in rules), and proxies it to the exit's own Authelia on 127.0.0.1 over TLS. A resource
with a login rule asks it through an internal location (/.sfe-auth) on each request whose verdict is login; one whose verdict is
allow skips it there. What a visitor sends as Remote-User, Remote-Groups, Remote-Name or Remote-Email never reaches a target:
those headers are always set by the exit, empty unless the resource asked for the signed-in identity (forward_identity), and then
from Authelia's answer only.

**Remote devices (phase 6a).** A rule's device and user matches are this exit's devices' addresses on its client network (the
controller passes them in res['clients']), as a geo block on $remote_addr: WireGuard ties each address to one device's key. A
resource whose audience is private or both is also served on the exit's client address only, at <name>.edge.internal (443 with a
self-signed certificate the exit makes, and 80, both inside the device's tunnel), behind the same rules and WAF, and a guard that
refuses any address outside the client network. A private TCP or UDP resource listens on its port with the guard, and the firewall
opens that port on the client interface only. The sign-in's cookie is not for edge.internal, so a rule that needs a sign-in refuses
there (403): devices are told apart by device and user instead.

**Several exits.** Every exit a resource lists gets the same files for it. The exits peer with each other on the edge network, and
three things go between them there, nothing else: certificate checks (an exit that is asked for an HTTP-01 token it does not hold
asks the other exits for it, on PEER_ACME_PORT of their edge addresses: acme_conf, peer_acme_conf), the probes the controller judges
their health by (exithealth.py), and the private resources of remote devices on an exit that does not serve them: the exit that
terminates the device applies the resource's rules and WAF, and passes what they let through, as bytes, to an exit that serves it,
on the resource's relay port of that exit's edge address (relay_conf), which hands it to the resource's own targets. A relay port
lets in only the exits that pass the resource on (a geo on the address, and the firewall), and never decides anything itself.

Every value that reaches a configuration file is checked by accessrules.validate before it is stored, and quoted again here.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import html
import ipaddress
import itertools
import json
import re

from storageforge_index import accessrules

from . import drops, edgepath

TABLE = 'storageforge_edge_exit'
CRS = '/etc/nginx/owasp-modsecurity-crs'
MODSEC_RECOMMENDED = '/etc/modsecurity/modsecurity.conf-recommended'
GROUPS = 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768/X25519:secp384r1:secp256r1'   # hybrid first, as docker/edge/nginx.conf
BALANCES = ('round_robin', 'least_conn', 'ip_hash')
DEFAULT_RATE = '20r/s'
RATE = re.compile(r'([1-9][0-9]{0,4})r/(s|m)')
LOG_RATE = '10/minute burst 20 packets'
MAX_FAILS, FAIL_TIMEOUT = 3, '30s'
SIGNIN = '127.0.0.1:9091'          # the exit's Authelia: loopback only, TLS
ADMIN, ADMIN_PORT = 'edge-admin', 8443   # the controller's own page on the client address (edgedevices.ADMIN, ADMIN_PORT)
SIGNIN_RATE = '10r/s'             # the portal's sign-in endpoints (SIGNIN_PATHS): a password or a second factor
PORTAL_RATE = '20r/s'             # the portal's page and the API it reads its state with
PORTAL_ASSET_RATE = '100r/s'      # the portal's own files: a page load fetches dozens at once (burst twice this)
# where Authelia's portal is sent a password or a second factor, or starts a password reset: the only paths sfp_signin limits
SIGNIN_PATHS = '"^/api/(firstfactor|secondfactor|reset-password)(/|$)"'
# Authelia's portal files (4.39): its scripts and styles under /static/, its translations, and the few files at the top
PORTAL_ASSETS = '"^/(static/|locales/|favicon\\.ico$|logo\\.png$|manifest\\.json$|robots\\.txt$)"'
IDENTITY = ('Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email')
ASK = 'sfe-rule'                  # the last thing in the URL Authelia is asked about: who the rule nginx picked asks for (_ask_key)
HTTP_PROTOCOLS = ('http', 'https')
CODES = {400: 'Bad request', 403: 'Access denied', 404: 'Not found', 405: 'Not allowed', 408: 'Too slow', 413: 'Too large',
         414: 'Too long', 429: 'Too many requests', 500: 'Something went wrong', 502: 'Not reachable', 503: 'Not available',
         504: 'Not reachable in time'}
VERDICTS = ('allow', 'login', 'pin', 'deny', 'close')
AUDIENCES = ('public', 'private', 'both')
PRIVATE_SUFFIX = 'edge.internal'
PEER_ACME_PORT = 8480               # an exit's HTTP-01 tokens, for the other exits, on its edge network address only
RELAY_PORTS = (39000, 39999)        # a resource's relay port, on the exits that serve it: for the exits of remote devices that do not
AUDIT_PORT = 9471                   # the exit's ModSecurity audit sink (exit.AUDIT_PORT): 127.0.0.1 only
DNS_DOH_LOCAL = 9472                # the exit's DNS over HTTPS behind nginx: 127.0.0.1 only
DNS_DOT_LOCAL = 9473                # its DNS over TLS behind nginx's stream (PROXY protocol, then TLS): 127.0.0.1 only
PIN_AUTH_LOCAL = 9474               # the exit's PIN/password auth service (exitpin.py): 127.0.0.1 only
WAF_READY_PORT = 9475               # the exit's own ModSecurity probe for `ready` (waf_ready_conf): 127.0.0.1 only
# no TCP or UDP resource listens on these, or in RELAY_PORTS: a resource's listener takes the port's wildcard
RESERVED_PORTS = (PEER_ACME_PORT, AUDIT_PORT, DNS_DOH_LOCAL, DNS_DOT_LOCAL, PIN_AUTH_LOCAL, WAF_READY_PORT)


class CompileError(ValueError):
    """A resource that cannot be compiled as it is, said plainly."""


# ── quoting ──────────────────────────────────────────────────────────
def q(text: str) -> str:
    """A double-quoted nginx word: backslashes and quotes escaped (nginx turns \\\\ back into \\ and \\" into ")."""
    s = str(text)
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in s):
        raise CompileError(f'{s[:40]!r} holds a control character')
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'


def var(resource: str) -> str:
    """The nginx variable stem of a resource: its name with - as _ (a name has only a-z, 0-9 and -)."""
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', resource or ''):
        raise CompileError(f'{resource!r} is not a resource name')
    return 'sfe_' + resource.replace('-', '_')


def _domain(domain: str) -> str:
    if not re.fullmatch(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]', domain or ''):
        raise CompileError(f'{domain!r} is not a domain')
    return domain


def rate(text) -> tuple[str, int]:
    """(nginx rate, burst) from '20r/s' or '600r/m'; the burst is twice the rate."""
    m = RATE.fullmatch(str(text or DEFAULT_RATE))
    if not m:
        raise CompileError('a rate limit is N r/s or N r/m, as 20r/s')
    return m[0], int(m[1]) * 2


# ── hours and days ───────────────────────────────────────────────────
def hours_regex(hours: str) -> str:
    """A regular expression on $time_iso8601 (…THH:MM:SS…) that holds inside HH:MM-HH:MM as accessrules.in_window has it: from the
    first minute to the last, the last at its :00 second only; across midnight when it ends before it starts."""
    if not accessrules.HOURS.fullmatch(hours or '') or hours[:5] == hours[6:]:
        raise CompileError(f'{hours!r} is not HH:MM-HH:MM')
    lo = int(hours[:2]) * 60 + int(hours[3:5])
    hi = int(hours[6:8]) * 60 + int(hours[9:11])
    minutes, m = [], lo
    while m != hi:
        minutes.append(m)
        m = (m + 1) % 1440
    by_hour: dict[int, list[int]] = {}
    for m in minutes:
        by_hour.setdefault(m // 60, []).append(m % 60)
    alts = []
    for h in sorted(by_hour):
        mins = by_hour[h]
        if len(mins) == 60:
            alts.append(f'{h:02d}:')
        else:
            alts.append(f'{h:02d}:(?:{"|".join(f"{x:02d}" for x in mins)})')
    alts.append(f'{hi // 60:02d}:{hi % 60:02d}:00')
    return 'T(?:' + '|'.join(alts) + ')'


def clock_conf(today: dt.date, days_back: int = 7, days_ahead: int = 400) -> str:
    """$sfe_day, the day of the week in the exit's time zone, from the date in $time_iso8601: a lookup over the days around today,
    which the exit writes again every day (nginx has no day-of-the-week variable of its own)."""
    lines = ['# the day of the week, for rules with days: written by the exit every day', 'map $time_iso8601 $sfe_date {',
             '    default "";', '    "~^(?<sfe_d>[0-9]{4}-[0-9]{2}-[0-9]{2})" $sfe_d;', '}', 'map $sfe_date $sfe_day {', '    default "";']
    for n in range(-days_back, days_ahead + 1):
        d = today + dt.timedelta(days=n)
        lines.append(f'    {d.isoformat()} {accessrules.DAYS[d.weekday()]};')
    lines.append('}')
    return '\n'.join(lines) + '\n'


def geoip_conf(country_db: str | None, asn_db: str | None, stream: bool = False) -> str:
    """$sfe_country, $sfe_asn and $sfe_asn_org (the network's name, for the visitors' table) from the exit's DB-IP Lite databases, or
    "" for each when it has none yet (the exit fetches them). An address a database does not know is "" too, the module's own default,
    which a deny by country or ASN counts on (_rule_flag). default= is never written: the module refuses it empty, and default="" is
    two quote characters to nginx, which no map's "" matches, so such a deny would let the address in."""
    lines = ['# GeoIP2 from DB-IP Lite (CC BY 4.0, db-ip.com): written by the exit when it has the databases']
    if country_db:
        lines += [f'geoip2 {q(country_db)} {{', '    $sfe_country country iso_code;', '}']
    else:
        lines += ['map $remote_addr $sfe_country { default ""; }']
    if asn_db:
        lines += [f'geoip2 {q(asn_db)} {{', '    $sfe_asn autonomous_system_number;',
                  '    $sfe_asn_org autonomous_system_organization;', '}']
    else:
        lines += ['map $remote_addr $sfe_asn { default ""; }', 'map $remote_addr $sfe_asn_org { default ""; }']
    return '\n'.join(lines) + '\n'


# ── one rule into flags ──────────────────────────────────────────────
def _nets(entries) -> list[str]:
    out = []
    for e in entries:
        for n in accessrules._address(e):
            out.append(str(n))
    return out


def _source_parts(src: list[str], lists: dict) -> tuple[list[str], list[str], list[str]]:
    """(networks, countries, ASNs) a source names, the lists' entries spread out. Raises when a list is missing."""
    nets, ccs, asns = [], [], []
    for s in src:
        if s.startswith('@'):
            name = s[1:]
            if name not in lists:
                raise CompileError(f'a rule names list {name}, and there is no such list')
            for e in lists[name]:
                if e.startswith('country:'):
                    ccs.append(e[8:])
                elif e.startswith('asn:'):
                    asns.append(e[4:])
                else:
                    nets += _nets([e])
        elif s.startswith('member:'):
            raise CompileError('member: is for the storage network, not an SF Edge resource')
        else:
            nets += _nets([s])
    v4 = [str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(n) for n in nets if ':' not in n)]
    v6 = [str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(n) for n in nets if ':' in n)]
    return v4 + v6, sorted(set(ccs)), sorted(set(asns), key=int)


def verdict_of(rule: dict, login: str) -> str:
    """What nginx does with a request this rule decides."""
    a, m = rule['action'], rule.get('match') or {}
    if a == 'deny':
        return 'close' if rule.get('close') else 'deny'
    if a == 'require-group' or m.get('users') or m.get('groups'):
        return 'login'
    if a == 'allow-no-login':
        return 'allow'
    if login == 'authelia':
        return 'login'
    if login == 'pin':
        return 'pin'
    return 'allow'


def _policy_verdict_of(rule: dict, stream: bool = False) -> str:
    """Verdict of a single rule inside a policy layer (master, exit, or site): pass, login, deny or close."""
    a, m = rule['action'], rule.get('match') or {}
    if a == 'deny':
        return 'close' if (rule.get('close') and not stream) else 'deny'
    if not stream and (a == 'require-group' or m.get('users') or m.get('groups')):
        return 'login'
    return 'pass'


PAGE_FIELDS = ('path', 'path_exact', 'path_regex', 'methods')


def pin_page_rules(rules: list[dict], login: str, policy_layers: list[dict] | None) -> tuple[list[dict], list[dict]] | None:
    """The rules and layers that decide who sees the PIN page, or None when the resource's own verdict does. The page has its own
    path and takes a POST, so a rule for /app only, or for GET only, would refuse the page itself and nobody could enter the PIN.
    Paths and methods are left out here; addresses, countries, hours and the rest still decide. The request that follows the PIN
    is judged by the full rules."""
    layers = policy_layers or []
    if not any((r.get('match') or {}).get(f) for rs in (rules, *[x.get('rules') or [] for x in layers]) for r in rs for f in PAGE_FIELDS):
        return None

    def strip(rs, keep):
        out = []
        for r in rs:
            m = r.get('match') or {}
            if any(m.get(f) for f in PAGE_FIELDS):
                if not keep(r):
                    continue
                m = {k: v for k, v in m.items() if k not in PAGE_FIELDS} or {'source': ['any']}
            out.append({**r, 'match': m})
        return out
    return (strip(rules, lambda r: verdict_of(r, login) == 'pin'),
            [{**x, 'rules': strip(x.get('rules') or [], lambda r: r['action'] != 'deny')} for x in layers])


class _Blocks:
    """The geo and map blocks of one resource, each condition one variable."""

    def __init__(self, stem: str, stream: bool = False, clients: dict | None = None):
        self.stem, self.stream, self.lines, self.clients = stem, stream, [], clients or {}

    def block(self, name: str, kind: str, source: str, entries: list[tuple[str, str]], extra: str = '') -> str:
        v = f'${self.stem}_{name}'
        self.lines.append(f'{kind} {source} {v} {{')
        if extra:
            self.lines.append(f'    {extra}')
        self.lines.append('    default 0;')
        self.lines += [f'    {k} {val};' for k, val in entries]
        self.lines.append('}')
        return v

    def all_of(self, name: str, flags: list[str]) -> str:
        """A variable that is 1 only when every flag is 1; a constant 1 for no flag at all."""
        if not flags:
            return '1'
        if len(flags) == 1:
            return flags[0]
        src = q(''.join('${' + f[1:] + '}' for f in flags))
        return self.block(name, 'map', src, [('1' * len(flags), '1')])

    def any_of(self, name: str, flags: list[str]) -> str:
        if len(flags) == 1:
            return flags[0]
        src = q(''.join('${' + f[1:] + '}' for f in flags))
        return self.block(name, 'map', src, [(q('~1'), '1')])


def client_addresses(m: dict, clients: dict | None) -> list[str] | None:
    """The addresses of this exit's devices a rule's device and user matches name (both must hold when both are given), or None
    when it names neither. clients: {device: {'address', 'owner', 'groups'}}."""
    if not m.get('device') and not m.get('user'):
        return None
    out = []
    for name, d in sorted((clients or {}).items()):
        if m.get('device') and name not in m['device'] and not any(f'group:{g}' in m['device'] for g in d.get('groups') or []):
            continue
        if m.get('user') and d.get('owner') not in m['user']:
            continue
        out.append(str(ipaddress.IPv4Address(d['address'])))
    return out


def _rule_flag(b: _Blocks, i: int, rule: dict, lists: dict) -> str:
    """The flag of rule i (1-based): a variable, or the constant 1 or 0."""
    m = rule.get('match') or {}
    if b.stream and (rule['action'] in ('allow-no-login', 'require-group') or any(m.get(f) for f in accessrules.HTTP_ONLY)):
        return '0'                                       # an HTTP-only policy rule cannot match a TCP/UDP stream
    deny = rule['action'] == 'deny'
    flags: list[str] = []
    n = f'r{i}'
    devices = client_addresses(m, b.clients)
    if devices is not None:
        if not devices:
            return '0'                                   # no device of this exit is one it names: the rule matches nobody here
        flags.append(b.block(f'{n}_dev', 'geo', '$remote_addr', [(a, '1') for a in devices]))
    src = m.get('source') or []
    if src and 'any' not in src:
        nets, ccs, asns = _source_parts(src, lists)
        parts = []
        if nets:
            parts.append(b.block(f'{n}_net', 'geo', '$remote_addr', [(x, '1') for x in nets]))
        if ccs:
            parts.append(b.block(f'{n}_cc', 'map', '$sfe_country', [(c, '1') for c in ccs] + ([('""', '1')] if deny else [])))
        if asns:
            parts.append(b.block(f'{n}_asn', 'map', '$sfe_asn', [(a, '1') for a in asns] + ([('""', '1')] if deny else [])))
        if not parts:
            return '0'                                   # a list with nothing in it: the rule matches nobody
        flags.append(b.any_of(f'{n}_src', parts))
    if m.get('country'):
        flags.append(b.block(f'{n}_country', 'map', '$sfe_country', [(c, '1') for c in m['country']] + ([('""', '1')] if deny else [])))
    if m.get('asn'):
        flags.append(b.block(f'{n}_asnum', 'map', '$sfe_asn', [(str(a), '1') for a in m['asn']] + ([('""', '1')] if deny else [])))
    if m.get('crowdsec') == 'banned':
        return '0'                                       # dropped by nftables before nginx: nginx never sees one
    if m.get('days'):
        flags.append(b.block(f'{n}_day', 'map', '$sfe_day', [(d, '1') for d in m['days']]))
    if m.get('hours'):
        flags.append(b.block(f'{n}_hours', 'map', '$time_iso8601', [(q('~' + hours_regex(m['hours'])), '1')]))
    if not b.stream:
        if m.get('path'):
            flags.append(b.block(f'{n}_path', 'map', '$uri', [(q('~^' + re.escape(m['path'])), '1')]))
        if m.get('path_exact'):
            flags.append(b.block(f'{n}_exact', 'map', '$uri', [(q('~^' + re.escape(m['path_exact']) + '$'), '1')]))
        if m.get('path_regex'):
            flags.append(b.block(f'{n}_regex', 'map', '$uri', [(q('~' + m['path_regex']), '1')]))
        if m.get('methods'):
            flags.append(b.block(f'{n}_method', 'map', '$request_method', [(q('~^(?:' + '|'.join(m['methods']) + ')$'), '1')]))
        if m.get('hosts'):
            flags.append(b.block(f'{n}_host', 'map', '$host', [(h, '1') for h in m['hosts']], extra='hostnames;'))
    return b.all_of(n, flags)


def _emit_verdict_maps(b: _Blocks, stem: str, rules: list[dict], lists: dict, verdicts: list[str], default_verdict: str,
                       with_rkey: bool = True) -> None:
    flags = [_rule_flag(b, i, r, lists) for i, r in enumerate(rules, 1)]
    live = [(i, f, v) for i, (f, v) in enumerate(zip(flags, verdicts), 1)]
    src = q(''.join('1' if f == '1' else '0' if f == '0' else '${' + f[1:] + '}' for _, f, _ in live)) if live else '""'
    keys = {i: accessrules.rule_key(r) for i, r in enumerate(rules, 1)}
    targets = [('verdict', lambda i, v: v), ('rule', lambda i, v: str(i))]
    if with_rkey:
        targets.append(('rkey', lambda i, v: keys[i]))
    for name, pick in targets:
        b.lines.append(f'map {src} ${stem}_{name} {{')
        b.lines.append(f'    default {default_verdict if name == "verdict" else "default"};')
        for pos, (i, f, v) in enumerate(live):
            if f == '0':
                continue
            b.lines.append(f'    {q("~^" + "0" * pos + "1")} {pick(i, v)};')
        b.lines.append('}')


def rule_blocks(stem: str, rules: list[dict], lists: dict, login: str = 'none', stream: bool = False, clients: dict | None = None,
                policy_layers: list[dict] | None = None) -> str:
    """Every flag of a resource's rules (and any active policy layers: master, exit, site), then ${stem}_verdict, ${stem}_rule
    and ${stem}_rkey: first match in rule order per layer, and every layer must pass (deny by default)."""
    b = _Blocks(stem, stream, clients)
    layers = [layer for layer in (policy_layers or []) if layer.get('rules')]
    if not layers:
        b.lines.append('# first match in rule order; no rule matching is deny')
        _emit_verdict_maps(b, stem, rules, lists, [verdict_of(r, login) for r in rules], 'deny')
        return '\n'.join(b.lines) + '\n'
    layer_vars = []
    # a layer's variables and the resource's own verdict start with sfe__, which no resource's can: resource app's layers would
    # otherwise share names with a resource called app-p0 or app-res, and nginx lets the later map win without a word
    short = stem.removeprefix('sfe_')
    for idx, layer in enumerate(layers):
        lstem = f'sfe__p{idx}_{short}'
        lb = _Blocks(lstem, stream, clients)
        lrules = layer['rules']
        has_allow = any(r['action'] in accessrules.ALLOWS for r in lrules)
        lverdicts = [_policy_verdict_of(r, stream=stream) for r in lrules]
        b.lines.append(f'# policy layer {layer.get("name", idx)}: ' + ('allowlist (default deny)' if has_allow else 'deny rules (default pass)'))
        _emit_verdict_maps(lb, lstem, lrules, lists, lverdicts, 'deny' if has_allow else 'pass', with_rkey=False)
        b.lines += lb.lines
        layer_vars.append(f'${{{lstem}_verdict}}')
    b.lines.append('# resource rules: first match in rule order; no rule matching is deny')
    rstem = f'sfe__res_{short}'
    rb = _Blocks(rstem, stream, clients)
    _emit_verdict_maps(rb, rstem, rules, lists, [verdict_of(r, login) for r in rules], 'deny')
    b.lines += rb.lines
    combo = q(':'.join([*layer_vars, f'${{{rstem}_verdict}}']))
    b.lines += [
        '# combined verdict across master, node and resource layers: any deny or close drops the request',
        f'map {combo} ${stem}_verdict {{',
        '    default deny;',
        '    "~(?:^|:)close(?::|$)" close;',
        '    "~(?:^|:)deny(?::|$)" deny;',
        '    "~^(?:pass:)+allow$" allow;',
        '    "~^(?:pass:)+pin$" pin;',
        # a layer's sign-in and the resource's PIN: one request can be asked only one of them, so it gets the default, deny
        '    "~^(?:(?:pass|login):)+(?:allow|login)$" login;',
        '}',
        f'map {combo} ${stem}_rule {{',
        '    default policy;',
        f'    "~^(?:(?:pass|login):)+(?:allow|login|pin|deny|close)$" ${rstem}_rule;',
        '}',
        f'map {combo} ${stem}_rkey {{',
        '    default policy;',
        f'    "~^(?:(?:pass|login):)+(?:allow|login|pin|deny|close)$" ${rstem}_rkey;',
        '}',
    ]
    return '\n'.join(b.lines) + '\n'


# ── a resource ───────────────────────────────────────────────────────
def check_resource(res: dict) -> dict:
    """The resource as compile takes it, its values checked again: what reaches a file is never trusted from the database alone."""
    out = dict(res)
    var(res['name'])
    if res['protocol'] in HTTP_PROTOCOLS:
        _domain(res['domain'])
    elif res['protocol'] in ('tcp', 'udp'):
        if type(res.get('port')) is not int or not 1 <= res['port'] <= 65535 or res['port'] in (80, 443):
            raise CompileError(f'{res["name"]}: a TCP or UDP resource has a public port of its own, not 80 or 443')
    else:
        raise CompileError(f'{res["name"]}: no protocol {res["protocol"]!r}')
    if (res.get('balance') or 'round_robin') not in BALANCES:
        raise CompileError(f'{res["name"]}: the balance is one of {", ".join(BALANCES)}')
    out['balance'] = res.get('balance') or 'round_robin'
    out['audience'] = res.get('audience') or 'public'
    if out['audience'] not in AUDIENCES:
        raise CompileError(f'{res["name"]}: the audience is public, private or both')
    for d in (res.get('clients') or {}).values():
        ipaddress.IPv4Address(d['address'])
    if res.get('waf_mode') not in (None, 'block', 'detect', 'none'):
        raise CompileError(f'{res["name"]}: the WAF mode is block or detect')
    if type(res.get('paranoia', 1)) is not int or not 1 <= res.get('paranoia', 1) <= 4:
        raise CompileError(f'{res["name"]}: the paranoia level is 1 to 4')
    rate(res.get('rate_limit'))
    for x in res.get('exclusions') or []:
        if type(x) is not int or not 1 <= x <= 999999:
            raise CompileError(f'{res["name"]}: a WAF exclusion is a rule id')
    # the certificate's folder (a domain's wildcard one, edgedns.WILDCARD), and the names in internal domains with theirs
    out['cert'] = _domain(res.get('cert') or res['domain']) if res['protocol'] in HTTP_PROTOCOLS else None
    out['private_names'] = [[_domain(n), _domain(c)] for n, c in (res.get('private_names') or [])]
    kind = accessrules.kind_of(f'edge:{res["name"]}', res['protocol'])
    out['rules'] = accessrules.validate_rules(res.get('rules') or [], kind, None)
    checked_layers = []
    for layer in res.get('policy_layers') or []:
        if not isinstance(layer, dict):
            raise CompileError(f'{res["name"]}: invalid policy layer')
        lrules = accessrules.validate_rules(layer.get('rules') or [], 'http', None)
        if lrules:
            checked_layers.append({'name': str(layer.get('name') or 'policy'), 'rules': lrules})
    out['policy_layers'] = checked_layers
    out['pin_configured'] = bool(res.get('pin_configured'))
    for t in res.get('targets') or []:
        ipaddress.ip_address(t['address'])
        if type(t['port']) is not int or not 1 <= t['port'] <= 65535 or type(t.get('weight', 1)) is not int or not 1 <= t.get('weight', 1) <= 100:
            raise CompileError(f'{res["name"]}: a target is an address, a port and a weight of 1 to 100')
    if out['balance'] == 'ip_hash' and any(t.get('backup') for t in res.get('targets') or []):
        raise CompileError(f'{res["name"]}: a backup target does not go with ip_hash (nginx refuses it): use round_robin or least_conn')
    return out


def waf_mode(res: dict, now: int) -> str:
    """block, or detect while its end date is ahead: past it, block comes back by itself (the next compile)."""
    if res.get('waf_mode') == 'detect' and res.get('detect_until') and int(res['detect_until']) > now:
        return 'detect'
    return 'block'


def _host(address: str) -> str:
    return f'[{address}]' if ':' in address else address


def upstream(stem: str, res: dict, stream: bool = False) -> str:
    targets = res.get('targets') or []
    lines = [f'upstream {stem} {{']
    bal = res['balance']
    if bal == 'least_conn':
        lines.append('    least_conn;')
    elif bal == 'ip_hash':
        lines.append('    hash $remote_addr consistent;' if stream else '    ip_hash;')
    for t in sorted(targets, key=lambda t: (t['address'], t['port'])):
        lines.append(f'    server {_host(t["address"])}:{t["port"]} weight={t.get("weight", 1)} max_fails={MAX_FAILS} '
                     f'fail_timeout={FAIL_TIMEOUT}{" backup" if t.get("backup") else ""};   # site {t.get("site", "?")}'
                     + (f', target {t["target"]}' if t.get('target') else ''))
    if not stream:
        lines.append('    keepalive 16;')
    lines.append('}')
    return '\n'.join(lines) + '\n'


def private_name(resource: str) -> str:
    return f'{resource}.{PRIVATE_SUFFIX}'


def _client(client: dict | None) -> dict | None:
    """The exit's place on the client network as the compiler takes it, {'address', 'range'}, checked again."""
    if not client:
        return None
    addr, rng = ipaddress.IPv4Address(client['address']), ipaddress.IPv4Network(client['range'])
    if addr not in rng:
        raise CompileError('the exit\'s client address is outside the client network')
    return {'address': str(addr), 'range': str(rng)}


def _guard(stem: str, client: dict) -> list[str]:
    """$<stem>_client: 1 only for an address of the client network (the devices'), 0 for anything else."""
    return [f'# only remote devices: an address of the client network', f'geo $remote_addr ${stem}_client {{', '    default 0;',
            f'    {client["range"]} 1;', '}']


def http_conf(res: dict, lists: dict, now: int, client: dict | None = None) -> str:
    """One HTTP resource: its rules' flags and verdict, its upstream, its rate limit, its https server and its port-80 server; and,
    when its audience is private or both and the exit has a client network (client: {'address', 'range'}), its servers on the
    client address at <name>.edge.internal."""
    res = check_resource(res)
    client = _client(client)
    stem, domain, name = var(res['name']), res['domain'], res['name']
    r, burst = rate(res.get('rate_limit'))
    has_targets = bool(res.get('targets'))
    audience = res['audience']
    public = audience in ('public', 'both')
    login_mode = res.get('login') or 'none'
    layer_login = any(_policy_verdict_of(x, stream=False) == 'login'
                      for layer in (res.get('policy_layers') or []) for x in layer.get('rules') or [])
    login = layer_login or any(verdict_of(x, login_mode) == 'login' for x in res['rules'])
    out = [f'# resource {name} ({res["protocol"]}://{domain if public else private_name(name)}): written by the edge controller. '
           'Deny by default: what no rule below allows is refused.',
           rule_blocks(stem, res['rules'], lists, res.get('login') or 'none', clients=res.get('clients'),
                       policy_layers=res.get('policy_layers')),
           f'limit_req_zone $binary_remote_addr zone={stem}:5m rate={r};']
    signin = public and bool(res.get('signin')) and login
    if signin:
        out.append('\n'.join(['# who the rule that decided asks for: what the sign-in is told', f'map ${stem}_rule ${stem}_ask {{', '    default "";',
                              *(f'    {i} {_ask_key(s)};' for i, s in _asks(res).items()), '}']))
    if has_targets:
        out.append(upstream(stem, res).rstrip('\n'))
    scheme = 'https' if res['protocol'] == 'https' else 'http'
    has_pin = any(verdict_of(x, login_mode) == 'pin' for x in res['rules'])
    pin_on = bool(res.get('pin_configured')) and has_pin
    gate, page = f'{stem}_verdict', pin_page_rules(res['rules'], login_mode, res.get('policy_layers')) if pin_on else None
    if page:
        gate = f'sfe__pinpage_{stem.removeprefix("sfe_")}_verdict'
        out.insert(2, '# who sees the PIN page: the rules without their paths and methods\n'
                   + rule_blocks(gate.removesuffix('_verdict'), page[0], lists, login_mode, clients=res.get('clients'), policy_layers=page[1]))

    def proxy_lines(identity: str) -> list[str]:
        lines = ['        modsecurity on;', f'        modsecurity_rules_file @CONF@/modsec/{name}.conf;', '        modsecurity_transaction_id "$request_id";',
                 f'        limit_req zone={stem} burst={burst} nodelay;', '        include @CONF@/common/proxy.conf;',
                 f'        include @CONF@/common/identity-{identity}.conf;']
        if has_targets:
            lines.append(f'        proxy_pass {scheme}://{stem};')
            if scheme == 'https':
                lines += ['        proxy_ssl_server_name on;', f'        proxy_ssl_name {domain if public else private_name(name)};',
                          '        proxy_ssl_protocols TLSv1.2 TLSv1.3;', f'        proxy_ssl_conf_command Groups {GROUPS.replace("/", ":")};']
        else:
            lines.append('        return 503;   # no target yet')
        return lines

    worker = res.get('worker')

    def location_body(identity: str, head: list[str]) -> list[str]:
        """The location's lines after its rules (head: the rules' and the sign-in's): with a worker, the WAF and the rate limit as
        before, then the worker in place of the targets (compile_workers.location_lines), its error_page first."""
        direct = proxy_lines(identity)
        if not worker:
            return head + direct
        from . import compile_workers as cw
        first, lines = cw.location_lines(worker, identity)
        return [head[0], *first, *head[1:], *direct[:4], *lines]

    def failed(identity: str) -> list[str]:
        if not worker:
            return []
        from . import compile_workers as cw
        return cw.failed_location(worker, proxy_lines(identity))

    if public:
        out += ['server {', '    listen 443 ssl;', '    http2 on;', f'    server_name {domain};',
                f'    ssl_certificate @CERTS@/{res["cert"]}/fullchain.pem;', f'    ssl_certificate_key @CERTS@/{res["cert"]}/key.pem;',
                f'    set $sfe_resource {name};', f'    set $sfe_verdict ${stem}_verdict;', f'    set $sfe_rule ${stem}_rule;',
                f'    set $sfe_rkey ${stem}_rkey;', '    set $sfe_user "";', '    include @CONF@/common/server.conf;']
        if signin:
            out.append(f'    set $sfe_ask ${stem}_ask;')
        if pin_on:
            out += ['    location = /.sfe-pin-check {', '        internal;', '        if ($sfe_verdict = allow) { return 200; }',
                    '        include @CONF@/common/pin-ask.conf;', '    }',
                    '    location = /.sfe-pin {', f'        if (${gate} = close) {{ return 444; }}',
                    f'        if (${gate} = deny) {{ return 403; }}',
                    '        limit_req zone=sfe__pin burst=15 nodelay;', '        client_max_body_size 4k;',
                    '        include @CONF@/common/pin-page.conf;', '    }']
        if signin:
            # asked of the exit's Authelia only when the verdict is login; allow answers here at once. $sfe_verdict was set by the
            # request itself (a subrequest shares its variables): its $uri here would be this location's
            out += ['    location = /.sfe-auth {', '        internal;', '        if ($sfe_verdict = allow) { return 200; }',
                    *(['        if ($sfe_verdict = pin) { rewrite ^ /.sfe-pin-check last; }'] if pin_on else []),
                    '        include @CONF@/common/signin-ask.conf;', '    }']
        head = ['    location / {', f'        if (${stem}_verdict = close) {{ return 444; }}']
        if signin:
            head += [f'        if (${stem}_verdict = deny) {{ return 403; }}',
                     *([f'        if (${stem}_verdict = pin) {{ return 403; }}   # no PIN or password set on this resource'] if has_pin and not pin_on else []),
                     '        auth_request /.sfe-auth;',
                     '        include @CONF@/common/signin-answer.conf;']
        elif pin_on:
            head += [f'        if (${stem}_verdict = deny) {{ return 403; }}',
                     *([f'        if (${stem}_verdict = login) {{ return 403; }}   # no sign-in portal on this exit (login-set)'] if login else []),
                     '        auth_request /.sfe-pin-check;',
                     '        include @CONF@/common/pin-answer.conf;']
        else:
            if login:
                head.append(f'        if (${stem}_verdict = login) {{ return 403; }}   # no sign-in portal on this exit (login-set)')
            if has_pin:
                head.append(f'        if (${stem}_verdict = pin) {{ return 403; }}   # no PIN or password set on this resource')
            head.append(f'        if (${stem}_verdict != allow) {{ return 403; }}')
        ident = 'on' if res.get('forward_identity') and signin else 'off'
        out += location_body(ident, head)
        out += ['    }', *failed(ident), '}',
                # port 80 runs no rule: the log's variables are set here all the same, or nginx warns on each request
                'server {', '    listen 80;', f'    server_name {domain};', f'    set $sfe_resource {name};', '    set $sfe_verdict "";',
                '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";', '    include @CONF@/common/acme.conf;',
                '    location / { return 301 https://$host$request_uri; }', '}']
    if audience in ('private', 'both') and client:
        pname, addr = private_name(name), client['address']
        out += [f'# remote devices reach it at {pname}, on the exit\'s client address only, through this proxy', *_guard(stem, client)]
        pin_locs = []
        if pin_on:
            pin_locs = ['    location = /.sfe-pin-check {', '        internal;', '        if ($sfe_verdict = allow) { return 200; }',
                        '        include @CONF@/common/pin-ask.conf;', '    }',
                        '    location = /.sfe-pin {', f'        if (${stem}_client = 0) {{ return 444; }}',
                        f'        if (${gate} = close) {{ return 444; }}',
                        f'        if (${gate} = deny) {{ return 403; }}',
                        '        limit_req zone=sfe__pin burst=15 nodelay;', '        client_max_body_size 4k;',
                        '        include @CONF@/common/pin-page.conf;', '    }']
        head = ['    location / {', f'        if (${stem}_client = 0) {{ return 444; }}', f'        if (${stem}_verdict = close) {{ return 444; }}']
        if login:
            head.append(f'        if (${stem}_verdict = login) {{ return 403; }}   # the sign-in\'s cookie is not for {PRIVATE_SUFFIX}: device and user tell devices apart')
        if pin_on:
            head += [f'        if (${stem}_verdict = deny) {{ return 403; }}',
                     '        auth_request /.sfe-pin-check;',
                     '        include @CONF@/common/pin-answer.conf;']
        else:
            if has_pin:
                head.append(f'        if (${stem}_verdict = pin) {{ return 403; }}   # no PIN or password set on this resource')
            head.append(f'        if (${stem}_verdict != allow) {{ return 403; }}')
        loc = [*pin_locs, *location_body('off', head), '    }', *failed('off')]
        for sname, cert in ((pname, pname), *res['private_names']):    # <name>.edge.internal, and its name in an internal domain
            for port, tls in ((443, True), (80, False)):
                out += ['server {', f'    listen {addr}:{port}{" ssl" if tls else ""};', *(['    http2 on;'] if tls else []), f'    server_name {sname};']
                if tls:
                    out += [f'    ssl_certificate @CERTS@/{cert}/fullchain.pem;', f'    ssl_certificate_key @CERTS@/{cert}/key.pem;']
                out += [f'    set $sfe_resource {name};', f'    set $sfe_verdict ${stem}_verdict;', f'    set $sfe_rule ${stem}_rule;',
                        f'    set $sfe_rkey ${stem}_rkey;', '    set $sfe_user "";', '    include @CONF@/common/private.conf;', *loc, '}']
    return '\n'.join(out) + '\n'


def admin_conf(client: dict, allowed: list[str], controller: tuple[str, int] | None) -> str:
    """stream/_admin.conf: the controller's own page on the exit's client address (edge-admin.edge.internal, port 8443), passed on as
    bytes over the edge network to the controller's link (controller: its address there and the page's port), which hands it to the
    controller's sign-in proxy: TLS is end to end, and the sign-in service with its second factor stands in front, as on the LAN. Only
    the addresses in allowed (the devices of the controller's admins, operators and viewers, and of its admin clients) get through;
    every other connection, and any while the controller is not on the edge network, is closed at once. Its variables start with
    sfe__, which no resource's can (a resource's name has no _)."""
    client = _client(client)
    addrs = sorted({str(ipaddress.IPv4Address(a)) for a in allowed if ipaddress.IPv4Address(a) in ipaddress.IPv4Network(client['range'])},
                   key=ipaddress.IPv4Address)
    out = ['# the controller\'s own page for remote devices: written by the edge controller. Bytes only: TLS is the controller\'s own.',
           'geo $remote_addr $sfe__admin_ok {', '    default 0;', *[f'    {a}/32 1;' for a in addrs], '}']
    if controller:
        addr, port = str(ipaddress.ip_address(controller[0])), int(controller[1])
        out += ['upstream sfe__admin {', f'    server {addr}:{port} max_fails=0;', '}',
                'map $sfe__admin_ok $sfe__admin_pass {', '    default sfe_closed;', '    1 sfe__admin;', '}']
    else:
        out += ['map $sfe__admin_ok $sfe__admin_pass { default sfe_closed; }   # the controller is not on the edge network: nobody']
    out += ['map $sfe__admin_ok $sfe__admin_verdict {', '    default deny;', '    1 allow;', '}',
            'server {', f'    listen {client["address"]}:{ADMIN_PORT};', f'    set $sfe_resource {ADMIN};', '    set $sfe_verdict $sfe__admin_verdict;',
            '    set $sfe_rkey "";', '    proxy_pass $sfe__admin_pass;', '    proxy_connect_timeout 5s;', '    proxy_timeout 1h;', '}']
    return '\n'.join(out) + '\n'


def clients_conf(client: dict) -> str:
    """http/_clients.conf: on the exit's client address, a name it does not serve gets no answer (80) and no handshake (443)."""
    client = _client(client)
    addr = client['address']
    return '\n'.join([
        '# the client network\'s defaults: written by the edge controller. A name no private resource has is refused here.',
        'server {', f'    listen {addr}:80 default_server;', '    server_name _;', '    set $sfe_resource "";', '    set $sfe_verdict "";',
        '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";', '    location / { return 444; }', '}',
        'server {', f'    listen {addr}:443 ssl default_server;', '    ssl_reject_handshake on;', '}']) + '\n'


# ── encrypted DNS for remote devices (devicedns.py, exitdoh.py) ─────
DNS_DOT_PORT = 853
DNS_TOKEN = '[a-z2-7]{32}'          # a device's token: 160 random bits in lower-case base32, one DNS label (devicedns.make_token)
DNS_RATE = '50r/s'
DNS_DOT_CONN = 16                   # DNS over TLS connections an address holds at once


def _dns_check(dns: dict) -> dict:
    name = _domain(dns['name'])
    folder = _domain(dns['cert'])
    if dns.get('public') and dns.get('auth') != 'token':
        raise CompileError('encrypted DNS on the public address without a device token would be an open resolver: refused')
    if dns.get('auth') not in ('token', 'tunnel'):
        raise CompileError('the devices\' DNS is reached with a token or through the tunnel only')
    return {'name': name, 'cert': folder, 'public': bool(dns.get('public')), 'auth': dns['auth']}


def dns_http_conf(dns: dict, client: dict) -> str:
    """http/_dns.conf: DNS over HTTPS (RFC 8484) for remote devices, https://<name>/dns-query/<token> (GET ?dns= and POST
    application/dns-message), on the exit's client address, and with public also on every address of the exit. nginx terminates TLS
    (the exit's groups, hybrid first) and passes the question to the exit's own DNS on 127.0.0.1 (exitdoh.py), which checks the token
    and the address and answers as the client DNS does. nginx keeps no access log here, because the path holds the token, and its
    error log only at crit, because nginx's error lines quote the request line; the exit's DNS counts what it answers itself."""
    d, client = _dns_check(dns), _client(client)
    rx = f'"^/dns-query(/{DNS_TOKEN})?$"'          # quoted, as nginx asks of a regular expression with } or ;
    out = ['# encrypted DNS for remote devices (DNS over HTTPS): written by the edge controller. No access log: the path holds a token.',
           f'limit_req_zone $binary_remote_addr zone=sfe__dns:1m rate={DNS_RATE};',
           'geo $remote_addr $sfe__dns_client {', '    default 0;', f'    {client["range"]} 1;', '}']
    places = [(f'{client["address"]}:443', 'client')] + ([('443', 'public')] if d['public'] else [])
    for listen, via in places:
        out += ['server {', f'    listen {listen} ssl;', '    http2 on;', f'    server_name {d["name"]};',
                f'    ssl_certificate @CERTS@/{d["cert"]}/fullchain.pem;', f'    ssl_certificate_key @CERTS@/{d["cert"]}/key.pem;',
                '    access_log off;', '    error_log @LOGS@/error.log crit;', '    client_max_body_size 4k;',
                '    set $sfe_resource "";', '    set $sfe_verdict "";', '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";',
                *(['    if ($sfe__dns_client = 0) { return 444; }   # the client address answers the client network only'] if via == 'client' else []),
                f'    location ~ {rx} {{', '        limit_req zone=sfe__dns burst=200 nodelay;', '        limit_except GET POST { deny all; }',
                f'        proxy_pass http://127.0.0.1:{DNS_DOH_LOCAL};', '        proxy_http_version 1.1;', '        proxy_set_header Host dns;',
                '        proxy_set_header Connection "";', '        proxy_set_header X-Real-IP $remote_addr;', f'        proxy_set_header X-Sfe-Via {via};',
                '        proxy_set_header Cookie "";', '        proxy_set_header Authorization "";',
                '        proxy_connect_timeout 2s;', '        proxy_read_timeout 10s;', '    }', '    location / { return 404; }', '}']
    return '\n'.join(out) + '\n'


def dns_stream_conf(dns: dict, client: dict) -> str:
    """stream/_dns.conf: DNS over TLS (RFC 7858) for remote devices, on port 853. nginx reads the TLS hello's server name only
    (ssl_preread): a connection whose name is not <name> or <token>.<name> is closed at once, and so is one from outside the client
    network unless the DNS is published, and then one from outside with the bare <name> (no token could ever be found in it); an
    address holds DNS_DOT_CONN connections at most; the rest is passed, still encrypted, with the PROXY protocol, to the exit's own DNS on
    127.0.0.1 (exitdoh.py), which terminates TLS (its groups, hybrid first), takes the token from the server name and answers. It
    listens on the port's wildcard, as a private TCP resource does: the firewall opens 853 on the client interface, and to every
    address only when published. No access log: the server name holds the token."""
    d, client = _dns_check(dns), _client(client)
    name_rx = re.escape(d['name'])
    out = ['# encrypted DNS for remote devices (DNS over TLS): written by the edge controller. No access log: the server name holds a token.',
           'geo $remote_addr $sfe__dot_client {', '    default 0;', f'    {client["range"]} 1;', '}',
           # 2: <token>.<name>, 1: the bare <name>, which only the client network may use
           'map $ssl_preread_server_name $sfe__dot_name {', '    default 0;', f'    "~^{DNS_TOKEN}\\.{name_rx}$" 2;', f'    "~^{name_rx}$" 1;', '}',
           'map "${sfe__dot_name}${sfe__dot_client}" $sfe__dot_pass {', '    default sfe_closed;', '    21 sfe__dot;', '    11 sfe__dot;',
           *(['    20 sfe__dot;'] if d['public'] else []), '}',
           'limit_conn_zone $binary_remote_addr zone=sfe__dot:1m;',
           'upstream sfe__dot {', f'    server 127.0.0.1:{DNS_DOT_LOCAL} max_fails=0;', '}',
           'server {', f'    listen {DNS_DOT_PORT};', '    ssl_preread on;', '    preread_timeout 10s;', f'    limit_conn sfe__dot {DNS_DOT_CONN};', '    access_log off;',
           '    set $sfe_resource "";', '    set $sfe_verdict "";', '    set $sfe_rkey "";',
           '    proxy_protocol on;', '    proxy_pass $sfe__dot_pass;', '    proxy_connect_timeout 2s;', '    proxy_timeout 60s;', '}']
    return '\n'.join(out) + '\n'


def _peer_addrs(addrs) -> list[str]:
    return sorted({str(ipaddress.ip_address(a)) for a in addrs or []}, key=lambda a: (':' in a, ipaddress.ip_address(a)))


def acme_conf(peers: bool = False) -> str:
    """common/acme.conf: HTTP-01 on port 80. With other exits (peers), a token this exit does not hold is asked of them, in turn, on
    their edge network address: the authority may check any of a resource's addresses, and only the exit that asked has the token.
    The including server sets the log's variables; the check's lines say acme as their verdict (the named location keeps it)."""
    if not peers:
        return ('# HTTP-01: the certificate authority checks the token here, on port 80, from anywhere\n'
                'location ^~ /.well-known/acme-challenge/ { set $sfe_verdict acme; root @ACME@; default_type text/plain; try_files $uri =404; }\n')
    return ('# HTTP-01: the certificate authority checks the token here, on port 80, from anywhere; a token another exit asked for is\n'
            '# fetched from the other exits over the edge network (PEER_ACME_PORT), never from anywhere else\n'
            'location ^~ /.well-known/acme-challenge/ { set $sfe_verdict acme; root @ACME@; default_type text/plain; try_files $uri @sfe_acme_peers; }\n'
            'location @sfe_acme_peers {\n'
            '    proxy_pass http://sfe__acme_peers;\n'
            '    proxy_http_version 1.1;\n'
            '    proxy_set_header Host $host;\n'
            '    proxy_set_header Connection "";\n'
            '    proxy_connect_timeout 2s;\n'
            '    proxy_read_timeout 5s;\n'
            '    proxy_next_upstream error timeout http_404;\n'
            f'    proxy_next_upstream_tries {16};\n'
            '}\n')


def peers_conf(peers: list[str]) -> str:
    """http/_peers.conf: the other exits' edge network addresses, which this exit asks for tokens it does not hold, and the
    listener on PEER_ACME_PORT where they ask this one: its own tokens only, never passed on (so a question never goes round), and
    nothing at all to an address that is not another exit's. The firewall opens that port on the edge interface to them alone."""
    addrs = _peer_addrs(peers)
    if not addrs:
        return '# no other exit\n'
    out = ['# the other exits on the edge network: written by the edge controller', 'upstream sfe__acme_peers {',
           *[f'    server {_host(a)}:{PEER_ACME_PORT} max_fails=0;' for a in addrs], '}',
           'geo $remote_addr $sfe__peer {', '    default 0;', *[f'    {a}/{128 if ":" in a else 32} 1;' for a in addrs], '}',
           'server {', f'    listen {PEER_ACME_PORT};', '    server_name _;', '    set $sfe_resource "";', '    set $sfe_verdict "";',
           '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";', '    access_log off;',
           '    if ($sfe__peer = 0) { return 444; }',
           '    location ^~ /.well-known/acme-challenge/ { root @ACME@; default_type text/plain; try_files $uri =404; }',
           '    location / { return 444; }', '}']
    return '\n'.join(out) + '\n'


def relay_conf(relays: list[dict]) -> str:
    """stream/_relay.conf: the resources this exit passes on to the exits of remote devices that do not serve them. relays:
    [{'name', 'protocol', 'port' (its relay port), 'balance', 'targets' (this exit's own, as upstream() takes them), 'from' (the edge
    network addresses of the exits that pass it on)}]. Each is a listener on its relay port that lets only those addresses through,
    to the resource's targets; whatever else connects is closed at once. The rules and the WAF are the terminating exit's: this
    is bytes only, and its log lines say relay, so they are not counted twice."""
    out = ['# resources passed on to the exits of remote devices that do not serve them: written by the edge controller. Bytes only.']
    for r in sorted(relays, key=lambda r: r['name']):
        stem = var(r['name'])
        rv = 'sfe__relay_' + stem[4:]
        port = int(r['port'])
        if not RELAY_PORTS[0] <= port <= RELAY_PORTS[1]:
            raise CompileError(f'{r["name"]}: a relay port is {RELAY_PORTS[0]} to {RELAY_PORTS[1]}')
        froms = _peer_addrs(r.get('from'))
        udp = r['protocol'] == 'udp'
        out += [f'# {r["name"]}: from {", ".join(froms) or "nobody"}', f'geo $remote_addr ${rv}_ok {{', '    default 0;',
                *[f'    {a}/{128 if ":" in a else 32} 1;' for a in froms], '}']
        if r.get('targets'):
            out.append(upstream(rv, {'balance': r.get('balance') or 'round_robin', 'targets': r['targets']}, stream=True).rstrip('\n'))
        out += [f'map ${rv}_ok ${rv}_pass {{', '    default sfe_closed;', f'    1 {rv if r.get("targets") else "sfe_closed"};', '}',
                'server {', f'    listen {port}{" udp" if udp else ""};', f'    set $sfe_resource {r["name"]};', '    set $sfe_verdict relay;',
                '    set $sfe_rkey "";', f'    proxy_pass ${rv}_pass;', '    proxy_connect_timeout 5s;', '}']
    return '\n'.join(out) + '\n'


def portal_rules(resources: list[dict]) -> list[dict]:
    """Who may reach the sign-in portal: whoever some sign-in rule of these resources could let in (its source, country and
    network), and nobody else. Deny by default here too."""
    out = []
    for res in resources:
        if res['protocol'] not in HTTP_PROTOCOLS:
            continue
        for r in res.get('rules') or []:
            if verdict_of(r, res.get('login') or 'none') != 'login':
                continue
            if (r.get('match') or {}).get('device') or (r.get('match') or {}).get('user'):
                continue                                 # a device's rule: devices never reach the portal (its cookie is not for them)
            m = {k: v for k, v in (r.get('match') or {}).items() if k in ('source', 'country', 'asn')}
            rule = {'action': 'allow', 'match': m or {'source': ['any']}}
            if rule not in out:
                out.append(rule)
        for layer in res.get('policy_layers') or []:
            for r in layer.get('rules') or []:
                if _policy_verdict_of(r, stream=False) != 'login':
                    continue
                if (r.get('match') or {}).get('device') or (r.get('match') or {}).get('user'):
                    continue
                m = {k: v for k, v in (r.get('match') or {}).items() if k in ('source', 'country', 'asn')}
                rule = {'action': 'allow', 'match': m or {'source': ['any']}}
                if rule not in out:
                    out.append(rule)
    return out


def portal_conf(portal: dict, resources: list[dict], lists: dict) -> str:
    """http/_signin.conf: the sign-in portal of this exit on its own domain (login-set), behind its own rules (portal_rules), WAF
    (modsec/_signin.conf) and rate limits, proxied to the exit's Authelia.

    The portal is three locations, so that opening it can never get a visitor banned (issue #24):

        sign-in   the endpoints a password or a second factor is sent to (SIGNIN_PATHS): the WAF, and the strict sign-in rate
                  (sfp_signin), whose refusals are logged for CrowdSec as before: a guessing visitor is banned
        assets    the portal's own files (PORTAL_ASSETS: its scripts, styles, fonts, pictures, translations), GET and HEAD only and
                  no body: no WAF (nothing a visitor sends reaches a rule's target there, and the CRS took a script's name with
                  "Password" in it for an attack), a rate (sfp_assets) loose enough for the dozens a page load fetches at once, and
                  nothing in the error log or CrowdSec's access log
        the rest  the page and the API it reads its state with: the WAF, and a page rate (sfp_portal) whose refusals are not in the
                  error log, so CrowdSec's req-limit scenario never reads a page load as an attack
    """
    domain = _domain(portal['portal'])
    stem = 'sfp_signin'
    rules = accessrules.validate_rules(portal_rules(resources), 'http', None)
    r, burst = rate(SIGNIN_RATE)
    pr, pburst = rate(PORTAL_RATE)
    ar, aburst = rate(PORTAL_ASSET_RATE)
    verdict = [f'        if (${stem}_verdict = close) {{ return 444; }}', f'        if (${stem}_verdict != allow) {{ return 403; }}']
    waf = ['        modsecurity on;', '        modsecurity_rules_file @CONF@/modsec/_signin.conf;', '        modsecurity_transaction_id "$request_id";']
    proxy = ['        include @CONF@/common/proxy.conf;', '        include @CONF@/common/identity-off.conf;',
             '        include @CONF@/common/signin-proxy.conf;']
    out = [f'# the sign-in portal of this exit ({domain}): written by the edge controller. Who may reach it: whoever a sign-in rule could let in.',
           rule_blocks(stem, rules, lists), f'limit_req_zone $binary_remote_addr zone={stem}:5m rate={r};',
           f'limit_req_zone $binary_remote_addr zone=sfp_portal:5m rate={pr};',
           f'limit_req_zone $binary_remote_addr zone=sfp_assets:5m rate={ar};',
           'server {', '    listen 443 ssl;', '    http2 on;', f'    server_name {domain};',
           f'    ssl_certificate @CERTS@/{domain}/fullchain.pem;', f'    ssl_certificate_key @CERTS@/{domain}/key.pem;',
           '    set $sfe_resource "";', f'    set $sfe_verdict ${stem}_verdict;', f'    set $sfe_rule ${stem}_rule;', '    set $sfe_rkey "";',
           '    set $sfe_user "";', '    include @CONF@/common/server.conf;',
           '    # sign-in attempts: the WAF and the strict rate, its refusals logged (CrowdSec bans whoever keeps guessing)',
           f'    location ~ {SIGNIN_PATHS} {{', *verdict, *waf,
           f'        limit_req zone={stem} burst={burst} nodelay;', *proxy, '    }',
           '    # the portal\'s own files: fetched dozens at once by every page load. No WAF, a loose rate, never in CrowdSec\'s logs',
           f'    location ~ {PORTAL_ASSETS} {{', *verdict, '        limit_except GET { deny all; }', '        modsecurity off;',
           f'        limit_req zone=sfp_assets burst={aburst} nodelay;', '        limit_req_log_level info;',
           '        access_log @LOGS@/access.json sfe_json;', '        proxy_pass_request_body off;',
           '        proxy_set_header Content-Length "";', *proxy, '    }',
           '    # the page and the API it reads its state with: the WAF, and a page rate whose refusals CrowdSec does not read as an attack',
           '    location / {', *verdict, *waf,
           f'        limit_req zone=sfp_portal burst={pburst} nodelay;', '        limit_req_log_level info;', *proxy, '    }', '}',
           'server {', '    listen 80;', f'    server_name {domain};', '    set $sfe_resource "";', '    set $sfe_verdict "";',
           '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";', '    include @CONF@/common/acme.conf;',
           '    location / { return 301 https://$host$request_uri; }', '}']
    return '\n'.join(out) + '\n'


def portal_modsec_conf(portal: dict, now: int) -> str:
    """The portal's WAF: block, paranoia 1, and the password the portal is sent left out of what the rules look at (a strong
    password looks like an attack to the CRS)."""
    text = modsec_conf({'name': 'signin', 'domain': _domain(portal['portal']), 'protocol': 'https', 'waf_mode': 'block', 'paranoia': 1,
                        'rules': []}, now)
    return text + 'SecRuleUpdateTargetByTag "OWASP_CRS" "!ARGS:json.password"\n'


def stream_conf(res: dict, lists: dict, client: dict | None = None) -> str:
    """One TCP or UDP resource: its rules' flags and verdict, its upstream, and a server on its own port. A refused connection is
    passed to sfe_closed, whose one server is down, so nginx closes it at once. A private one (audience private) also refuses every
    address outside the client network (client), whatever the rules say: the firewall opens its port on the client interface only."""
    res = check_resource(res)
    client = _client(client)
    stem, name = var(res['name']), res['name']
    guard = res['audience'] == 'private'
    out = [f'# resource {name} ({res["protocol"]}, port {res["port"]}): written by the edge controller. Deny by default.',
           rule_blocks(stem, res['rules'], lists, 'none', stream=True, clients=res.get('clients'),
                       policy_layers=res.get('policy_layers'))]
    if res.get('targets'):
        out.append(upstream(stem, res, stream=True).rstrip('\n'))
    if guard:
        out += _guard(stem, client) if client else [f'map $remote_addr ${stem}_client {{ default 0; }}   # no client network here: nobody']
        out += [f'map "${{{stem}_client}}${{{stem}_verdict}}" ${stem}_pass {{', '    default sfe_closed;',
                f'    1allow {stem if res.get("targets") else "sfe_closed"};', '}']
    else:
        out += [f'map ${stem}_verdict ${stem}_pass {{', f'    default sfe_closed;', f'    allow {stem if res.get("targets") else "sfe_closed"};', '}']
    out += ['server {', f'    listen {res["port"]}{" udp" if res["protocol"] == "udp" else ""};', f'    set $sfe_resource {name};',
            f'    set $sfe_verdict ${stem}_verdict;', f'    set $sfe_rkey ${stem}_rkey;', f'    proxy_pass ${stem}_pass;',
            '    proxy_connect_timeout 5s;', '}']
    return '\n'.join(out) + '\n'


def modsec_conf(res: dict, now: int) -> str:
    """The resource's WAF: the package's recommended ModSecurity settings, then ours (the engine per resource, the audit log without
    bodies), then the CRS with the resource's paranoia level and anomaly thresholds, and its exclusions last."""
    res = check_resource(res)
    mode = waf_mode(res, now)
    p = res.get('paranoia', 1)
    lines = [f'# the WAF of resource {res["name"]}: written by the edge controller',
             f'Include {MODSEC_RECOMMENDED}',
             f'SecRuleEngine {"On" if mode == "block" else "DetectionOnly"}',
             *([f'# detect-until {int(res["detect_until"])}: past it the exit puts SecRuleEngine On back by itself'] if mode == 'detect' else []),
             'SecRequestBodyAccess On', 'SecResponseBodyAccess On',
             'SecResponseBodyMimeType text/plain text/html text/xml application/json',
             # owner's answer 17: never a request or response body in a log. A H Z: who and when, each rule that matched, the
             # end. No B (request headers: ModSecurity v3 cannot mask the Authorization or Cookie header), no C, I or J (request
             # bodies), no E (the response body), no F (response headers). H still carries what a rule matched, which can be part
             # of a body, so ModSecurity does not write the log itself: it posts each entry to the exit (AuditSink in exit.py),
             # which drops the matched values and the query string and writes the rest. Only transactions a rule matched.
             'SecAuditEngine RelevantOnly', 'SecAuditLogRelevantStatus "^$"', 'SecAuditLogParts AHZ',
             'SecAuditLogFormat JSON', 'SecAuditLogType HTTPS', 'SecAuditLog @AUDIT@',
             'SecDebugLogLevel 0', 'SecTmpDir @RUN@/tmp/modsec', 'SecDataDir @RUN@/tmp/modsec',
             f'SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level={p}"',
             'SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=5,setvar:tx.outbound_anomaly_score_threshold=4"',
             f'Include {CRS}/crs-setup.conf',
             f'Include {CRS}/plugins/*-config.conf', f'Include {CRS}/plugins/*-before.conf',
             f'Include {CRS}/rules/*.conf',
             f'Include {CRS}/plugins/*-after.conf']
    for x in sorted(set(res.get('exclusions') or [])):
        lines.append(f'SecRuleRemoveById {x}')
    return '\n'.join(lines) + '\n'


# ── what every exit has ──────────────────────────────────────────────
def main_conf() -> str:
    """nginx.conf: the parts every exit has, with the resources' files included. @...@ are filled in by the exit (render)."""
    return r"""# The exit's nginx: written by the edge controller, filled in by the exit. Every resource is a file of http/ or stream/.
@USER@
worker_processes auto;
pid @RUN@/nginx.pid;
error_log stderr warn;
error_log @LOGS@/error.log warn;
events { worker_connections 4096; }

http {
    server_tokens off;
    default_type application/octet-stream;
    client_body_temp_path @RUN@/tmp/body;
    proxy_temp_path @RUN@/tmp/proxy;
    client_max_body_size 100m;
    keepalive_timeout 65s;
    map_hash_bucket_size 128;
    server_names_hash_bucket_size 128;
    variables_hash_bucket_size 128;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve @GROUPS@;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:sfe_ssl:10m;
    ssl_session_tickets off;
    limit_req_status 429;
    limit_req_zone $binary_remote_addr zone=sfe__pin:2m rate=20r/m;
    include @CONF@/geoip.conf;
    include @CONF@/clock.conf;
    map $http_upgrade $sfe_connection { default upgrade; "" ""; }
    # the path asked for, as sent and without the query string: what the logs show (an error page's internal redirect changes $uri)
    map $request_uri $sfe_path { "~^(?<sfe_p>[^?]*)" $sfe_p; default "-"; }
    # where the sign-in sends a visitor: the portal, with the address to come back to, less the key signin-ask.conf put at its end
    map $upstream_http_location $sfe_portal {
        volatile;
        default $upstream_http_location;
        "~^(?<sfe_back>.*)%3Fsfe-rule%3D[0-9a-z]*(?<sfe_rest>&.*)?$" $sfe_back$sfe_rest;
    }
    # one JSON line per request: never the query string, a cookie or an Authorization header; the path is $sfe_path, without the query
    log_format sfe_json escape=json '{"time":"$time_iso8601","resource":"$sfe_resource","client":"$remote_addr","method":"$request_method",'
        '"host":"$host","path":"$sfe_path","status":$status,"bytes_in":$request_length,"bytes_out":$bytes_sent,'
        '"upstream_time":"$upstream_response_time","tls":"$ssl_protocol","group":"$ssl_curve","request_id":"$request_id",'
        '"country":"$sfe_country","asn":"$sfe_asn","asn_org":"$sfe_asn_org","verdict":"$sfe_verdict","rule":"$sfe_rule",'
        '"rule_key":"$sfe_rkey","user":"$sfe_user"}';
    # the same requests as CrowdSec's nginx parser reads them, still without the query string and with no referrer
    log_format sfe_crowdsec '$remote_addr - - [$time_local] "$request_method $sfe_path $server_protocol" $status $body_bytes_sent "-" "$http_user_agent"';
    # a request refused or dropped before nginx runs a server's set lines (a malformed one, plain http sent to 443, a visitor who leaves
    # halfway) is logged with these variables empty, and no set can change that: no warning for each. A server that lacks its set
    # lines is found by the tests instead (test_edge_compile.LogVariables)
    uninitialized_variable_warn off;
    access_log @LOGS@/access.json sfe_json;
    access_log @LOGS@/access.log sfe_crowdsec;

    include @CONF@/http/*.conf;

    # no name we serve: port 80 answers certificate checks and closes the rest; 443 refuses the handshake. Nothing to see, no name.
    server {
        listen 80 default_server;
        server_name _;
        set $sfe_resource "";          # the log's variables exist with no resource at all (a set anywhere declares them)
        set $sfe_verdict "";
        set $sfe_rule "";
        set $sfe_rkey "";
        set $sfe_user "";
        include @CONF@/common/acme.conf;
        location / { return 444; }
    }
    server {
        listen 443 ssl default_server;
        ssl_reject_handshake on;
    }
}

stream {
    include @CONF@/geoip-stream.conf;
    include @CONF@/clock.conf;
    log_format sfe_stream escape=json '{"time":"$time_iso8601","resource":"$sfe_resource","client":"$remote_addr","protocol":"$protocol",'
        '"status":$status,"bytes_in":$bytes_received,"bytes_out":$bytes_sent,"session_time":"$session_time",'
        '"country":"$sfe_country","asn":"$sfe_asn","asn_org":"$sfe_asn_org","verdict":"$sfe_verdict","rule_key":"$sfe_rkey"}';
    access_log @LOGS@/stream.json sfe_stream;
    upstream sfe_closed { server 127.0.0.1:9 down; }
    server {                           # never reached: it declares the log's variables when no TCP or UDP resource does
        listen unix:@RUN@/stream-none.sock;
        set $sfe_resource "";
        set $sfe_verdict "";
        set $sfe_rkey "";
        return "";
    }
    include @CONF@/stream/*.conf;
}
"""


WAF_READY_HEADER = 'X-SFE-Ready'
WAF_READY_STATUS = 403


def waf_ready_conf(port: int = WAF_READY_PORT) -> str:
    """http/_ready.conf: written by the exit itself when it renders a set (exit.render), not compiled here, so it is in every set
    whatever controller compiled it. A server on 127.0.0.1 only with one rule that ModSecurity must apply: a request with
    X-SFE-Ready: waf is answered 403 by ModSecurity (phase 1, before anything else), any other 404. `ready` asks it
    (exit.waf_answers): an nginx that runs without ModSecurity, or with its engine off, does not answer 403, and the release is
    not kept (issue #35). It logs nothing and posts nothing to the audit sink."""
    rule = (f'SecRule REQUEST_HEADERS:{WAF_READY_HEADER} "@streq waf" '
            f'"id:9475001,phase:1,deny,status:{WAF_READY_STATUS},nolog,noauditlog"')
    return '\n'.join([
        '# the exit\'s own: `ready` asks it whether ModSecurity is loaded and blocks (exit.waf_answers). 127.0.0.1 only',
        'server {', f'    listen 127.0.0.1:{port};', '    server_name _;', '    access_log off;',
        '    set $sfe_resource "";', '    set $sfe_verdict "";', '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";',
        '    modsecurity on;', "    modsecurity_rules '", '        SecRuleEngine On', '        SecAuditEngine Off', f'        {rule}', "    ';",
        '    location / { try_files /.sfe-none =404; }', '}', ''])


def common_files(peers: bool = False) -> dict[str, str]:
    """The pieces every server includes. peers: there are other exits to ask for a certificate token (acme_conf)."""
    errors = '\n'.join(f'error_page {c} /.sfe-error/{c}.html;' for c in CODES)
    tls_to_signin = ('proxy_ssl_protocols TLSv1.3;\n'
                     f'proxy_ssl_conf_command Groups {GROUPS.split("/")[0]}:X25519;\n')
    return {
        'common/errors.conf': '# the error pages, which name nothing (a location with an error_page of its own includes these again)\n'
                              f'{errors}\n',
        'common/server.conf': '# every resource\'s https server: its error pages and HSTS\n'
                              'include @CONF@/common/errors.conf;\n'
                              'location ^~ /.sfe-error/ { internal; alias @CONF@/errors/; }\n'
                              'add_header Strict-Transport-Security "max-age=31536000" always;\n',
        'common/private.conf': '# a private resource\'s servers on the client network: its error pages; no HSTS (its certificate is the exit\'s own,\n'
                               '# and plain http inside the tunnel stays usable)\n'
                               'include @CONF@/common/errors.conf;\n'
                               'location ^~ /.sfe-error/ { internal; alias @CONF@/errors/; }\n',
        'common/acme.conf': acme_conf(peers),
        'common/proxy.conf': '# what goes to a target: who asked (the identity headers are identity-on.conf\'s or identity-off.conf\'s)\n'
                             'proxy_http_version 1.1;\n'
                             'proxy_set_header Host $host;\n'
                             'proxy_set_header Upgrade $http_upgrade;\n'
                             'proxy_set_header Connection $sfe_connection;\n'
                             'proxy_set_header X-Forwarded-For $remote_addr;\n'
                             'proxy_set_header X-Forwarded-Proto $scheme;\n'
                             'proxy_set_header X-Forwarded-Host $host;\n'
                             'proxy_set_header X-Real-IP $remote_addr;\n'
                             'proxy_connect_timeout 5s;\n'
                             'proxy_read_timeout 300s;\n'
                             'proxy_next_upstream error timeout;\n',
        'common/identity-off.conf': '# never an identity header a visitor sent: an empty value is not passed on, and a header named here is\n'
                                    '# never copied from the request\n'
                                    + ''.join(f'proxy_set_header {h} "";\n' for h in IDENTITY),
        'common/identity-on.conf': '# the signed-in identity, from the sign-in\'s answer only (a resource that asked for it): what a visitor sent\n'
                                   '# in these headers is never copied\n'
                                   + ''.join(f'proxy_set_header {h} $sfe_{h.split("-")[1].lower()};\n' for h in IDENTITY),
        'common/signin-ask.conf': '# the question to the exit\'s Authelia (its auth-request endpoint): the request, never its body or credentials.\n'
                                  '# Last in the URL, after all the visitor sent: who the rule nginx picked asks for (Authelia\'s rules match that alone)\n'
                                  f'proxy_pass https://{SIGNIN}/api/authz/auth-request;\n'
                                  'proxy_pass_request_body off;\n'
                                  'proxy_http_version 1.1;\n'
                                  'proxy_set_header Content-Length "";\n'
                                  'proxy_set_header Connection "";\n'
                                  'proxy_set_header Host $host;\n'
                                  'proxy_set_header X-Original-Method $request_method;\n'
                                  f'proxy_set_header X-Original-URL https://$host$request_uri?{ASK}=$sfe_ask;\n'
                                  'proxy_set_header X-Forwarded-For $remote_addr;\n'
                                  'proxy_set_header X-Forwarded-Proto https;\n'
                                  'proxy_set_header X-Forwarded-Host $host;\n'
                                  'proxy_set_header Authorization "";\n'
                                  'proxy_set_header Proxy-Authorization "";\n'
                                  + ''.join(f'proxy_set_header {h} "";\n' for h in IDENTITY)
                                  + tls_to_signin
                                  + 'proxy_connect_timeout 3s;\nproxy_read_timeout 10s;\n',
        'common/signin-answer.conf': '# Authelia\'s answer: who it is (kept for the log, and for identity-on.conf), or where to sign in\n'
                                     'auth_request_set $sfe_user $upstream_http_remote_user;\n'
                                     'auth_request_set $sfe_groups $upstream_http_remote_groups;\n'
                                     'auth_request_set $sfe_name $upstream_http_remote_name;\n'
                                     'auth_request_set $sfe_email $upstream_http_remote_email;\n'
                                     'auth_request_set $sfe_signin $sfe_portal;\n'
                                     'error_page 401 =302 $sfe_signin;\n'
                                     'include @CONF@/common/errors.conf;\n',
        'common/signin-proxy.conf': '# the portal, to the exit\'s Authelia\n'
                                    f'proxy_pass https://{SIGNIN};\n'
                                    + tls_to_signin,
        'common/pin-ask.conf': '# the question to the exit\'s PIN/password service: never the request body or Authorization\n'
                               'proxy_pass http://127.0.0.1:@PIN_PORT@/check;\n'
                               'proxy_pass_request_body off;\n'
                               'proxy_http_version 1.1;\n'
                               'proxy_set_header Content-Length "";\n'
                               'proxy_set_header Connection "";\n'
                               'proxy_set_header X-Sfe-Resource $sfe_resource;\n'
                               'proxy_set_header X-Forwarded-Host $host;\n'
                               'proxy_set_header X-Forwarded-Proto $scheme;\n'
                               'proxy_set_header X-Original-URI $request_uri;\n'
                               'proxy_set_header X-Real-IP $remote_addr;\n'
                               'proxy_set_header Authorization "";\n'
                               'proxy_set_header Proxy-Authorization "";\n'
                               'proxy_connect_timeout 2s;\n'
                               'proxy_read_timeout 5s;\n',
        'common/pin-answer.conf': '# PIN/password check answer: redirect to /.sfe-pin on 401\n'
                                  'auth_request_set $sfe_signin $upstream_http_location;\n'
                                  'error_page 401 =302 $sfe_signin;\n'
                                  'include @CONF@/common/errors.conf;\n',
        'common/pin-page.conf': '# the PIN/password prompt page and submission handler\n'
                                'proxy_pass http://127.0.0.1:@PIN_PORT@/form$is_args$args;\n'
                                'proxy_http_version 1.1;\n'
                                'proxy_set_header Connection "";\n'
                                'proxy_set_header X-Sfe-Resource $sfe_resource;\n'
                                'proxy_set_header X-Forwarded-Host $host;\n'
                                'proxy_set_header X-Forwarded-Proto $scheme;\n'
                                'proxy_set_header X-Real-IP $remote_addr;\n'
                                'proxy_set_header Authorization "";\n'
                                'proxy_set_header Proxy-Authorization "";\n'
                                'proxy_connect_timeout 2s;\n'
                                'proxy_read_timeout 5s;\n',
    }


def error_pages(display_name: str = '') -> dict[str, str]:
    """errors/<code>.html (served as /.sfe-error/<code>.html): plain pages with no product name. With a display name set, it is the page's only name; with
    none, there is no name at all (white-label, owner's answer 19)."""
    name = html.escape(display_name or '')
    out = {}
    for code, text in CODES.items():
        title = f'{text} · {name}' if name else text
        out[f'errors/{code}.html'] = (
            '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{title}</title><style>body{{font:16px/1.5 system-ui,sans-serif;margin:15vh auto;max-width:32rem;padding:0 1rem;color:#222}}'
            'p{color:#666}</style></head>\n'
            f'<body><h1>{text}</h1><p>{code}</p>' + (f'<p>{name}</p>' if name else '') + '</body></html>\n')
    return out


# ── nftables ─────────────────────────────────────────────────────────
def gate(resources: list[dict], lists: dict) -> tuple[list[str], list[str]] | None:
    """The only addresses any rule of these resources could let through, as (IPv4, IPv6) networks; None when some allow names any,
    a country or an ASN (nftables cannot tell those), so nothing can be dropped before nginx."""
    nets: list[str] = []
    for res in resources:
        if (res.get('audience') or 'public') == 'private':
            continue                                     # served on the client network only: nothing of it is on the public ports
        for r in res.get('rules') or []:
            if r['action'] not in accessrules.ALLOWS:
                continue
            if (r.get('match') or {}).get('device') or (r.get('match') or {}).get('user'):
                continue                                 # remote devices come in on the client interface, never through the gate
            src = (r.get('match') or {}).get('source') or ['any']
            if 'any' in src:
                return None
            n, ccs, asns = _source_parts(src, lists)
            if ccs or asns:
                return None
            nets += n
    v4 = [str(x) for x in ipaddress.collapse_addresses(ipaddress.ip_network(n) for n in nets if ':' not in n)]
    v6 = [str(x) for x in ipaddress.collapse_addresses(ipaddress.ip_network(n) for n in nets if ':' in n)]
    return v4, v6


def nft_ruleset(cfg: dict) -> str:
    """The exit's own table (inet storageforge_edge_exit), deny by default in and through, and out on the edge network:

        input    what the exit opened; the operator's bans and CrowdSec's dropped; 80 from anyone; 443 and the stream ports from the addresses some
                 rule could let through (all of them when a rule allows any, a country or an ASN); the edge network's WireGuard
                 port; on the edge interface only replies, and echo requests from its peers at a limited rate (the path probe); the rest counted, logged at a limited rate and dropped
        output   on the edge interface only to its resources' targets (the site connectors' address and port), the controller
                 when it is reached over it, and echo requests (the path probe); the rest counted, logged and dropped. Elsewhere out is open: certificates, DB-IP,
                 CrowdSec's hub and the controller over the internet all need it
        forward  nothing, but one flow when the controller is on the edge network: the sites this exit relays (relay) to the
                 controller's API (controller_net), and its answers, on the edge interface only; and, for a relay of the edge
                 network's paths (relay_udp, edgepath.relay_nft), each allocation's one flow: UDP to its port rewritten to the
                 callee's endpoint and from the exit's own address, passed under a rate per source, with its replies. The exit
                 proxies, it never routes anything else

    With the controller on the edge network and no other way to it in use (api_only, its API port), the controller's API is reached
    on the edge interface alone: that port is dropped on every other interface.

    With a client network (remote devices, cfg['clients']): its addresses come in on its interface only (anything else claiming one
    is dropped); a packet from a device to any address but the exit's client address is dropped as it comes in (prerouting, before
    routing: device_egress), so nothing it sends is forwarded or reaches the exit's other addresses; on that interface only the
    exit's own client address is reached, on 53 (its DNS), 80 and 443 (the private HTTP
    resources) and the private TCP and UDP resources' ports; the rest a device sends is counted (dropped_devices), logged and dropped,
    and whatever a device sends through the exit (the internet, a LAN, the edge network) is counted (device_egress), logged and
    dropped in forward: no egress, whatever the device's own configuration says. The exit opens nothing towards a device.

    Every drop is counted, logged at a limited rate, and its address noted in the table's own drop sets (drops.py), which the exit
    ships to the controller with its status.

    With other exits (cfg['peers']: their edge network addresses and the ports they may reach here), those come in on the edge
    interface from those addresses only; what this exit reaches of theirs is in targets.

    cfg: {iface, wg_port, gate: (v4, v6) | None, stream: [(proto, port)], targets: [(address, port)], controller: [(address, port)],
          peers: {addresses, tcp: [port], udp: [port]} or None,
          controller_net: (address, port) | None, relay: [site address], api_only: port | None,
          banned: [address or network]: the operator's bans from the controller (a ban-set plan), on every exit,
          clients: {iface, address, range, port, tcp: [port], udp: [port]} or None,
          dns: {port, primary: (address, port)} or None: the exit is a nameserver (exitdns.py): its port from anyone (53 outside), NOTIFY
          in from the hidden primary on the edge interface, and zone transfers out to it there,
          dns_public: the remote devices' encrypted DNS is published (devicedns.py): 853 from anyone, and 443 from anyone too, since a
          device asks from wherever it is and nftables cannot tell its DoH from a resource on 443 (the resources there stay gated by
          their nginx rules); the stream ports keep their gate,
          workers: {exit, worker} or None: the workers network's two addresses (compile_workers.py), when the exit runs workers,
          relay_udp: [allocation] from a verified exit/relay-udp.json (edgepath.py), or none}
    """
    iface = cfg.get('iface') or 'sfe-00000000'
    if not re.fullmatch(r'sfe-[0-9a-f]{8}', iface):
        raise CompileError(f'{iface!r} is not an edge interface name')
    cl = cfg.get('clients')
    if cl:
        if not re.fullmatch(r'sfc-[0-9a-f]{8}', str(cl.get('iface') or '')):
            raise CompileError(f'{cl.get("iface")!r} is not a client interface name')
        c_addr, c_range = str(ipaddress.IPv4Address(cl['address'])), str(ipaddress.IPv4Network(cl['range']))
        c_tcp = sorted({int(p) for p in cl.get('tcp') or [] if 1 <= int(p) <= 65535} | {53, 80, 443})
        c_udp = sorted({int(p) for p in cl.get('udp') or [] if 1 <= int(p) <= 65535} | {53})
        c_if = cl['iface']
    L = [f'# the exit\'s firewall: written by the edge controller. Deny by default in, through, and out on {iface}.',
         f'table inet {TABLE}', f'delete table inet {TABLE}', f'table inet {TABLE} {{',
         '\tcounter dropped_in { comment "in: nothing allowed it" }', '\tcounter dropped_out { comment "out on the edge network: not a target" }',
         '\tcounter dropped_forward { comment "through: the exit never routes" }', '\tcounter crowdsec_dropped { comment "banned by CrowdSec" }',
         '\tcounter banned_dropped { comment "banned by the operator" }',
         *(['\tcounter dropped_devices { comment "in from a remote device: not the proxy or its DNS" }',
            '\tcounter device_egress { comment "through, from a remote device: never" }'] if cl else []),
         '\tset crowdsec_v4 { type ipv4_addr; flags timeout; }', '\tset crowdsec_v6 { type ipv6_addr; flags timeout; }', *drops.set_lines(),
         edgepath.echo_set_line(), edgepath.echo_set_line(edgepath.PUB_ECHO_SET)]
    w = cfg.get('workers')
    from . import compile_workers as cw
    worker = str(ipaddress.IPv4Address(w['worker'])) if isinstance(w, dict) else cw.DEFAULT_WORKER_ADDR
    # relayed: from the internet only, never from a remote device's interface or the worker container, and never from a banned source
    relay = edgepath.relay_nft(cfg.get('relay_udp'), iface, (c_if,) if cl else (), (worker,),
                               (('ip', 'banned_v4'), ('ip6', 'banned_v6'), ('ip', 'crowdsec_v4'), ('ip6', 'crowdsec_v6')))
    L += relay['decl']
    banned = [ipaddress.ip_network(str(b), strict=False) for b in cfg.get('banned') or []]
    for fam in (4, 6):
        els = [str(n) for n in ipaddress.collapse_addresses(n for n in banned if n.version == fam)]
        L.append(f'\tset banned_v{fam} {{ type ipv{fam}_addr; flags interval; auto-merge;' + (f' elements = {{ {", ".join(els)} }}' if els else '') + ' }')
    g = cfg.get('gate')
    if g is not None:
        for fam, els in ((4, g[0]), (6, g[1])):
            L.append(f'\tset allowed_v{fam} {{ type ipv{fam}_addr; flags interval; auto-merge;' + (f' elements = {{ {", ".join(els)} }}' if els else '') + ' }')
    dns = cfg.get('dns')
    if dns:
        d_port = int(dns['port'])
        d_addr, d_pport = str(ipaddress.ip_address(dns['primary'][0])), int(dns['primary'][1])
        d_fam = 'ip6' if ':' in d_addr else 'ip'
    L += ['\tchain input {', '\t\ttype filter hook input priority filter; policy drop;', '\t\tiif "lo" accept',
          '\t\tct state invalid counter name "dropped_in" drop', '\t\tct state established,related accept',
          *([f'\t\tiifname "{iface}" {d_fam} saddr {d_addr} udp dport {d_port} counter accept comment "NOTIFY from the hidden primary"']
            if dns else []),
          *_peer_in_lines(iface, cfg.get('peers')),
          *_worker_in_lines(cfg.get('workers')),
          edgepath.echo_in_line(iface),
          f'\t\tiifname "{iface}" counter name "dropped_in" drop comment "the edge network: replies only"',
          *([f'\t\tiifname != "{c_if}" ip saddr {c_range} counter name "dropped_in" drop comment "the client network comes in on its interface only"',
             f'\t\tiifname "{c_if}" ip daddr {c_addr} tcp dport {{ {", ".join(map(str, c_tcp))} }} counter accept comment "remote devices: the proxy and its DNS"',
             f'\t\tiifname "{c_if}" ip daddr {c_addr} udp dport {{ {", ".join(map(str, c_udp))} }} counter accept comment "remote devices: the proxy and its DNS"',
             f'\t\tiifname "{c_if}" ip daddr {c_addr} icmp type echo-request limit rate 10/second accept',
             f'\t\tiifname "{c_if}" limit rate {LOG_RATE} log prefix "edge-exit drop device: " level warn',
             *drops.update_lines('in', f'iifname "{c_if}" '),
             f'\t\tiifname "{c_if}" counter name "dropped_devices" drop'] if cl else []),
          '\t\tip saddr @banned_v4 counter name "banned_dropped" drop', '\t\tip6 saddr @banned_v6 counter name "banned_dropped" drop',
          '\t\tip saddr @crowdsec_v4 counter name "crowdsec_dropped" drop', '\t\tip6 saddr @crowdsec_v6 counter name "crowdsec_dropped" drop',
          '\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept',
          # echo from each source under its own limit, so no one sender (or flood) can use up the pings a caller sends before it
          # tries its direct path again (edgepath: the underlay ping)
          f'\t\ticmp type echo-request update @{edgepath.PUB_ECHO_SET} {{ ip saddr limit rate {edgepath.ECHO_RATE} }} counter accept '
          'comment "echo, 10 a second from each source"',
          '\t\ticmp type { destination-unreachable, time-exceeded } limit rate 10/second accept',
          '\t\ttcp dport 80 counter accept comment "http: certificates and the redirect to https"']
    ports = [('tcp', 443)] + sorted(set((p, int(n)) for p, n in cfg.get('stream') or []))
    for proto, port in ports:
        if g is None or (cfg.get('dns_public') and (proto, port) == ('tcp', 443)):
            L.append(f'\t\t{proto} dport {port} counter accept')
        else:
            L.append(f'\t\tip saddr @allowed_v4 {proto} dport {port} counter accept')
            L.append(f'\t\tip6 saddr @allowed_v6 {proto} dport {port} counter accept')
    if dns:
        for proto in ('udp', 'tcp'):
            L.append(f'\t\t{proto} dport {d_port} counter accept comment "the nameserver (53 outside)"')
    if cfg.get('dns_public'):
        L.append(f'\t\ttcp dport {DNS_DOT_PORT} counter accept comment "the remote devices\' DNS over TLS, published: each needs its device\'s token"')
    wg = cfg.get('wg_port')
    if wg:
        L.append(f'\t\tudp dport {int(wg)} counter accept comment "the edge network\'s WireGuard"')
    for port in sorted(set([int(p) for p in cfg.get('devices_wg') or []] + ([int(cl['port'])] if cl and cl.get('port') else []))):
        L.append(f'\t\tudp dport {int(port)} counter accept comment "remote devices\' WireGuard"')
    L += [f'\t\tlimit rate {LOG_RATE} log prefix "edge-exit drop in: " level warn', *drops.update_lines('in'), '\t\tcounter name "dropped_in" drop', '\t}',
          '\tchain output {', '\t\ttype filter hook output priority filter; policy accept;', '\t\toif "lo" accept',
          '\t\tct state established,related accept',
          *([f'\t\toifname "{c_if}" counter name "dropped_out" drop comment "the exit opens nothing towards a device"'] if cl else [])]
    api_only = cfg.get('api_only')
    if api_only:
        L.append(f'\t\toifname != "{iface}" tcp dport {int(api_only)} counter name "dropped_out" drop '
                 'comment "the controller\'s API: over the edge network only"')
    for addr, port in sorted(set((str(ipaddress.ip_address(a)), int(p)) for a, p in cfg.get('targets') or [])):
        fam = 'ip6' if ':' in addr else 'ip'
        L.append(f'\t\toifname "{iface}" {fam} daddr {addr} tcp dport {port} counter accept comment "a target"')
        L.append(f'\t\toifname "{iface}" {fam} daddr {addr} udp dport {port} counter accept comment "a target"')
    for addr, port in sorted(set((str(ipaddress.ip_address(a)), int(p)) for a, p in cfg.get('controller') or [])):
        fam = 'ip6' if ':' in addr else 'ip'
        L.append(f'\t\toifname "{iface}" {fam} daddr {addr} tcp dport {port} counter accept comment "the edge controller"')
    if dns:
        for proto in ('tcp', 'udp'):
            L.append(f'\t\toifname "{iface}" {d_fam} daddr {d_addr} {proto} dport {d_pport} counter accept comment "zone transfers from the hidden primary"')
    L += [edgepath.echo_out_line(iface),
          f'\t\toifname "{iface}" limit rate {LOG_RATE} log prefix "edge-exit drop out: " level warn', *drops.update_lines('out', f'oifname "{iface}" '),
          f'\t\toifname "{iface}" counter name "dropped_out" drop', '\t}',
          *(['\tchain prerouting {', '\t\ttype filter hook prerouting priority raw; policy accept;',
             f'\t\tiifname "{c_if}" ip daddr != {c_addr} limit rate {LOG_RATE} log prefix "edge-exit device egress: " level warn',
             f'\t\tiifname "{c_if}" ip daddr != {c_addr} counter name "device_egress" drop comment "a remote device reaches the proxy only: '
             'no egress, whether or not this namespace forwards"',
             f'\t\tiifname "{c_if}" meta nfproto ipv6 counter name "device_egress" drop', '\t}'] if cl else []),
          *relay['chains'],
          '\tchain forward {', '\t\ttype filter hook forward priority filter; policy drop;',
          *_relay_lines(iface, cfg), *relay['forward'],
          *([f'\t\tiifname "{c_if}" limit rate {LOG_RATE} log prefix "edge-exit device egress: " level warn',
             f'\t\tiifname "{c_if}" counter name "device_egress" drop comment "a remote device reaches services, never networks: no egress"']
            if cl else []),
          f'\t\tlimit rate {LOG_RATE} log prefix "edge-exit drop through: " level warn', '\t\tcounter name "dropped_forward" drop', '\t}', '}']
    return '\n'.join(L) + '\n'


def _peer_in_lines(iface: str, peers: dict | None) -> list[str]:
    """On the edge interface, from the other exits only: the ports they probe (443 and the TCP resources'), their questions for a
    certificate token (PEER_ACME_PORT) and the resources passed on to them (relay ports, TCP and UDP)."""
    if not peers or not peers.get('addresses'):
        return []
    out = []
    for fam, ver in (('ip', 4), ('ip6', 6)):
        addrs = sorted({str(ipaddress.ip_address(a)) for a in peers['addresses'] if ipaddress.ip_address(a).version == ver},
                       key=ipaddress.ip_address)
        if not addrs:
            continue
        for proto in ('tcp', 'udp'):
            ports = sorted({int(p) for p in peers.get(proto) or [] if 1 <= int(p) <= 65535})
            if ports:
                out.append(f'\t\tiifname "{iface}" {fam} saddr {{ {", ".join(addrs)} }} {proto} dport {{ {", ".join(map(str, ports))} }} counter accept '
                           'comment "the other exits: probes, certificate tokens, resources passed on"')
    return out


def _worker_in_lines(workers: dict | None) -> list[str]:
    """From the worker container (its address on the workers network, which only it and this exit are on) to this exit's
    workers address: its origins, its outbound hosts and its forwarded Durable Object calls (compile_workers' ports), nothing else."""
    if not workers:
        return []
    from . import compile_workers as cw
    if not isinstance(workers, dict):      # firewall.json as the controller wrote it (True): the exit fills in its addresses
        workers = {'worker': cw.DEFAULT_WORKER_ADDR, 'exit': cw.DEFAULT_EXIT_ADDR}
    w, e = str(ipaddress.IPv4Address(workers['worker'])), str(ipaddress.IPv4Address(workers['exit']))
    return [f'\t\tip saddr {w} ip daddr {e} tcp dport {cw.ORIGIN_PORT}-{cw.EGRESS_PORT + cw.MAX_EGRESS - 1} counter accept '
            'comment "the worker container: its origins, outbound hosts and Durable Object calls"']


def _relay_lines(iface: str, cfg: dict) -> list[str]:
    ctl, sites = cfg.get('controller_net'), sorted({str(ipaddress.IPv4Address(a)) for a in cfg.get('relay') or []})
    if not ctl or not sites:
        return []
    addr, port = str(ipaddress.IPv4Address(ctl[0])), int(ctl[1])
    els = ', '.join(sites)
    return [f'\t\tiifname "{iface}" oifname "{iface}" ip saddr {{ {els} }} ip daddr {addr} tcp dport {port} counter accept '
            'comment "its sites to the controller\'s API, relayed"',
            f'\t\tiifname "{iface}" oifname "{iface}" ip saddr {addr} ip daddr {{ {els} }} tcp sport {port} ct state established counter accept '
            'comment "the controller\'s answers to its sites"']


def lockdown_ruleset(boot: dict | None = None) -> str:
    """What the exit loads before its first bundle: nothing in but replies; out open (it has to reach its controller). boot: a
    token's join information (tokens.py, sfe2), when it enrols over the edge network: the edge network's port is open too, for the
    controller to call it, and the controller's API is reached on the edge interface only."""
    if boot:
        ctl = (boot['c']['a'], int(boot['c']['p']))
        return nft_ruleset({'iface': boot['i'], 'wg_port': int(boot['l']), 'gate': ([], []), 'stream': [], 'targets': [], 'controller': [ctl],
                            'api_only': ctl[1]})
    return nft_ruleset({'iface': 'sfe-00000000', 'gate': ([], []), 'stream': [], 'targets': [], 'controller': []})


# ── Authelia ─────────────────────────────────────────────────────────
def authelia_access_control(resources: list[dict]) -> dict:
    """Authelia's access_control for the resources' users and groups: default_policy deny, and per domain one two_factor rule for each
    set of people its rules ask for, matched by the key nginx puts at the end of the URL (_ask_key) and by nothing else."""
    rules = []
    for res in sorted(resources, key=lambda r: r['name']):
        if res['protocol'] not in HTTP_PROTOCOLS:
            continue
        for key, subject in sorted({_ask_key(s): s for s in _asks(res).values()}.items()):
            rules.append({'domain': [res['domain']], 'resources': [rf'\?{ASK}={key}$'], 'policy': 'two_factor',
                          **({'subject': subject} if subject else {})})
    return {'default_policy': 'deny', 'rules': rules}


def _asks(res: dict) -> dict[int, list[list[str]]]:
    """Per rule (1-based) that can end in a sign-in, its own or a policy layer's: who may pass, as Authelia's subject (the outer list is
    or, each inner one and); empty is anyone who signed in. Every layer must be met: its users and groups are asked for together with
    (and not instead of) the resource's own."""
    login = res.get('login') or 'none'
    layer_who = [who for who in (layer_subject(x.get('rules') or [], x.get('name') or 'policy') for x in res.get('policy_layers') or [])
                 if who is not None]
    out = {}
    for i, r in enumerate(res.get('rules') or [], 1):
        verdict = verdict_of(r, login)
        if verdict == 'login' or (verdict == 'allow' and layer_who):
            sets = [s for s in (*layer_who, _subjects(r)) if s]
            out[i] = [list(dict.fromkeys(x)) for x in itertools.product(*sets)] if sets else []
    return out


def _ask_key(subject: list[list[str]]) -> str:
    """A name for a set of people: the same people give the same key whatever the rule's number, so while a new set of files is swapped
    in, a key means the same to an nginx and an Authelia that are one set apart, or nothing."""
    if not subject:
        return 'any'
    return hashlib.sha256(json.dumps(sorted(sorted(x) for x in subject)).encode()).hexdigest()[:32]


def _subjects(r: dict) -> list[str]:
    m = r.get('match') or {}
    return [f'user:{u}' for u in m.get('users') or []] + [f'group:{g}' for g in (m.get('groups') or []) + (r.get('groups') or [])]


def layer_subject(rules: list[dict], name: str = 'policy') -> list[str] | None:
    """Who a policy layer's sign-in rules let in: None when the layer asks for no sign-in. Its sign-in rules must all name the same
    users and groups: the sign-in service is not told which of them matched, so with two it would let one rule's users in by the other."""
    asks = [r for r in rules if _policy_verdict_of(r) == 'login']
    if not asks:
        return None
    if len({_subject(r) for r in asks}) > 1:
        raise CompileError(f'{name}: its sign-in rules name different users or groups. A policy layer can ask for one set of them: put '
                           'them in one rule, or use the rules of each service')
    return _subjects(asks[0])


def _subject(r: dict) -> tuple:
    m = r.get('match') or {}
    return (tuple(sorted(m.get('users') or [])), tuple(sorted((m.get('groups') or []) + (r.get('groups') or []))))


def authelia_yaml(ac: dict) -> str:
    """access_control as YAML (JSON is YAML: one dump, no YAML library needed)."""
    return '# Authelia access_control for the exit\'s resources: written by the edge controller. Deny by default.\n' + \
        json.dumps({'access_control': ac}, indent=2, sort_keys=True) + '\n'


# ── findings ─────────────────────────────────────────────────────────
def findings(res: dict, lists: dict) -> list[dict]:
    """What wants a look on one resource: the shared engine's findings (public to everyone, allow-no-login on more than one path,
    shadowed rules, empty lists), and the exit's: no allow at all, a sign-in with no portal on the exit, GeoIP that fails closed,
    and policy layers whose sign-ins cannot be asked together."""
    rules = res.get('rules') or []
    out = accessrules.findings(f'edge:{res["name"]}', rules, lists)
    if not any(r['action'] in accessrules.ALLOWS for r in rules):
        out.insert(0, {'level': 'note', 'rule': None, 'code': 'nobody', 'text': 'deny by default: no rule allows anyone, so it serves nobody'})
    try:
        authelia_access_control([{**res, 'protocol': res.get('protocol') or 'https', 'domain': res.get('domain') or 'x.invalid'}])
    except CompileError as exc:
        out.append({'level': 'warn', 'rule': None, 'code': 'signin-blind', 'text': str(exc).split(': ', 1)[-1]})
    login = res.get('login') or 'none'
    for finding in out:
        i = finding['rule']
        if finding['code'] == 'public' and verdict_of(rules[i - 1], login) == 'login':
            finding['text'] = f'rule {i} accepts any source address but requires sign-in'
        elif finding['code'] == 'public' and verdict_of(rules[i - 1], login) == 'pin':
            finding['text'] = f'rule {i} accepts any source address but requires a PIN or password'
    for i, r in enumerate(rules, 1):
        m = r.get('match') or {}
        if verdict_of(r, login) == 'login' and not res.get('signin'):
            out.append({'level': 'warn', 'rule': i, 'code': 'no-portal',
                        'text': f'rule {i} needs a sign-in, and the exit has no sign-in portal yet (Settings: sign-in portal): it '
                                'refuses (403) until it has one'})
        if verdict_of(r, login) == 'pin' and not res.get('pin_configured'):
            out.append({'level': 'warn', 'rule': i, 'code': 'no-pin',
                        'text': f'rule {i} requires a PIN or password, and none is set on this resource yet: it refuses (403) until one is set'})
        if r['action'] == 'deny' and (m.get('country') or m.get('asn')):
            out.append({'level': 'note', 'rule': i, 'code': 'geo-closed',
                        'text': f'rule {i} denies by country or network: an address the GeoIP databases do not know is denied by it too'})
        if m.get('crowdsec') == 'banned' and r['action'] != 'deny':
            out.append({'level': 'warn', 'rule': i, 'code': 'crowdsec-banned',
                        'text': f'rule {i} matches addresses CrowdSec banned: the exit drops those before nginx, so it never matches'})
    return out


def access_summary(rules: list[dict], login: str = 'none') -> str:
    """The one line a resource's page and plan show about who it serves."""
    allows = [r for r in rules if r['action'] in accessrules.ALLOWS]
    if not allows:
        return 'deny by default: no rule allows anyone yet, so it serves nobody'
    verdicts = [verdict_of(r, login) for r in allows]
    if all(v == 'login' for v in verdicts):
        return f'{len(rules)} rule{"" if len(rules) == 1 else "s"}, sign-in required, then deny'
    if all(v == 'pin' for v in verdicts):
        return f'{len(rules)} rule{"" if len(rules) == 1 else "s"}, PIN/password required, then deny'
    if all(v in ('login', 'pin') for v in verdicts):
        return f'{len(rules)} rule{"" if len(rules) == 1 else "s"}, sign-in or PIN required, then deny'
    public = any('any' in ((r.get('match') or {}).get('source') or []) and verdict_of(r, login) == 'allow' for r in allows)
    return (f'{len(rules)} rule{"" if len(rules) == 1 else "s"}, then deny' + (': public to everyone' if public else ''))


def digest(files: dict[str, str]) -> str:
    """A short fingerprint of a set of files, for the page and the plan's diff."""
    h = hashlib.sha256()
    for k in sorted(files):
        h.update(k.encode() + b'\0' + files[k].encode() + b'\0')
    return h.hexdigest()[:16]
