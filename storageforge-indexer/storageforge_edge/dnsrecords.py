"""DNS records as the edge controller keeps them, checks them, reads them from a zone file or a zone transfer, and writes them out
again (the SF Edge design, "DNS: domains, records and certificates"). Pure: no database, no network but the zone transfer asked for.

An rrset is a dict:

    {'name': '@' | 'www' | '_acme-challenge.pve',      relative to its zone, lower case ('@' is the zone's own name)
     'type': 'A' | 'AAAA' | 'CNAME' | 'ALIAS' | 'MX' | 'TXT' | 'CAA' | 'SRV' | 'NS' | 'PTR' | 'SSHFP' | 'TLSA' | 'HTTPS' | 'SVCB',
     'ttl': 60 to 604800,
     'values': ['192.0.2.1', ...]}                       each in its presentation form, names absolute (with the final dot), sorted

The values are what a zone file and PowerDNS's API both write, so they pass to a provider, a zone file and the hidden primary as
they are. dnspython parses and prints each one, so what is kept is the canonical form of what was typed: two spellings of one record
are one record. ALIAS (an address taken from another name, at the zone's apex too) is not a DNS type: it is one name, kept as
such, and only a host that knows it takes it (dnsproviders' capabilities).

check_zone() looks at a zone's rrsets together: a CNAME alone at its name and never at the apex, MX, NS and SRV targets that are
names (not addresses) and not CNAMEs, and CAA that would keep Let's Encrypt from issuing for a name this controller gets a
certificate for.
"""
from __future__ import annotations

import re

import dns.exception
import dns.name
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.tsigkeyring
import dns.zone

TYPES = ('A', 'AAAA', 'CNAME', 'ALIAS', 'MX', 'TXT', 'CAA', 'SRV', 'NS', 'PTR', 'SSHFP', 'TLSA', 'HTTPS', 'SVCB')
NAMED = {'CNAME': 0, 'ALIAS': 0, 'NS': 0, 'PTR': 0, 'MX': 1, 'SRV': 3}     # the field of each that is a host name
MIN_TTL, MAX_TTL, DEFAULT_TTL = 60, 604800, 3600
MAX_VALUES = 100
MAX_RRSETS = 5000
LETSENCRYPT = 'letsencrypt.org'
LABEL = re.compile(r'(\*|_?[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)')
ZONE = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?')


class RecordError(ValueError):
    """A record, a zone or a zone file that is refused. The text says why, for a person."""


def zone_name(text) -> str:
    """A zone's name, lower case and without the final dot: example.com, home.example.com, 168.192.in-addr.arpa."""
    z = str(text or '').strip().lower().rstrip('.')
    if not ZONE.fullmatch(z):
        raise RecordError(f'{str(text)[:80]!r} is not a domain name, such as example.com')
    return z


def relative(name, zone: str) -> str:
    """A name inside zone as it is kept: '@' for the zone itself, else the labels left of it, lower case. Takes it relative or
    absolute (with the final dot, or a name that ends in the zone)."""
    n = str(name if name is not None else '').strip().lower()
    if n in ('', '@', zone + '.', zone):
        return '@'
    if n.endswith('.'):
        if not n.endswith('.' + zone + '.'):
            raise RecordError(f'{n} is not inside {zone}')
        n = n[:-len(zone) - 2]
    elif n.endswith('.' + zone):
        n = n[:-len(zone) - 1]
    labels = n.split('.')
    if any(not LABEL.fullmatch(lb) for lb in labels) or len(n) + len(zone) > 252:
        raise RecordError(f'{str(name)[:80]!r} is not a name: letters, digits, - and _ in labels of at most 63, * alone as the first')
    if '*' in labels[1:]:
        raise RecordError('a * is the first label of a name only')
    return n


def fqdn(name: str, zone: str) -> str:
    """The absolute name, with the final dot."""
    return f'{zone}.' if name == '@' else f'{name}.{zone}.'


def _value(rtype: str, text: str, zone: str) -> str:
    text = str(text).strip()
    if not text or len(text) > 4000 or any(c in text for c in '\n\r\x00'):
        raise RecordError(f'a {rtype} value is one line of at most 4000 characters')
    if rtype == 'ALIAS':
        target = text.lower()
        target = target if target.endswith('.') else f'{target}.{zone}.' if '.' not in target else target + '.'
        if not ZONE.fullmatch(target.rstrip('.')):
            raise RecordError(f'an ALIAS is a host name: {text[:80]!r}')
        return target
    if rtype == 'TXT' and not text.startswith('"'):
        # typed as a person reads it (v=spf1 -all): one string, cut in pieces of 255 as DNS keeps them
        raw = text.replace('\\', '\\\\').replace('"', '\\"')
        text = ' '.join(f'"{raw[i:i + 255]}"' for i in range(0, len(raw), 255))
    try:
        rd = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), text, origin=dns.name.from_text(zone + '.'),
                                 relativize=False)
    except (dns.exception.DNSException, ValueError, TypeError) as exc:
        raise RecordError(f'{rtype} {text[:80]!r}: {exc}') from None
    return rd.to_text()


def check_rrset(zone: str, name, rtype, ttl, values) -> dict:
    """One rrset, checked and in its kept form."""
    zone = zone_name(zone)
    rtype = str(rtype or '').upper()
    if rtype not in TYPES:
        raise RecordError(f'the type is one of {", ".join(TYPES)}')
    rel = relative(name, zone)
    if ttl is None or ttl == '':
        ttl = DEFAULT_TTL
    if type(ttl) is not int:
        try:
            ttl = int(str(ttl))
        except ValueError:
            raise RecordError('the TTL is a whole number of seconds') from None
    if not MIN_TTL <= ttl <= MAX_TTL:
        raise RecordError(f'the TTL is {MIN_TTL} to {MAX_TTL} seconds')
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list) or not values or len(values) > MAX_VALUES:
        raise RecordError(f'an rrset has 1 to {MAX_VALUES} values')
    out = sorted({_value(rtype, v, zone) for v in values})
    if rtype in ('CNAME', 'ALIAS') and len(out) > 1:
        raise RecordError(f'{fqdn(rel, zone)} has one {rtype}, not {len(out)}')
    return {'name': rel, 'type': rtype, 'ttl': ttl, 'values': out}


def key(rr: dict) -> tuple[str, str]:
    return rr['name'], rr['type']


def _host_of(rr: dict, value: str) -> str | None:
    i = NAMED.get(rr['type'])
    if i is None:
        return None
    parts = value.split()
    return parts[i].lower() if len(parts) > i else None


def _is_address(host: str) -> bool:
    return bool(re.fullmatch(r'[0-9.]+\.?|[0-9a-f:]+', host.rstrip('.')))


def check_zone(zone: str, rrsets: list[dict], cert_names=()) -> list[dict]:
    """[{level: 'crit' | 'warn', name, type, text}] for the zone as a whole. crit refuses the plan; warn is shown. cert_names: the
    names (absolute, no final dot) this controller gets certificates for in the zone, for the CAA check."""
    zone = zone_name(zone)
    out = []
    by_name: dict[str, set] = {}
    for rr in rrsets:
        by_name.setdefault(rr['name'], set()).add(rr['type'])
    if len(rrsets) > MAX_RRSETS:
        out.append({'level': 'crit', 'name': '@', 'type': '', 'text': f'a zone has at most {MAX_RRSETS} rrsets here'})
    seen = set()
    for rr in rrsets:
        if key(rr) in seen:
            out.append({'level': 'crit', 'name': rr['name'], 'type': rr['type'], 'text': f'{fqdn(rr["name"], zone)} {rr["type"]} is there twice'})
        seen.add(key(rr))
    for name, types in sorted(by_name.items()):
        f = fqdn(name, zone)
        if 'CNAME' in types and name == '@':
            out.append({'level': 'crit', 'name': name, 'type': 'CNAME', 'text': f'a CNAME cannot be at the zone\'s own name ({f}): use ALIAS where '
                                                                              'the host has it, or A and AAAA'})
        elif 'CNAME' in types and len(types) > 1:
            out.append({'level': 'crit', 'name': name, 'type': 'CNAME', 'text': f'{f} has a CNAME and {", ".join(sorted(types - {"CNAME"}))}: '
                                                                              'a CNAME is alone at its name'})
        if 'ALIAS' in types and types & {'A', 'AAAA', 'CNAME'}:
            out.append({'level': 'crit', 'name': name, 'type': 'ALIAS', 'text': f'{f} has an ALIAS and its own addresses or a CNAME: one or the other'})
    cnames = {fqdn(n, zone) for n, t in by_name.items() if 'CNAME' in t}
    addressed = {fqdn(n, zone) for n, t in by_name.items() if t & {'A', 'AAAA', 'ALIAS'}}
    for rr in rrsets:
        if rr['type'] not in ('MX', 'NS', 'SRV'):
            continue
        for v in rr['values']:
            host = _host_of(rr, v)
            if host is None or host == '.':
                continue
            if _is_address(host):
                out.append({'level': 'crit', 'name': rr['name'], 'type': rr['type'],
                            'text': f'{fqdn(rr["name"], zone)} {rr["type"]} names {host}: its target is a host name, never an address'})
            elif host in cnames:
                out.append({'level': 'crit', 'name': rr['name'], 'type': rr['type'],
                            'text': f'{fqdn(rr["name"], zone)} {rr["type"]} names {host}, which is a CNAME: the target is a name with its own addresses'})
            elif host.endswith('.' + zone + '.') or host == zone + '.':
                if host not in addressed and rr['type'] != 'NS':
                    out.append({'level': 'warn', 'name': rr['name'], 'type': rr['type'],
                                'text': f'{fqdn(rr["name"], zone)} {rr["type"]} names {host}, which has no A or AAAA in this zone'})
    for name in cert_names:
        blocked = caa_blocks(zone, rrsets, name)
        if blocked:
            out.append({'level': 'warn', 'name': relative(blocked, zone) if blocked != zone else '@', 'type': 'CAA',
                        'text': f'the CAA at {blocked} allows no certificate from Let\'s Encrypt, which {name} gets its certificate from: '
                                f'add 0 issue "{LETSENCRYPT}"' + (f' (and 0 issuewild for {name})' if name.startswith('*.') else '')})
    return out


def caa_blocks(zone: str, rrsets: list[dict], name: str) -> str | None:
    """The name whose CAA keeps Let's Encrypt from issuing for name (absolute, no dot; '*.x' for a wildcard), or None. The CAA that
    counts is the closest one up the tree inside the zone (RFC 8659); issuewild decides for a wildcard when there is one."""
    wild = name.startswith('*.')
    labels = (name[2:] if wild else name).split('.')
    caa = {fqdn(rr['name'], zone).rstrip('.'): rr['values'] for rr in rrsets if rr['type'] == 'CAA'}
    for i in range(len(labels)):
        at = '.'.join(labels[i:])
        if not (at == zone or at.endswith('.' + zone)):
            break
        if at in caa:
            tags = [v.split(None, 2) for v in caa[at]]
            pick = [t for t in tags if len(t) == 3 and t[1].lower() == 'issuewild'] if wild else []
            pick = pick or [t for t in tags if len(t) == 3 and t[1].lower() == 'issue']
            if not pick:
                return None              # only iodef or the like: nothing restricts issuing
            allowed = {t[2].strip('"').split(';')[0].strip().lower() for t in pick}
            return None if LETSENCRYPT in allowed else at
    return None


# ── zone files ──────────────────────────────────────────────────────
def parse_zonefile(text: str, zone: str) -> tuple[list[dict], list[str]]:
    """(rrsets, notes) from a zone file: the SOA is left out (the host keeps its own), and so is DNSSEC's own data (DNSKEY, RRSIG,
    NSEC, NSEC3, ...), each named in notes; anything else that is not one of TYPES is refused, as a record this page could not show."""
    zone = zone_name(zone)
    if not isinstance(text, str) or len(text) > 4 * 1024 * 1024:
        raise RecordError('a zone file is text, at most 4 MiB')
    text, aliases = _take_aliases(text, zone)
    try:
        z = dns.zone.from_text(text, origin=zone + '.', relativize=False, check_origin=False)
    except (dns.exception.DNSException, ValueError) as exc:
        raise RecordError(f'the zone file: {exc}') from None
    rrsets, notes = from_zone(z, zone)
    for rr in aliases:
        if any(key(r) == key(rr) for r in rrsets):
            continue
        rrsets.append(rr)
    return sorted(rrsets, key=lambda r: (r['name'] != '@', r['name'], r['type'])), notes


_ALIAS_LINE = re.compile(r'^(?P<owner>[^\s;]+)\s+(?:(?P<ttl>[0-9]+)\s+)?(?:IN\s+)?ALIAS\s+(?P<target>[^\s;]+)\s*(;.*)?$', re.I)


def _take_aliases(text: str, zone: str) -> tuple[str, list[dict]]:
    """ALIAS lines (owner [ttl] [IN] ALIAS target) taken out of a zone file before dnspython reads it, which knows no such type."""
    keep, out = [], []
    for line in text.splitlines():
        m = _ALIAS_LINE.match(line)
        if m:
            owner = m['owner']
            out.append(check_rrset(zone, zone if owner == '@' else owner, 'ALIAS', int(m['ttl']) if m['ttl'] else DEFAULT_TTL, [m['target']]))
            continue
        keep.append(line)
    return '\n'.join(keep) + '\n', out


def from_zone(z, zone: str) -> tuple[list[dict], list[str]]:
    origin = dns.name.from_text(zone + '.')
    out, notes, skipped = [], [], {}
    for name, node in z.nodes.items():
        absname = name if name.is_absolute() else name.derelativize(origin)
        for rds in node.rdatasets:
            t = dns.rdatatype.to_text(rds.rdtype)
            if t == 'SOA':
                continue
            if t not in TYPES:
                skipped[t] = skipped.get(t, 0) + 1
                continue
            values = [rd.to_text(origin=None, relativize=False) for rd in rds]
            try:
                out.append(check_rrset(zone, absname.to_text(), t, max(MIN_TTL, min(MAX_TTL, rds.ttl)), values))
            except RecordError as exc:
                notes.append(f'{absname.to_text()} {t}: left out: {exc}')
    for t, n in sorted(skipped.items()):
        if t in ('DNSKEY', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'CDS', 'CDNSKEY', 'DS', 'ZONEMD'):
            notes.append(f'{n} {t} rrset(s) left out: DNSSEC data is made by the host that signs the zone')
        else:
            notes.append(f'{n} {t} rrset(s) left out: a type this page does not keep')
    return sorted(out, key=lambda r: (r['name'] != '@', r['name'], r['type'])), notes


def export(zone: str, rrsets: list[dict], soa: str | None = None, comments: dict | None = None) -> str:
    """A standard zone file: $ORIGIN and $TTL, the SOA when given, then every rrset, names relative. ALIAS is written as the
    PowerDNS and BIND-style hosts that know it read it. comments: {(name, type): text} written after the rrset's first line."""
    zone = zone_name(zone)
    lines = [f'$ORIGIN {zone}.', f'$TTL {DEFAULT_TTL}']
    if soa:
        lines.append(f'@\t{DEFAULT_TTL}\tIN\tSOA\t{soa}')
    for rr in sorted(rrsets, key=lambda r: (r['name'] != '@', r['name'], r['type'])):
        for i, v in enumerate(rr['values']):
            c = (comments or {}).get(key(rr)) if i == 0 else None
            lines.append(f'{rr["name"]}\t{rr["ttl"]}\tIN\t{rr["type"]}\t{v}' + (f'\t; {c}' if c else ''))
    return '\n'.join(lines) + '\n'


def axfr(server: str, zone: str, port: int = 53, tsig: dict | None = None, timeout: float = 20) -> tuple[list[dict], list[str]]:
    """The zone, as a zone transfer from server gives it. tsig: {name, algorithm, secret (base64)}, when the server asks for one."""
    zone = zone_name(zone)
    kw = {}
    if tsig:
        kw['keyring'] = dns.tsigkeyring.from_text({tsig['name']: (tsig.get('algorithm') or 'hmac-sha256', tsig['secret'])})
        kw['keyname'] = tsig['name']
    try:
        z = dns.zone.from_xfr(dns.query.xfr(server, zone + '.', port=port, timeout=timeout, lifetime=timeout * 3, relativize=False, **kw),
                              relativize=False)
    except (dns.exception.DNSException, OSError, EOFError) as exc:
        raise RecordError(f'the zone transfer of {zone} from {server}: {exc or type(exc).__name__}') from None
    return from_zone(z, zone)


# ── what changes ────────────────────────────────────────────────────
def diff(have: list[dict], want: list[dict]) -> dict:
    """{'add': [rrset], 'change': [(before, after)], 'remove': [rrset]} from have to want, by name and type."""
    h, w = {key(r): r for r in have}, {key(r): r for r in want}
    return {'add': [w[k] for k in sorted(w) if k not in h],
            'change': [(h[k], w[k]) for k in sorted(w) if k in h and (h[k]['ttl'], h[k]['values']) != (w[k]['ttl'], w[k]['values'])],
            'remove': [h[k] for k in sorted(h) if k not in w]}


def text(rr: dict, zone: str | None = None) -> str:
    """One line a person reads: www A 300 192.0.2.1, 192.0.2.2."""
    name = fqdn(rr['name'], zone) if zone else rr['name']
    return f'{name} {rr["type"]} {rr["ttl"]} {", ".join(rr["values"])}'
