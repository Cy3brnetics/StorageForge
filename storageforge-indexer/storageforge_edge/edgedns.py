"""Domains, their DNS records and where they are hosted (the SF Edge design, "DNS: domains, records and certificates").

**A domain** is a zone the controller keeps every record of (edge_records), whatever hosts it:

    kind external   on the internet. hosting is one of
                      exits      the controller's hidden primary (dnsprimary.py, never public) holds it, and the exits named as its
                                 nameservers serve it as secondaries (exitdns.py): NS ns1/ns2.<domain>, glue at their public
                                 addresses. One exit is both ns1 and ns2 (registries ask for two names; a warning until a second
                                 exit takes ns2); an external secondary is a further NS
                      provider   a DNS host's API (dnsproviders.py): deSEC, Hetzner, Cloudflare, OVH, Gandi, PowerDNS, RFC 2136.
                                 Its token is sealed to the controller's own seal key (dns.seal) and never shown again
                      manual     kept and checked here, exported as a zone file; nothing is pushed
    kind internal   a name space answered only on private networks (home.example.com): the hidden primary holds it, the exits'
                    client DNS answers it to remote devices (exit/internal.json), and it may be pushed to the LAN's own DNS
                    (lanpush.py). A private resource may take a name in it beside <name>.edge.internal. Its certificates are
                    proved over DNS-01 in the closest external domain above it (the "parent"), whose zone takes the TXT.

**Records** are a person's, or managed: the controller writes them from what it serves (labelled resource:<name>, ns, glue:<exit>,
portal:<exit> for an exit's sign-in portal, device-dns:<exit>), from a certificate's proof (acme:<exit>) or from a scoped API key
(key:<name>, pdnsapi.py). A person may pin a managed record (the controller then leaves it as it is) or override it (a record of
their own at the same name and type wins and is shown as such).

**Pushing and drift.** settle() works the managed records out again and pushes each hosted zone: what was pushed last is kept
(pushed_json). An rrset the host has that differs from what was last pushed was changed by someone else there: it is drift, never
overwritten without a dns-sync plan (overwrite it, or adopt what the host has); every other difference is pushed. Removals are
pushes too, and every plan shows them as removals.

**Every change is a plan** (plans.py), except a scoped API key's, which applies at once and is audited (pdnsapi.py):

    domain-add, domain-change, domain-remove   settings    a domain, where it is hosted, its nameservers, DNSSEC, wildcard, LAN push
    records-set                                change      rrsets set, removed, pinned or unpinned
    zone-import                                change      rrsets from a zone file, a zone transfer or the provider, read when planned
    dns-sync                                   change      drift resolved: overwrite the host, or adopt what it has
    dnskey-add, dnskey-revoke                  settings    a scoped key of the PowerDNS-compatible API; the key is shown once

**Crypto** (inventory.py): DNSSEC is ECDSA P-256 unless the domain chose P-384 or Ed25519 (dns-dnssec), zone transfers
are signed with TSIG HMAC-SHA256 (dns-tsig), and a provider's API is reached over the provider's TLS (dns-provider-tls): classical,
recorded exceptions. The secrets themselves are sealed with the hybrid X25519 + ML-KEM-1024 seal (seal.py).
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import secrets
import time

import dns.exception
import dns.message
import dns.query
import dns.rdatatype

from . import dnsprimary, dnsproviders, dnsrecords as dr, edgedevices, edgenet, lanpush, seal, store

KINDS = ('domain-add', 'domain-change', 'domain-remove', 'records-set', 'zone-import', 'dns-sync', 'dnskey-add', 'dnskey-revoke')
PERMISSION = {k: 'change' if k in ('records-set', 'zone-import', 'dns-sync') else 'settings' for k in KINDS}
DOMAIN_KINDS = ('external', 'internal')
HOSTINGS = ('exits', 'provider', 'manual', 'internal')
SEAL_FILE = 'dns.seal'
PORTAL = 'portal:'                    # the label of an exit's sign-in portal's record (managed_for, portal_records)
WILDCARD = 'wc--all'                  # a wildcard certificate's folder: wc--all.<zone> (no host name has -- there)
MANAGED_TTL, NS_TTL = 300, 3600
TSIG_ALGORITHM = 'hmac-sha256'
KEY_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
MAX_KEYS, MAX_SCOPES = 100, 50
SETTLE_EVERY = 900
SIGNATURES = 'dns_signatures'         # the setting check_signatures keeps what the exits serve in
# new signatures come each week, when the old ones have 7 days left, and an exit has them within the SOA's refresh (3 hours)
SIGNATURE_DAYS, SIGNATURE_TIMEOUT = 5, 3
SENDS: dict = {}                      # tests: {'primary' or a provider kind: send}, so nothing reaches a network
LAN_KINDS = ('technitium', 'pihole', 'adguard', 'opnsense')


class DnsError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── the controller's own seal key, for what it keeps for itself ─────
def sealer(ctl) -> seal.SealKey:
    path = ctl.path / SEAL_FILE
    return seal.load(path) if path.exists() else seal.generate(path)


def seal_secret(ctl, secret: dict, context: str) -> dict:
    return seal.seal(sealer(ctl).public, json.dumps(secret, sort_keys=True).encode(), context)


def open_secret(ctl, sealed, context: str) -> dict:
    try:
        return json.loads(sealer(ctl).open(sealed, context))
    except (seal.SealError, ValueError) as exc:
        raise DnsError(f'a sealed secret does not open here: {exc}', 409) from None


# ── reading ─────────────────────────────────────────────────────────
_COLS = ('name', 'kind', 'hosting', 'provider', 'options_json', 'secret_json', 'exits_json', 'secondary_json', 'dnssec', 'ds_json',
         'wildcard', 'lan_json', 'pushed_json', 'drift_json', 'sync_error', 'synced_at', 'created_at', 'updated_at', 'dnssec_algorithm')


def _domain(row) -> dict:
    d = dict(zip(_COLS, row))
    for k in ('options', 'exits'):
        d[k] = json.loads(d.pop(k + '_json') or ('{}' if k == 'options' else '[]'))
    for k in ('secret', 'secondary', 'ds', 'lan', 'pushed', 'drift'):
        raw = d.pop(k + '_json')
        d[k] = json.loads(raw) if raw else None
    d['dnssec'], d['wildcard'] = bool(d['dnssec']), bool(d['wildcard'])
    return d


def domains(conn) -> list[dict]:
    return [_domain(r) for r in conn.execute(f'SELECT {", ".join(_COLS)} FROM edge_domains ORDER BY name').fetchall()]


def domain(conn, name: str) -> dict | None:
    row = conn.execute(f'SELECT {", ".join(_COLS)} FROM edge_domains WHERE name = ?', (name,)).fetchone()
    return _domain(row) if row else None


def records(conn, zone: str) -> list[dict]:
    """The zone's rrsets with their labels: {name, type, ttl, values, managed, pinned}."""
    return [{'name': r[0], 'type': r[1], 'ttl': r[2], 'values': json.loads(r[3]), 'managed': r[4], 'pinned': bool(r[5])}
            for r in conn.execute('SELECT name, type, ttl, values_json, managed, pinned FROM edge_records WHERE zone = ? ORDER BY name, type',
                                  (zone,)).fetchall()]


def rrsets(conn, zone: str) -> list[dict]:
    return [{k: r[k] for k in ('name', 'type', 'ttl', 'values')} for r in records(conn, zone)]


def zone_of(conn, fqdn: str) -> str | None:
    """The closest of the domains here that holds fqdn (absolute or not, no final dot needed)."""
    n = str(fqdn).lower().rstrip('.')
    best = None
    for (z,) in conn.execute('SELECT name FROM edge_domains').fetchall():
        if (n == z or n.endswith('.' + z)) and (best is None or len(z) > len(best)):
            best = z
    return best


def parent_of(conn, zone: str) -> str | None:
    """The closest external domain above an internal one: where its names' DNS-01 proofs are written."""
    best = None
    for d in domains(conn):
        if d['kind'] == 'external' and zone.endswith('.' + d['name']) and d['hosting'] != 'manual' and (best is None or len(d['name']) > len(best)):
            best = d['name']
    return best


def ns_hosts(d: dict) -> list[tuple[str, str]]:
    """(name, exit) of each of a domain's nameservers that is an exit: ns1.<domain> ... one per exit in order, and with one exit,
    ns2.<domain> on it as well, as registries ask for two names. A second exit takes ns2 (its glue changes at the registrar);
    going back to one exit keeps ns2, on the exit left, so the names given to the registrar stay."""
    out = [(f'ns{i}.{d["name"]}.', x) for i, x in enumerate(d['exits'], 1)]
    if len(d['exits']) == 1:
        out.append((f'ns2.{d["name"]}.', d['exits'][0]))
    return out


def nameservers(d: dict) -> list[str]:
    """The NS of a domain served by exits: ns_hosts' names, then the external secondary's own name."""
    out = [n for n, _x in ns_hosts(d)]
    if d.get('secondary'):
        out.append(d['secondary']['name'].rstrip('.') + '.')
    return out


def _endpoint(network, exit_: str) -> str | None:
    m = edgenet.member(network, exit_) if network else None
    return m.get('endpoint') if m and m.get('state') == 'active' else None


def _exit_address(network, exit_: str) -> str | None:
    m = edgenet.member(network, exit_) if network else None
    return m.get('address') if m and m.get('state') == 'active' else None


# ── the state an object is in, as a plan shows it ──────────────────
def view(conn, d: dict) -> dict:
    out = {'kind': d['kind'], 'hosted': {'exits': 'by the exits, as its nameservers (a hidden primary here)',
                                         'provider': f'at {dnsproviders.LABELS.get(d["provider"], d["provider"])}',
                                         'manual': 'elsewhere, by hand: a zone file to export', 'internal': 'on private networks only'}[d['hosting']]}
    if d['hosting'] == 'provider':
        out['options'] = d['options'] or '(none)'
        out['token'] = 'sealed here, never shown again' if d['secret'] else '(none)'
    if d['hosting'] == 'exits':
        same = len(d['exits']) == 1
        out['nameservers'] = [f'{ns} ({x}{", the same server as ns1" if same and i == 2 else ""})' for i, (ns, x) in enumerate(ns_hosts(d), 1)]
        if d.get('secondary'):
            out['nameservers'].append(f'{d["secondary"]["name"]}. (external secondary)')
        if d.get('secondary'):
            out['external secondary'] = f'{d["secondary"]["name"]} at {d["secondary"]["address"]} (transfers the zone from the exits)'
        out['DNSSEC'] = f'on ({algorithm_text(d["dnssec_algorithm"])}: give the registrar the DS records)' if d['dnssec'] else 'off'
    if d['kind'] == 'internal':
        out['certificates proved in'] = parent_of(conn, d['name']) or '(no external domain above it: self-signed only)'
        if d.get('lan'):
            out['pushed to the LAN'] = f'{d["lan"]["kind"]} at {d["lan"]["url"]}'
    out['wildcard certificate'] = f'*.{d["name"]}, proved over DNS-01' if d['wildcard'] else 'no'
    return out


def current(conn, obj: str) -> dict | None:
    what, _, name = obj.partition(':')
    if what == 'domain':
        d = domain(conn, name)
        return view(conn, d) if d else None
    if what == 'record':
        zone, _, rest = name.partition('/')
        rname, _, rtype = rest.rpartition('/')
        row = conn.execute('SELECT ttl, values_json, managed, pinned FROM edge_records WHERE zone = ? AND name = ? AND type = ?',
                           (zone, rname, rtype)).fetchone()
        if not row:
            return None
        out = {'ttl': row[0], 'values': json.loads(row[1])}
        if row[2]:
            out['managed'] = row[2] + (' (pinned)' if row[3] else '')
        return out
    if what == 'dnskey':
        row = conn.execute('SELECT scopes_json, created_at FROM edge_dns_keys WHERE name = ?', (name,)).fetchone()
        return {'scopes': [scope_text(s) for s in json.loads(row[0])]} if row else None
    if what == 'drift':
        d = domain(conn, name)
        return {'drift': [f'{x["name"]} {x["type"]}' for x in d['drift'] or []] or '(none)'} if d else None
    return None


def scope_text(s: dict) -> str:
    return f'{s["zone"]}: {", ".join(s["names"])} ({", ".join(s["types"])})'


def _change(conn, obj: str, after) -> dict:
    return {'object': obj, 'before': current(conn, obj), 'after': after}


def _rec_obj(zone: str, name: str, rtype: str) -> str:
    return f'record:{zone}/{name}/{rtype}'


# ── checks ──────────────────────────────────────────────────────────
def _exits(conn, network, names, zone: str) -> list[str]:
    if not isinstance(names, list) or len(names) > 8 or len(set(names)) != len(names):
        raise DnsError('exits is a list of at most 8 exits, each once')
    for x in names:
        if not isinstance(x, str) or not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (x,)).fetchone():
            raise DnsError(f'{str(x)[:40]} is not an enrolled exit')
        if not _endpoint(network, x):
            raise DnsError(f'exit {x} has no public address yet (exit-endpoint): a nameserver needs one for its glue')
    return names


def _secondary(v) -> dict | None:
    if not v:
        return None
    if not isinstance(v, dict):
        raise DnsError('the external secondary is {name, address}')
    try:
        name = dr.zone_name(v.get('name'))
        addr = str(ipaddress.ip_address(str(v.get('address') or '').strip()))
    except (dr.RecordError, ValueError):
        raise DnsError('the external secondary is its host name and its address') from None
    return {'name': name, 'address': addr}


def algorithm_text(number: int) -> str:
    return f'{dnsproviders.DNSSEC_ALGORITHMS[number][1]}, algorithm {number}'


def _algorithm(v) -> int:
    """A DNSSEC algorithm by its number (13, or '13' as a form sends it), one the hidden primary is let sign with."""
    n = int(v) if isinstance(v, str) and re.fullmatch(r'[0-9]{1,3}', v) else v
    if type(n) is not int or n not in dnsproviders.DNSSEC_ALGORITHMS:
        raise DnsError(f'the DNSSEC algorithm is one of {", ".join(f"{k} ({t})" for k, (_n, t) in dnsproviders.DNSSEC_ALGORITHMS.items())}: '
                       'the older ones (RSA, SHA-1) are not offered')
    return n


def _dnssec_params(d: dict, kept: dict, p: dict) -> None:
    """dnssec and dnssec_algorithm. The algorithm is chosen when signing is turned on and stays while the domain is signed: putting a
    key of another in place of the old one, while the registrar still has the old DS, makes every resolver that checks DNSSEC refuse
    the domain (RFC 6781, 4.1.4, is the rollover that avoids it, which this controller does not do)."""
    was = d['dnssec']
    if 'dnssec' in p:
        d['dnssec'] = kept['dnssec'] = bool(p['dnssec'])
    if p.get('dnssec_algorithm') is None:
        want = d['dnssec_algorithm']
    else:
        want = _algorithm(p['dnssec_algorithm'])
        if not d['dnssec']:
            raise DnsError('the DNSSEC algorithm is chosen when DNSSEC is turned on: give dnssec too')
    if want != d['dnssec_algorithm']:
        if was or d.get('ds'):
            raise DnsError(f'{d["name"]} is signed with {algorithm_text(d["dnssec_algorithm"])}'
                           + ('' if was else ' until the hidden primary has dropped its key') + ': its algorithm is not changed while it is '
                           'signed, as resolvers that check DNSSEC would refuse the domain. Take its DS records away at the registrar, wait '
                           'until their TTL has passed, turn DNSSEC off, and then turn it on again with the new algorithm', 409)
        d['dnssec_algorithm'] = want
    if d['dnssec'] and not was:
        kept['dnssec_algorithm'] = want           # in the plan and the audit log, the default too


def _lan(ctl, v, zone: str) -> tuple[dict | None, dict | None]:
    """(kept, shown) for a LAN push: {kind, url, options, secret sealed}."""
    if not v:
        return None, None
    try:
        kept = lanpush.check(v)
    except lanpush.LanError as exc:
        raise DnsError(str(exc)) from None
    secret = kept.pop('secret', None)
    if secret:
        kept['secret'] = seal_secret(ctl, secret, f'dns-lan:{zone}')
    return kept, {'kind': kept['kind'], 'url': kept['url']}


def check_whole(conn, zone: str, rrs: list[dict]) -> list[dict]:
    """check_zone with the names this controller gets certificates for in the zone."""
    certs = [c for c in cert_names(conn) if c == zone or c.endswith('.' + zone) or c == '*.' + zone]
    return dr.check_zone(zone, rrs, certs)


def cert_names(conn) -> list[str]:
    names = set()
    for (dom, aud) in conn.execute('SELECT domain, audience FROM edge_resources').fetchall():
        if (aud or 'public') != 'private' and dom:
            names.add(dom)
    for d in domains(conn):
        if d['wildcard']:
            names.add('*.' + d['name'])
    return sorted(names)


# ── plans ───────────────────────────────────────────────────────────
def plan(ctl, conn, kind: str, p: dict, now: int) -> tuple[dict, list[dict], str]:
    network = edgenet.load(conn)
    if kind == 'domain-add':
        name = _zone_param(p.get('name'))
        if name == edgedevices.SUFFIX or name.endswith('.' + edgedevices.SUFFIX):
            raise DnsError(f'{edgedevices.SUFFIX} is the remote devices\' own name space')
        if domain(conn, name):
            raise DnsError(f'{name} is a domain here already')
        dkind = p.get('kind') or 'external'
        if dkind not in DOMAIN_KINDS:
            raise DnsError('a domain is external (on the internet) or internal (private networks only)')
        hosting = 'internal' if dkind == 'internal' else (p.get('hosting') or 'manual')
        if hosting not in HOSTINGS or (dkind == 'external' and hosting == 'internal'):
            raise DnsError('an external domain is hosted by the exits, at a provider, or by hand (manual)')
        kept = {'name': name, 'kind': dkind, 'hosting': hosting}
        d = {'name': name, 'kind': dkind, 'hosting': hosting, 'provider': None, 'options': {}, 'secret': None, 'exits': [], 'secondary': None,
             'dnssec': False, 'dnssec_algorithm': dnsproviders.DNSSEC_DEFAULT, 'wildcard': bool(p.get('wildcard')), 'lan': None}
        kept['wildcard'] = d['wildcard']
        _hosting_params(ctl, conn, network, d, kept, p, name)
        after = view(conn, d)
        warn = warnings(d)
        if warn:
            after['warnings'] = warn
        return kept, [_change(conn, f'domain:{name}', after)], f'add {dkind} domain {name}, hosted {after["hosted"]}'
    if kind == 'domain-change':
        name = _zone_param(p.get('name'))
        d = domain(conn, name)
        if not d:
            raise DnsError(f'no domain {name}', 404)
        kept = {'name': name}
        if 'wildcard' in p:
            d['wildcard'] = kept['wildcard'] = bool(p['wildcard'])
        was, signed = ns_hosts(d) if d['hosting'] == 'exits' else [], d['dnssec']
        _hosting_params(ctl, conn, network, d, kept, p, name, change=True)
        if len(kept) == 1:
            raise DnsError('nothing to change: give exits, secondary, dnssec, dnssec_algorithm, wildcard, options, secret or lan')
        after = view(conn, d)
        warn = warnings(d) + (glue_moves(network, was, ns_hosts(d)) if was else [])
        if signed and not d['dnssec']:
            warn.append(f'{name} is no longer signed: take its DS records away at the registrar first and wait until their TTL has passed, '
                        'or resolvers that check DNSSEC refuse the domain')
        if warn:
            after['warnings'] = warn
        return kept, [_change(conn, f'domain:{name}', after)], f'change domain {name}'
    if kind == 'domain-remove':
        name = _zone_param(p.get('name'))
        d = domain(conn, name)
        if not d:
            raise DnsError(f'no domain {name}', 404)
        used = [r[0] for r in conn.execute('SELECT name FROM edge_resources WHERE zone = ?', (name,)).fetchall()]
        if used:
            raise DnsError(f'{name} is the internal domain of {", ".join(used)}: change them first')
        changes = [_change(conn, f'domain:{name}', None)]
        changes += [_change(conn, _rec_obj(name, r['name'], r['type']), None) for r in records(conn, name)]
        what = {'exits': 'the hidden primary drops the zone and the exits stop serving it',
                'provider': 'the records at the provider are left as they are', 'manual': 'nothing elsewhere changes',
                'internal': 'the hidden primary drops the zone'}[d['hosting']]
        return {'name': name}, changes, f'remove domain {name} and its {len(changes) - 1} rrsets: {what}'
    if kind == 'records-set':
        return _plan_records(conn, p)
    if kind == 'zone-import':
        return _plan_import(ctl, conn, p)
    if kind == 'dns-sync':
        name = _zone_param(p.get('name'))
        d = domain(conn, name)
        if not d:
            raise DnsError(f'no domain {name}', 404)
        how = p.get('resolve')
        if how not in ('overwrite', 'adopt'):
            raise DnsError('resolve is overwrite (push what is kept here) or adopt (keep what the host has)')
        if not d['drift']:
            raise DnsError(f'{name} has no drift')
        after = {'drift': '(none)', 'resolved': [f'{x["name"]} {x["type"]}: ' + (
            f'the host gets {_vals(x["want"])}' if how == 'overwrite' else f'kept here as the host has it: {_vals(x["have"])}') for x in d['drift']]}
        return {'name': name, 'resolve': how}, [_change(conn, f'drift:{name}', after)], f'{how} the drift of {name}'
    if kind == 'dnskey-add':
        name = p.get('name')
        if not isinstance(name, str) or not KEY_NAME.fullmatch(name):
            raise DnsError('a key\'s name is lower-case letters, digits and -, up to 40')
        if current(conn, f'dnskey:{name}'):
            raise DnsError(f'there is a key {name} already')
        if conn.execute('SELECT count(*) FROM edge_dns_keys').fetchone()[0] >= MAX_KEYS:
            raise DnsError(f'at most {MAX_KEYS} keys')
        scopes = check_scopes(conn, p.get('scopes'))
        after = {'scopes': [scope_text(s) for s in scopes], 'key': 'one new, shown once when this plan is applied',
                 'its changes': 'apply at once, audited, the records labelled with its name; reachable from private networks only'}
        return {'name': name, 'scopes': scopes}, [_change(conn, f'dnskey:{name}', after)], f'add DNS API key {name}'
    if kind == 'dnskey-revoke':
        name = p.get('name')
        if not isinstance(name, str) or not current(conn, f'dnskey:{name}'):
            raise DnsError(f'no key {str(name)[:40]}', 404)
        return {'name': name}, [_change(conn, f'dnskey:{name}', None)], f'revoke DNS API key {name}'
    raise DnsError(f'no such kind of plan: {kind}')


def _vals(rr) -> str:
    return 'nothing (removed)' if not rr else f'{rr["ttl"]} {", ".join(rr["values"])}'


def _zone_param(v) -> str:
    try:
        return dr.zone_name(v)
    except dr.RecordError as exc:
        raise DnsError(str(exc)) from None


def _hosting_params(ctl, conn, network, d: dict, kept: dict, p: dict, name: str, change: bool = False) -> None:
    if d['hosting'] == 'provider':
        if 'provider' in p and change and p['provider'] != d['provider']:
            raise DnsError('a domain moves to another host by removing it and adding it again (import its records on the way)')
        kind = d['provider'] or p.get('provider')
        try:
            if 'options' in p or not change:
                d['options'] = kept['options'] = dnsproviders.check_options(kind, p.get('options') or {})
            if 'secret' in p or not change:
                secret = dnsproviders.check_secret(kind, p.get('secret'))
                d['secret'] = kept['secret_sealed'] = seal_secret(ctl, secret, f'dns-provider:{name}')
        except dnsproviders.ProviderError as exc:
            raise DnsError(str(exc)) from None
        d['provider'] = kept['provider'] = kind
    elif any(k in p for k in ('options', 'secret')) and p.get('options', p.get('secret')):
        raise DnsError('options and secret are a provider\'s')
    if d['hosting'] == 'exits':
        if 'exits' in p or not change:
            d['exits'] = kept['exits'] = _exits(conn, network, p.get('exits') or [], name)
        if 'secondary' in p:
            d['secondary'] = kept['secondary'] = _secondary(p.get('secondary'))
        _dnssec_params(d, kept, p)
        if not d['exits'] and not d['secondary']:
            raise DnsError('a domain the exits serve has at least one exit as its nameserver')
        if not d['exits']:
            raise DnsError('at least one exit is a nameserver: the external secondary transfers the zone from it')
    elif any(p.get(k) for k in ('exits', 'secondary', 'dnssec', 'dnssec_algorithm')):
        raise DnsError('exits, secondary, dnssec and dnssec_algorithm are for a domain the exits serve')
    if d['kind'] == 'internal':
        if 'lan' in p:
            lan, _shown = _lan(ctl, p.get('lan'), name)
            d['lan'] = kept['lan'] = lan
    elif p.get('lan'):
        raise DnsError('a LAN push is for an internal domain')


def warnings(d: dict) -> list[str]:
    out = []
    if d['hosting'] == 'exits' and len(d['exits']) == 1:
        x, z = d['exits'][0], d['name']
        if d.get('secondary'):
            out.append(f'ns1.{z} and ns2.{z} are both exit {x}, with the external secondary beside it: a second exit would keep the '
                       f'domain answered by your own servers. A second exit takes ns2.{z}: change its glue at the registrar then')
        else:
            out.append(f'ns1.{z} and ns2.{z} are both exit {x}: one server under two names, no redundancy (while it is down, nothing '
                       f'answers for {z}). A second exit takes ns2.{z}: change its glue at the registrar then. Some registries refuse '
                       'two nameservers at one address')
    return out


def glue_moves(network, was: list[tuple[str, str]], now: list[tuple[str, str]]) -> list[str]:
    """What changes at the registrar when a domain's nameserver exits change: a name on another exit (its glue), a new name, a name
    gone. The zone changes by itself; the registrar does not."""
    old, new = dict(was), dict(now)
    out = []
    for n, x in now:
        if n not in old:
            out.append(f'{n.rstrip(".")} is new, on exit {x}: add it at the registrar, its glue {_endpoint(network, x) or "(no address yet)"}')
        elif old[n] != x:
            out.append(f'{n.rstrip(".")} moves from exit {old[n]} to exit {x}: change its glue at the registrar to '
                       f'{_endpoint(network, x) or "its address (none yet)"}')
    out += [f'{n.rstrip(".")} is no longer a nameserver: remove it at the registrar' for n, _x in was if n not in new]
    return out


def _not_devices_dns(conn, zone: str, rr: dict) -> None:
    """A record at dns.<zone> or under it, while an exit's devices' DNS answers that name itself, would never be reached: refused."""
    from . import devicedns
    fq = dr.fqdn(rr['name'], zone).rstrip('.')
    e = devicedns.holder(conn, fq)
    if e:
        raise DnsError(f'{fq} is the remote devices\' DNS name on exit {e} (dns-client-set), which answers it itself: pick another name')


def _plan_records(conn, p: dict) -> tuple[dict, list[dict], str]:
    zone = _zone_param(p.get('zone'))
    if not domain(conn, zone):
        raise DnsError(f'no domain {zone}', 404)
    have = {(r['name'], r['type']): r for r in records(conn, zone)}
    sets, removes, pins = p.get('set') or [], p.get('remove') or [], p.get('pin') or []
    if not isinstance(sets, list) or not isinstance(removes, list) or not isinstance(pins, list) or len(sets) + len(removes) + len(pins) > 1000:
        raise DnsError('set, remove and pin are lists, at most 1000 in all')
    if not sets and not removes and not pins:
        raise DnsError('nothing to change: give set, remove or pin')
    kept_set, kept_remove, kept_pin, changes = [], [], [], []
    want = {k: {x: v for x, v in r.items() if x in ('name', 'type', 'ttl', 'values')} for k, r in have.items()}
    touched = set()
    for s in sets:
        if not isinstance(s, dict):
            raise DnsError('each of set is {name, type, ttl, values}')
        try:
            rr = dr.check_rrset(zone, s.get('name'), s.get('type'), s.get('ttl', dr.DEFAULT_TTL), s.get('values'))
        except dr.RecordError as exc:
            raise DnsError(str(exc)) from None
        k = dr.key(rr)
        if k in touched:
            raise DnsError(f'{dr.fqdn(*k[:1], zone)} {k[1]} is set twice')
        _not_devices_dns(conn, zone, rr)
        touched.add(k)
        if rr['type'] == 'NS' and rr['name'] == '@' and domain(conn, zone)['hosting'] == 'exits':
            raise DnsError('the apex NS of a domain the exits serve are its nameservers: change them with domain-change')
        want[k] = rr
        kept_set.append(rr)
        after = {'ttl': rr['ttl'], 'values': rr['values']}
        old = have.get(k)
        if old and old['managed']:
            after['managed'] = f'{old["managed"]}, overridden: this record is yours now and the controller leaves it'
        changes.append(_change(conn, _rec_obj(zone, *k), after))
    for r in removes:
        try:
            k = (dr.relative(r.get('name'), zone), str(r.get('type') or '').upper())
        except (dr.RecordError, AttributeError):
            raise DnsError('each of remove is {name, type}') from None
        if k not in have:
            raise DnsError(f'{dr.fqdn(k[0], zone)} {k[1]} is not there', 404)
        if k in touched:
            raise DnsError(f'{dr.fqdn(k[0], zone)} {k[1]} is both set and removed')
        if have[k]['managed'] in ('ns',) or str(have[k]['managed']).startswith('glue:'):
            raise DnsError(f'{dr.fqdn(k[0], zone)} {k[1]} is the domain\'s nameservers\' own: change them with domain-change')
        touched.add(k)
        want.pop(k, None)
        kept_remove.append({'name': k[0], 'type': k[1]})
        changes.append(_change(conn, _rec_obj(zone, *k), None))
    for r in pins:
        try:
            k = (dr.relative(r.get('name'), zone), str(r.get('type') or '').upper())
        except (dr.RecordError, AttributeError):
            raise DnsError('each of pin is {name, type, pinned}') from None
        if k not in have or not have[k]['managed'] or k in touched:
            raise DnsError(f'{dr.fqdn(k[0], zone)} {k[1]} is not a managed record to pin or unpin')
        touched.add(k)
        kept_pin.append({'name': k[0], 'type': k[1], 'pinned': bool(r.get('pinned'))})
        changes.append(_change(conn, _rec_obj(zone, *k), {'ttl': have[k]['ttl'], 'values': have[k]['values'],
                                                          'managed': have[k]['managed'] + (' (pinned)' if r.get('pinned') else '')}))
    findings = check_whole(conn, zone, list(want.values()))
    crit = [f['text'] for f in findings if f['level'] == 'crit']
    if crit:
        raise DnsError('; '.join(crit[:5]))
    warn = [f['text'] for f in findings if f['level'] == 'warn']
    if warn:
        changes.append({'object': f'checks:{zone}', 'before': None, 'after': {'warnings': warn[:20]}})
    kept = {'zone': zone, 'set': kept_set, 'remove': kept_remove, 'pin': kept_pin}
    bits = [f'{len(kept_set)} set' if kept_set else '', f'{len(kept_remove)} removed' if kept_remove else '', f'{len(kept_pin)} pinned or unpinned' if kept_pin else '']
    return kept, changes, f'records of {zone}: ' + ', '.join(b for b in bits if b)


def _plan_import(ctl, conn, p: dict) -> tuple[dict, list[dict], str]:
    zone = _zone_param(p.get('zone'))
    d = domain(conn, zone)
    if not d:
        raise DnsError(f'no domain {zone}', 404)
    source = p.get('source')
    try:
        if source == 'zonefile':
            text = p.get('text')
            if not isinstance(text, str) or len(text) > 2 * 1024 * 1024:
                raise DnsError('text is the zone file, at most 2 MiB')
            got, notes = dr.parse_zonefile(text, zone)
        elif source == 'axfr':
            server = str(p.get('server') or '').strip()
            ipaddress.ip_address(server)
            port = int(p.get('port') or 53)
            tsig = None
            if p.get('tsig_name'):
                tsig = {'name': str(p['tsig_name']), 'algorithm': str(p.get('tsig_algorithm') or TSIG_ALGORITHM), 'secret': str(p.get('tsig_secret') or '')}
            got, notes = dr.axfr(server, zone, port, tsig)
        elif source == 'provider':
            if d['hosting'] != 'provider':
                raise DnsError(f'{zone} is not at a provider')
            got, notes = target(ctl, conn, d).list(zone), []
        else:
            raise DnsError('source is zonefile (with text), axfr (with server, and a TSIG key if it asks) or provider')
    except dr.RecordError as exc:
        raise DnsError(str(exc)) from None
    except dnsproviders.ProviderError as exc:
        raise DnsError(str(exc), 502) from None
    except ValueError:
        raise DnsError('server is the address of the server to transfer the zone from') from None
    if d['hosting'] == 'exits':
        skipped = [r for r in got if r['type'] == 'NS' and r['name'] == '@']
        got = [r for r in got if r not in skipped]
        if skipped:
            notes.append('the apex NS were not taken: the exits are this domain\'s nameservers')
    have = {(r['name'], r['type']): r for r in records(conn, zone)}
    replace = bool(p.get('replace'))
    want = {k: {x: v for x, v in r.items() if x in ('name', 'type', 'ttl', 'values')} for k, r in have.items()}
    changes, sets, removes = [], [], []
    held = []
    for rr in got:
        try:
            _not_devices_dns(conn, zone, rr)
        except DnsError:
            held.append(rr)
    if held:
        got = [r for r in got if r not in held]
        notes.append(f'{len(held)} not taken: at the remote devices\' DNS name, which its exit answers itself '
                     f'({", ".join(sorted({dr.fqdn(r["name"], zone) for r in held})[:5])})')
    for rr in got:
        k = dr.key(rr)
        old = have.get(k)
        if old and (old['ttl'], old['values']) == (rr['ttl'], rr['values']):
            continue
        want[k] = rr
        sets.append(rr)
        changes.append(_change(conn, _rec_obj(zone, *k), {'ttl': rr['ttl'], 'values': rr['values']}))
    if replace:
        new = {dr.key(r) for r in got}
        for k, r in have.items():
            if k not in new and not r['managed']:
                want.pop(k)
                removes.append({'name': k[0], 'type': k[1]})
                changes.append(_change(conn, _rec_obj(zone, *k), None))
    findings = check_whole(conn, zone, list(want.values()))
    crit = [f['text'] for f in findings if f['level'] == 'crit']
    if crit:
        raise DnsError('the zone would not be valid: ' + '; '.join(crit[:5]))
    shown = [f['text'] for f in findings if f['level'] == 'warn'] + notes
    if shown:
        changes.append({'object': f'checks:{zone}', 'before': None, 'after': {'notes': shown[:40]}})
    if not sets and not removes:
        raise DnsError(f'nothing to import: {zone} has every record already')
    return ({'zone': zone, 'set': sets, 'remove': removes, 'pin': [], 'source': source}, changes,
            f'import {len(sets)} rrsets into {zone} from {source}' + (f', remove {len(removes)}' if removes else ''))


def check_scopes(conn, scopes) -> list[dict]:
    if not isinstance(scopes, list) or not 0 < len(scopes) <= MAX_SCOPES:
        raise DnsError(f'scopes is a list of 1 to {MAX_SCOPES}: {{zone, names, types}}')
    out = []
    for s in scopes:
        if not isinstance(s, dict):
            raise DnsError('a scope is {zone, names, types}')
        zone = _zone_param(s.get('zone'))
        if not domain(conn, zone):
            raise DnsError(f'no domain {zone}')
        names, types = s.get('names') or ['*'], s.get('types') or []
        if not isinstance(names, list) or not names or len(names) > 50 or not all(
                isinstance(n, str) and re.fullmatch(r'[a-z0-9_*@.?-]{1,200}', n) for n in names):
            raise DnsError('names are patterns of a record\'s name in the zone: _acme-challenge.*, pve, @ or *')
        if not isinstance(types, list) or not types or not all(t in dr.TYPES for t in types):
            raise DnsError(f'types are some of {", ".join(dr.TYPES)}')
        out.append({'zone': zone, 'names': sorted(set(names)), 'types': sorted(set(types))})
    return out


# ── applying ────────────────────────────────────────────────────────
def do(ctl, conn, plan: dict, actor: str, now: int, shown: dict) -> dict:
    kind, p = plan['kind'], plan['params']
    if kind == 'domain-add':
        conn.execute('INSERT INTO edge_domains (name, kind, hosting, provider, options_json, secret_json, exits_json, secondary_json, dnssec, '
                     'wildcard, lan_json, created_at, created_by, updated_at, dnssec_algorithm) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                     (p['name'], p['kind'], p['hosting'], p.get('provider'), json.dumps(p.get('options') or {}, sort_keys=True),
                      json.dumps(p['secret_sealed']) if p.get('secret_sealed') else None, json.dumps(p.get('exits') or []),
                      json.dumps(p['secondary']) if p.get('secondary') else None, int(bool(p.get('dnssec'))), int(bool(p.get('wildcard'))),
                      json.dumps(p['lan']) if p.get('lan') else None, now, actor, now, p.get('dnssec_algorithm') or dnsproviders.DNSSEC_DEFAULT))
        ctl.audit(conn, actor, 'domain-add', 'ok', p['name'], {**_audited(p), 'plan': plan['id']})
        return {}
    if kind == 'domain-change':
        sets, args = ['updated_at = ?'], [now]
        for k, col, conv in (('options', 'options_json', lambda v: json.dumps(v, sort_keys=True)), ('secret_sealed', 'secret_json', json.dumps),
                             ('exits', 'exits_json', json.dumps), ('secondary', 'secondary_json', lambda v: json.dumps(v) if v else None),
                             ('dnssec', 'dnssec', int), ('dnssec_algorithm', 'dnssec_algorithm', int), ('wildcard', 'wildcard', int),
                             ('lan', 'lan_json', lambda v: json.dumps(v) if v else None)):
            if k in p:
                sets.append(f'{col} = ?')
                args.append(conv(p[k]))
        conn.execute(f'UPDATE edge_domains SET {", ".join(sets)} WHERE name = ?', (*args, p['name']))
        ctl.audit(conn, actor, 'domain-change', 'ok', p['name'], {**_audited(p), 'plan': plan['id']})
        return {}
    if kind == 'domain-remove':
        d = domain(conn, p['name'])
        n = conn.execute('DELETE FROM edge_records WHERE zone = ?', (p['name'],)).rowcount
        conn.execute('DELETE FROM edge_domains WHERE name = ?', (p['name'],))
        ctl.audit(conn, actor, 'domain-remove', 'ok', p['name'], {'rrsets': n, 'hosting': d['hosting'], 'plan': plan['id']})
        return {'rrsets_removed': n}
    if kind in ('records-set', 'zone-import'):
        zone = p['zone']
        for rr in p['set']:
            conn.execute('INSERT INTO edge_records (zone, name, type, ttl, values_json, managed, pinned, updated_at, updated_by) '
                         'VALUES (?, ?, ?, ?, ?, NULL, 0, ?, ?) ON CONFLICT (zone, name, type) DO UPDATE SET ttl = excluded.ttl, '
                         'values_json = excluded.values_json, managed = NULL, pinned = 0, updated_at = excluded.updated_at, '
                         'updated_by = excluded.updated_by', (zone, rr['name'], rr['type'], rr['ttl'], json.dumps(rr['values']), now, actor))
        for r in p['remove']:
            conn.execute('DELETE FROM edge_records WHERE zone = ? AND name = ? AND type = ?', (zone, r['name'], r['type']))
        for r in p['pin']:
            conn.execute('UPDATE edge_records SET pinned = ?, updated_at = ?, updated_by = ? WHERE zone = ? AND name = ? AND type = ?',
                         (int(r['pinned']), now, actor, zone, r['name'], r['type']))
        ctl.audit(conn, actor, kind, 'ok', zone, {'set': [dr.text(r) for r in p['set']][:200], 'removed': [f'{r["name"]} {r["type"]}' for r in p['remove']][:200],
                                                   'pinned': p['pin'][:200], 'source': p.get('source'), 'plan': plan['id']})
        return {'set': len(p['set']), 'removed': len(p['remove'])}
    if kind == 'dns-sync':
        d = domain(conn, p['name'])
        drift = d['drift'] or []
        if p['resolve'] == 'adopt':
            for x in drift:
                if x['have']:
                    conn.execute('INSERT INTO edge_records (zone, name, type, ttl, values_json, managed, pinned, updated_at, updated_by) '
                                 'VALUES (?, ?, ?, ?, ?, NULL, 0, ?, ?) ON CONFLICT (zone, name, type) DO UPDATE SET ttl = excluded.ttl, '
                                 'values_json = excluded.values_json, managed = NULL, pinned = 0, updated_at = excluded.updated_at, '
                                 'updated_by = excluded.updated_by', (p['name'], x['name'], x['type'], x['have']['ttl'],
                                                                      json.dumps(x['have']['values']), now, actor))
                else:
                    conn.execute('DELETE FROM edge_records WHERE zone = ? AND name = ? AND type = ?', (p['name'], x['name'], x['type']))
        pushed = {f'{x["name"]} {x["type"]}': x['have'] for x in drift}
        snap = dict(d['pushed'] or {})
        for k, v in pushed.items():          # what the host has is taken as pushed: the next push overwrites it (or it is ours now)
            if v:
                snap[k] = v
            else:
                snap.pop(k, None)
        conn.execute('UPDATE edge_domains SET pushed_json = ?, drift_json = NULL WHERE name = ?', (json.dumps(snap, sort_keys=True), p['name']))
        ctl.audit(conn, actor, 'dns-sync', 'ok', p['name'], {'resolve': p['resolve'], 'rrsets': [f'{x["name"]} {x["type"]}' for x in drift], 'plan': plan['id']})
        return {'resolved': len(drift)}
    if kind == 'dnskey-add':
        key = secrets.token_urlsafe(32)
        conn.execute('INSERT INTO edge_dns_keys (name, key_hash, scopes_json, created_at, created_by) VALUES (?, ?, ?, ?, ?)',
                     (p['name'], key_hash(key), json.dumps(p['scopes'], sort_keys=True), now, actor))
        shown['dns_key'] = {'name': p['name'], 'key': key}
        ctl.audit(conn, actor, 'dnskey-add', 'ok', p['name'], {'scopes': [scope_text(s) for s in p['scopes']], 'plan': plan['id']})
        return {}
    if kind == 'dnskey-revoke':
        conn.execute('DELETE FROM edge_dns_keys WHERE name = ?', (p['name'],))
        ctl.audit(conn, actor, 'dnskey-revoke', 'ok', p['name'], {'plan': plan['id']})
        return {}
    raise DnsError(f'no such kind of plan: {kind}')


def _audited(p: dict) -> dict:
    out = {k: v for k, v in p.items() if k not in ('secret_sealed', 'lan')}
    if 'secret_sealed' in p:
        out['credentials'] = 'given, sealed here'
    if p.get('lan'):
        out['lan'] = {k: v for k, v in p['lan'].items() if k != 'secret'}
    return out


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode('utf-8')).hexdigest()


# ── managed records ─────────────────────────────────────────────────
def _addr_type(a: str) -> str:
    return 'AAAA' if ipaddress.ip_address(a).version == 6 else 'A'


def managed_for(conn, d: dict, network, client_net=None) -> dict:
    """{(name, type): (rrset, label)} the controller writes into the domain."""
    zone, out = d['name'], {}

    def put(fq: str, rtype: str, ttl: int, values: list[str], label: str):
        try:
            rr = dr.check_rrset(zone, fq, rtype, ttl, values)
        except dr.RecordError:
            return
        k = dr.key(rr)
        if k in out:                                    # two resources on one name: their addresses together
            merged = sorted(set(out[k][0]['values']) | set(rr['values']))
            rr = {**rr, 'values': merged}
            label = out[k][1]
        out[k] = (rr, label)

    if d['hosting'] == 'exits':
        put(zone + '.', 'NS', NS_TTL, nameservers(d), 'ns')
        for ns, x in ns_hosts(d):
            ep = _endpoint(network, x)
            if ep:
                put(ns, _addr_type(ep), NS_TTL, [ep], f'glue:{x}')
    from . import exithealth, resourceexits
    ttl = exithealth.settings(conn)['ttl']
    rows = conn.execute('SELECT name, domain, audience, zone FROM edge_resources ORDER BY name').fetchall()
    for name, dom, aud, rzone in rows:
        aud = aud or 'public'
        primary = resourceexits.primary(conn, name)
        if not primary:
            continue
        if aud in ('public', 'both') and dom and d['kind'] == 'external' and zone_of(conn, dom) == zone:
            # the exits health picked (exithealth.follow), else what it would pick now; A and AAAA by each address's family
            st = exithealth.last_set(conn, name) or exithealth.dns_set(conn, name)
            eps = [ep for ep in (_endpoint(network, x) for x in st['exits']) if ep]
            for rtype in ('A', 'AAAA'):
                vals = sorted({ep for ep in eps if _addr_type(ep) == rtype})
                if vals:
                    put(dom + '.', rtype, ttl, vals, f'resource:{name}')
        if aud in ('private', 'both') and rzone == zone and d['kind'] == 'internal' and client_net:
            # remote devices are answered by their own exit with its own address (exit_files); the LAN and the primary get the first's
            try:
                addr = edgedevices.exit_address(client_net, primary)
            except edgedevices.DeviceError:
                continue
            put(f'{name}.{zone}.', 'A', MANAGED_TTL, [addr], f'resource:{name}')
    if d['kind'] == 'external':
        # each exit's sign-in portal (edgelogin, login-set): its domain to that exit's public address, so it answers and gets its
        # certificate (portal_records)
        for x in portal_records(conn, network):
            if x['zone'] == zone and x['address']:
                put(x['name'] + '.', x['type'], MANAGED_TTL, [x['address']], f'{PORTAL}{x["exit"]}')
        # the remote devices' encrypted DNS, published: dns.<zone> and *.dns.<zone> to its exit (devicedns.public_records)
        from . import devicedns
        for x in devicedns.public_records(conn, network):
            if x['zone'] == zone:
                for n in x['names']:
                    put(n + '.', _addr_type(x['address']), MANAGED_TTL, [x['address']], f'{devicedns.MANAGED}{x["exit"]}')
    return out


AUTO = ('resource:', 'ns', 'glue:', 'device-dns:', PORTAL)


def portal_records(conn, network) -> list[dict]:
    """The record each exit's sign-in portal needs (edgelogin, login-set): [{exit, name, type, address, zone, hosting, by_hand}].
    name is the portal's domain, address the exit's public address (None while it has none: no record yet). zone is the external
    domain kept here closest above it (an internal one answers private networks only), whose managed records then take it (labelled
    portal:<exit>); hosting is that domain's. by_hand: the record is a person's to add where the domain's DNS is kept, as no
    external domain here holds it, or it is kept by hand (manual: the record is in its exported zone file too)."""
    from . import edgelogin
    out = []
    for exit_, rec in sorted(edgelogin.portals(conn).items()):
        name = str(rec.get('portal') or '').lower().rstrip('.') if isinstance(rec, dict) else ''
        if name:
            out.append(portal_record(conn, network, exit_, name))
    return out


def portal_record(conn, network, exit_: str, name: str) -> dict:
    """One exit's portal record, as portal_records gives it: for that exit's portal on name (as login-set's plan shows it)."""
    address, rtype = _endpoint(network, exit_), None
    if address:
        try:
            rtype = _addr_type(address)
        except ValueError:
            address = None
    d = max((d for d in domains(conn) if d['kind'] == 'external' and (name == d['name'] or name.endswith('.' + d['name']))),
            key=lambda d: len(d['name']), default=None)
    hosting = d['hosting'] if d else None
    return {'exit': exit_, 'name': name, 'type': rtype, 'address': address, 'zone': d['name'] if d else None, 'hosting': hosting,
            'by_hand': hosting in (None, 'manual')}


def portal_text(x: dict) -> str:
    """How a plan shows a portal's record."""
    if not x['address']:
        return f'{x["name"]}: none yet, exit {x["exit"]} has no public address (exit-endpoint); then {x["name"]} A/AAAA to it'
    rr = f'{x["name"]} {x["type"]} {x["address"]}'
    if x['zone'] is None:
        return f'{rr}: to add by hand where {x["name"]}\'s DNS is kept (no domain here holds it)'
    if x['hosting'] == 'manual':
        return f'{rr}: written in {x["zone"]} (labelled {PORTAL}{x["exit"]}), kept by hand: add it where its DNS is kept'
    return f'{rr}: written in {x["zone"]} and pushed (labelled {PORTAL}{x["exit"]})'


def by_hand(conn, network=None) -> list[dict]:
    """The records the controller cannot put in place itself, for a person to add where the domain's DNS is kept: each exit's
    portal record whose domain is not hosted by the exits or a provider (portal_records). [{name, type, value, of, exit}]."""
    network = network if network is not None else edgenet.load(conn)
    return [{'name': x['name'], 'type': x['type'], 'value': x['address'], 'of': f'exit {x["exit"]}\'s sign-in portal', 'exit': x['exit']}
            for x in portal_records(conn, network) if x['by_hand'] and x['address']]


def refresh(conn, zone: str, now: int, network=None, client_net=None) -> bool:
    """The managed records of one domain written again, inside the caller's transaction. Returns whether anything changed. A
    person's record (managed NULL) at the same name and type overrides; a pinned one is left; acme: and key: records are not this
    function's."""
    d = domain(conn, zone)
    if d is None:
        return False
    want = managed_for(conn, d, network if network is not None else edgenet.load(conn),
                       client_net if client_net is not None else edgedevices.load(conn))
    have = {(r['name'], r['type']): r for r in records(conn, zone)}
    # a resource whose records are pinned (resource-exit dns_pinned): its records stay as they are, made, changed or taken away by
    # nothing here, health or plan
    pinned = {f'resource:{r[0]}' for r in conn.execute('SELECT name FROM edge_resources WHERE dns_pinned = 1').fetchall()}
    want = {k: v for k, v in want.items() if v[1] not in pinned}
    have_pinned = {k for k, h in have.items() if h['managed'] in pinned}
    changed = False
    for k, (rr, label) in want.items():
        h = have.get(k)
        if k in have_pinned or h and (h['pinned'] or not h['managed'] or not h['managed'].startswith(AUTO)):
            continue
        if h and (h['ttl'], h['values'], h['managed']) == (rr['ttl'], rr['values'], label):
            continue
        conn.execute('INSERT INTO edge_records (zone, name, type, ttl, values_json, managed, pinned, updated_at, updated_by) '
                     "VALUES (?, ?, ?, ?, ?, ?, 0, ?, 'controller') ON CONFLICT (zone, name, type) DO UPDATE SET ttl = excluded.ttl, "
                     'values_json = excluded.values_json, managed = excluded.managed, updated_at = excluded.updated_at, updated_by = excluded.updated_by',
                     (zone, k[0], k[1], rr['ttl'], json.dumps(rr['values']), label, now))
        changed = True
    for k, h in have.items():
        if k not in want and h['managed'] and h['managed'].startswith(AUTO) and not h['pinned'] and k not in have_pinned:
            conn.execute('DELETE FROM edge_records WHERE zone = ? AND name = ? AND type = ?', (zone, *k))
            changed = True
    return changed


# ── where a domain is hosted ────────────────────────────────────────
def target(ctl, conn, d: dict):
    """The host a domain is pushed to: the hidden primary, a provider, or None (manual)."""
    if d['hosting'] == 'manual':
        return None
    if d['hosting'] == 'provider':
        secret = open_secret(ctl, d['secret'], f'dns-provider:{d["name"]}') if d['secret'] else {}
        try:
            return dnsproviders.make(d['provider'], d['options'], secret, SENDS.get(d['provider']))
        except dnsproviders.ProviderError as exc:
            raise DnsError(str(exc), 409) from None
    p = dnsprimary.primary(ctl, SENDS.get('primary'))
    if p is None:
        raise DnsError('the hidden primary is not set up on this controller (no dns folder): run init on the controller\'s command line, and start its dns service', 409)
    return p


def _skey(name: str, rtype: str) -> str:
    return f'{name} {rtype}'


def _same(a, b) -> bool:
    if not a or not b:
        return not a and not b
    return (a['ttl'], a['values']) == (b['ttl'], b['values'])


def push(ctl, conn, zone: str, now: int, force=()) -> dict:
    """The domain's rrsets to where it is hosted, minding drift. Network calls happen outside any transaction. force: keys
    ('name type') to push even when drifted (dns-sync overwrite took them as pushed already, so it is not needed then)."""
    d = domain(conn, zone)
    if d is None or d['hosting'] == 'manual':
        return {'zone': zone, 'pushed': 0}
    try:
        host = target(ctl, conn, d)
        primary = d['hosting'] in ('exits', 'internal')
        if primary and _ensure_primary_zone(conn, host, d) and d['hosting'] == 'exits':
            # an SOA or its SOA-EDIT put right: at once, so a failure further on does not leave the exits on the old one till its refresh
            host.notify(zone)
        caps = host.capabilities
        # a host's least TTL is taken where it is higher (deSEC's 3600 for a 60 an ACME client asks for), and never above the most
        want = {_skey(r['name'], r['type']): {**r, 'ttl': max(min(r['ttl'], dr.MAX_TTL), caps['min_ttl'])} for r in rrsets(conn, zone)
                if caps['apex_ns'] or not (r['type'] == 'NS' and r['name'] == '@')}
        if not caps['alias']:
            want = {k: v for k, v in want.items() if v['type'] != 'ALIAS'}
        have = {_skey(r['name'], r['type']): r for r in host.list(zone)
                if caps['apex_ns'] or not (r['type'] == 'NS' and r['name'] == '@')}
        pushed = dict(d['pushed'] or {})
        upsert, delete, drift = [], [], []
        for k in sorted(set(want) | set(pushed)):
            w, h, p = want.get(k), have.get(k), pushed.get(k)
            if _same(w, h):
                if w:
                    pushed[k] = w
                else:
                    pushed.pop(k, None)
                continue
            if not _same(h, p) and k not in force:
                name, rtype = k.split(' ')
                drift.append({'name': name, 'type': rtype, 'have': h, 'want': w, 'pushed': p})
                continue
            if w:
                upsert.append(w)
                pushed[k] = w
            else:
                delete.append(tuple(k.split(' ')))
                pushed.pop(k, None)
        # what the host has that was never ours and is not kept here: drift too, so a person sees it (adopt takes it)
        for k in sorted(set(have) - set(want) - set(pushed) - {_skey(n, t) for n, t in delete}):
            name, rtype = k.split(' ')
            if primary and rtype == 'NS' and name == '@':
                continue
            drift.append({'name': name, 'type': rtype, 'have': have[k], 'want': None, 'pushed': None})
        if upsert or delete:
            host.apply(zone, upsert=upsert, delete=delete)
        lan = None
        if d['kind'] == 'internal' and d.get('lan'):
            cfg = {k: v for k, v in d['lan'].items() if k != 'secret'}
            secret = open_secret(ctl, d['lan']['secret'], f'dns-lan:{zone}') if d['lan'].get('secret') else {}
            try:
                lan = lanpush.push(cfg, secret, zone, rrsets(conn, zone), SENDS.get('lan'))
            except lanpush.LanError as exc:
                raise DnsError(f'the LAN\'s DNS server: {exc}') from None
        ds = None
        if primary and d['hosting'] == 'exits':
            ds = _dnssec(host, d)
            if upsert or delete:
                host.notify(zone)
        with store.tx(conn):
            conn.execute('UPDATE edge_domains SET pushed_json = ?, drift_json = ?, sync_error = NULL, synced_at = ?, ds_json = ? WHERE name = ?',
                         (json.dumps(pushed, sort_keys=True), json.dumps(drift, sort_keys=True) if drift else None, now,
                          json.dumps(ds) if ds else None, zone))
        return {'zone': zone, 'pushed': len(upsert), 'removed': len(delete), 'drift': len(drift), **({'lan': lan} if lan else {})}
    except (DnsError, dnsproviders.ProviderError, dr.RecordError, OSError) as exc:
        with store.tx(conn):
            conn.execute('UPDATE edge_domains SET sync_error = ?, synced_at = ? WHERE name = ?', (str(exc)[:500], now, zone))
        return {'zone': zone, 'error': str(exc)[:500]}


def _ensure_primary_zone(conn, host, d: dict) -> bool:
    """The zone on the hidden primary, made with its SOA (ns1.<zone>) or that SOA put right, and its transfer settings. A zone the
    exits serve has dnsprimary.SOA_EDIT, so its serial goes up when PowerDNS signs it anew. Returns whether the SOA or the SOA-EDIT of
    a zone already there was put right, so the exits are notified."""
    zone = d['name']
    z = host.zone(zone)
    wrote = _soa(host, zone, z)
    edit = dnsprimary.SOA_EDIT if d['hosting'] == 'exits' else ''
    fixed = False
    if z is None:
        host.create_zone(zone, nameservers(d) if d['hosting'] == 'exits' else [f'ns1.{zone}.'],
                         'Master' if d['hosting'] == 'exits' else 'Native', soa=wrote, soa_ttl=dnsprimary.SOA_TTL, soa_edit=edit)
    else:
        if edit and z.get('soa_edit') != edit:        # made before the controller set it; never taken off: the serial would go back
            host.set_soa_edit(zone, edit)
            fixed = True
        if wrote:
            host.set_soa(zone, wrote, dnsprimary.SOA_TTL)
            fixed = True
    if d['hosting'] == 'exits':
        network = edgenet.load(conn)
        tsig = [r[0] for r in conn.execute('SELECT name FROM edge_dns_tsig WHERE exit IN (%s)' % ','.join('?' * len(d['exits'])),
                                           d['exits']).fetchall()] if d['exits'] else []
        notify = [f'{a}:{dnsprimary.DNS_PORT}' for a in (_exit_address(network, x) for x in d['exits']) if a]
        allow = []
        if d.get('secondary'):
            notify.append(d['secondary']['address'] + ':53')
            allow.append(d['secondary']['address'])
        host.set_metadata(zone, 'TSIG-ALLOW-AXFR', tsig)
        host.set_metadata(zone, 'ALSO-NOTIFY', notify)
        host.set_metadata(zone, 'ALLOW-AXFR-FROM', allow)
    return fixed


def _soa(host, zone: str, z: dict | None) -> str | None:
    """The SOA to write: a new zone's, or one for a zone whose SOA does not name ns1.<zone> (PowerDNS's default, before
    default-soa-content was set), its serial past the one it has so the exits transfer the zone again. None: it is right."""
    if z is None:
        return dnsprimary.soa(zone, dnsprimary.next_serial(None))
    have = host.soa_of(zone, z)
    if have is None or dnsprimary.soa_ok(zone, have):
        return None
    try:
        serial = int(have.split()[2])
    except (IndexError, ValueError):
        serial = None
    return dnsprimary.soa(zone, dnsprimary.next_serial(serial))


def _dnssec(host, d: dict) -> list[str] | None:
    keys = host.cryptokeys(d['name'])
    if d['dnssec']:
        if not keys:
            host.add_cryptokey(d['name'], d['dnssec_algorithm'])
            keys = host.cryptokeys(d['name'])
        want = dnsproviders.DNSSEC_ALGORITHMS[d['dnssec_algorithm']][0]
        have = sorted({str(k.get('algorithm') or '').lower() for k in keys})
        if want not in have:      # an older key not dropped yet: never replaced here, as its DS may be at the registrar
            raise DnsError(f'the hidden primary signs {d["name"]} with {", ".join(have)}, not {want}: its key is left as it is. Take the DS '
                           'records away at the registrar, wait until their TTL has passed, turn DNSSEC off, and then on again')
        return sorted({ds for k in keys for ds in (k.get('ds') or [])})
    for k in keys:
        host.delete_cryptokey(d['name'], k['id'])
    return None


def tsig_keys(ctl, conn, now: int) -> bool:
    """A transfer key for each exit that is a nameserver, sealed to the controller and to the exit (made again when the exit has a
    new seal key), and put on the hidden primary. Returns whether a key was made (the exits then need a new bundle)."""
    want = sorted({x for d in domains(conn) if d['hosting'] == 'exits' for x in d['exits']})
    pubs = edgenet.seal_keys(conn)
    made = False
    host = None
    for x in want:
        pub = pubs.get(x)
        if not pub:
            continue
        fp = seal.fingerprint(pub)
        row = conn.execute('SELECT exit_seal FROM edge_dns_tsig WHERE exit = ?', (x,)).fetchone()
        if row and row[0] == fp:
            continue
        secret = base64.b64encode(os.urandom(32)).decode()
        name = f'xfr-{x}'
        host = host or dnsprimary.primary(ctl, SENDS.get('primary'))
        if host is not None:
            host.put_tsigkey(name, secret, TSIG_ALGORITHM)
        with store.tx(conn):
            conn.execute('INSERT INTO edge_dns_tsig (exit, name, secret_json, exit_json, exit_seal, created_at) VALUES (?, ?, ?, ?, ?, ?) '
                         'ON CONFLICT (exit) DO UPDATE SET name = excluded.name, secret_json = excluded.secret_json, exit_json = excluded.exit_json, '
                         'exit_seal = excluded.exit_seal, created_at = excluded.created_at',
                         (x, name, json.dumps(seal_secret(ctl, {'secret': secret}, f'dns-tsig:{x}')),
                          json.dumps(seal.seal(pub, secret.encode(), f'dns-tsig:{x}')), fp, now))
            ctl.audit(conn, 'controller', 'dns-tsig', 'ok', x, {'name': name, 'algorithm': TSIG_ALGORITHM, 'sealed_to': fp})
        made = True
    gone = [r[0] for r in conn.execute('SELECT exit FROM edge_dns_tsig').fetchall() if r[0] not in want]
    for x in gone:
        with store.tx(conn):
            conn.execute('DELETE FROM edge_dns_tsig WHERE exit = ?', (x,))
        made = True
    return made


def settle(ctl, conn, now: int | None = None, zones=None) -> dict:
    """After a change, and every SETTLE_EVERY seconds: managed records written again, transfer keys made, every hosted domain pushed.
    zones: only these domains (a resource's exits moved by health, exithealth.tick): their records written and pushed, nothing else.
    Never raises: what failed is kept on the domain (sync_error) for the dns-sync alert. Returns {zones: [...], republish: bool}."""
    now = int(now if now is not None else time.time())
    out = {'zones': [], 'republish': False}
    if not conn.execute('SELECT 1 FROM edge_domains LIMIT 1').fetchone() and store.get_setting(conn, 'dns_primary_zones') in (None, '0'):
        return out
    network, client_net = edgenet.load(conn), edgedevices.load(conn)
    if zones is not None:
        only = [d for d in domains(conn) if d['name'] in set(zones)]
        with store.tx(conn):
            for d in only:
                refresh(conn, d['name'], now, network, client_net)
        out['zones'] = [push(ctl, conn, d['name'], now) for d in only]
        return out
    with store.tx(conn):
        for d in domains(conn):
            refresh(conn, d['name'], now, network, client_net)
    try:
        out['republish'] = tsig_keys(ctl, conn, now)
    except (dnsproviders.ProviderError, seal.SealError, OSError) as exc:
        out['tsig_error'] = str(exc)[:300]
    try:                                   # the hidden primary holds the zones it serves and nothing else
        host = dnsprimary.primary(ctl, SENDS.get('primary'))
        if host is not None:
            keep = {d['name'] for d in domains(conn) if d['hosting'] in ('exits', 'internal')}
            for z in host.zones():
                if z not in keep:
                    host.delete_zone(z)
                    ctl.audit(conn, 'controller', 'dns-zone-drop', 'ok', z, {'why': 'no longer a domain here'})
            store.set_setting(conn, 'dns_primary_zones', str(len(keep)))
    except (dnsproviders.ProviderError, OSError) as exc:
        out['primary_error'] = str(exc)[:300]
    for d in domains(conn):
        out['zones'].append(push(ctl, conn, d['name'], now))
    store.set_setting(conn, 'dns_settled_at', str(now))
    return out


# ── the scoped keys (pdnsapi.py) ────────────────────────────────────
def key_row(conn, key: str) -> dict | None:
    if not isinstance(key, str) or not 20 <= len(key) <= 200:
        return None
    row = conn.execute('SELECT name, scopes_json FROM edge_dns_keys WHERE key_hash = ?', (key_hash(key),)).fetchone()
    return {'name': row[0], 'scopes': json.loads(row[1])} if row else None


def allows(k: dict, zone: str, name: str, rtype: str) -> bool:
    for s in k['scopes']:
        if s['zone'] == zone and rtype in s['types'] and any(fnmatch.fnmatchcase(name, pat) for pat in s['names']):
            return True
    return False


def key_zones(k: dict) -> list[str]:
    return sorted({s['zone'] for s in k['scopes']})


def key_change(ctl, conn, k: dict, zone: str, upsert: list[dict], delete: list[tuple[str, str]], client: str, now: int | None = None) -> dict:
    """A scoped key's change, applied at once (the one exception to plan, review, re-confirm): every rrset in its scope or none,
    checked as a plan's would be; the records labelled key:<name>; audited; then pushed. DnsError 403 for anything outside it."""
    now = int(now if now is not None else time.time())
    d = domain(conn, zone)
    if d is None or zone not in key_zones(k):
        raise DnsError('no such zone for this key', 404)
    for rr in upsert:
        if not allows(k, zone, rr['name'], rr['type']):
            raise DnsError(f'{dr.fqdn(rr["name"], zone)} {rr["type"]} is outside this key\'s scope', 403)
    for n, t in delete:
        if not allows(k, zone, n, t):
            raise DnsError(f'{dr.fqdn(n, zone)} {t} is outside this key\'s scope', 403)
    label = f'key:{k["name"]}'
    with store.tx(conn):
        have = {(r['name'], r['type']): r for r in records(conn, zone)}
        for rr in upsert:
            h = have.get(dr.key(rr))
            if h and (h['pinned'] or (h['managed'] and h['managed'].startswith(AUTO + ('acme:',)))):
                raise DnsError(f'{dr.fqdn(rr["name"], zone)} {rr["type"]} is the controller\'s own record', 409)
        for n, t in delete:
            h = have.get((n, t))
            if h and (h['pinned'] or (h['managed'] and h['managed'].startswith(AUTO + ('acme:',)))):
                raise DnsError(f'{dr.fqdn(n, zone)} {t} is the controller\'s own record', 409)
        want = {k_: {x: v for x, v in r.items() if x in ('name', 'type', 'ttl', 'values')} for k_, r in have.items()}
        for rr in upsert:
            want[dr.key(rr)] = rr
        for n, t in delete:
            want.pop((n, t), None)
        crit = [f['text'] for f in check_whole(conn, zone, list(want.values())) if f['level'] == 'crit']
        if crit:
            raise DnsError('; '.join(crit[:3]), 422)
        for rr in upsert:
            conn.execute('INSERT INTO edge_records (zone, name, type, ttl, values_json, managed, pinned, updated_at, updated_by) '
                         'VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?) ON CONFLICT (zone, name, type) DO UPDATE SET ttl = excluded.ttl, '
                         'values_json = excluded.values_json, managed = excluded.managed, updated_at = excluded.updated_at, '
                         'updated_by = excluded.updated_by', (zone, rr['name'], rr['type'], rr['ttl'], json.dumps(rr['values']), label, now, label))
        for n, t in delete:
            conn.execute('DELETE FROM edge_records WHERE zone = ? AND name = ? AND type = ?', (zone, n, t))
        conn.execute('UPDATE edge_dns_keys SET last_used = ?, uses = uses + 1 WHERE name = ?', (now, k['name']))
        ctl.audit(conn, label, 'dns-key-change', 'ok', zone, {'set': [dr.text(r) for r in upsert][:50],
                                                               'removed': [f'{n} {t}' for n, t in delete][:50], 'from': client})
    out = push(ctl, conn, zone, now)
    if out.get('error'):
        # kept, and pushed again by the monitor; but an ACME client must not wait for a record that is not being served
        raise DnsError(f'saved, but the zone\'s host did not take it yet: {out["error"]}', 502)
    return out


# ── certificates by DNS-01 (exit.py's hook calls the controller: app.py /api/v1/acme-dns) ──
def dns_certs(conn, exit_: str, network=None) -> list[dict]:
    """The certificates an exit gets over DNS-01: [{domain (its folder), names, zone (where the TXT goes)}]. A domain with wildcard
    gives one certificate for it and *.it; an internal domain's private resources on this exit get one for <name>.<zone> each
    (or the internal domain's wildcard)."""
    out = []
    ds = {d['name']: d for d in domains(conn)}
    from . import edgeexits
    serves = set(edgeexits.resources_on(conn, exit_)) | set(edgeexits.relayed_on(conn, network if network is not None else edgenet.load(conn), exit_))
    rows = [r for r in conn.execute('SELECT name, domain, audience, zone FROM edge_resources ORDER BY name').fetchall() if r[0] in serves]
    wild_done = set()
    for name, dom, aud, rzone in rows:
        aud = aud or 'public'
        if aud in ('public', 'both') and dom:
            z = zone_of(conn, dom)
            if z and ds[z]['wildcard'] and ds[z]['hosting'] != 'manual' and (dom == z or dom.count('.') == z.count('.') + 1) and z not in wild_done:
                out.append({'domain': f'{WILDCARD}.{z}', 'names': [z, f'*.{z}'], 'zone': z})
                wild_done.add(z)
        if aud in ('private', 'both') and rzone in ds:
            parent = parent_of(conn, rzone)
            if not parent:
                continue
            if ds[rzone]['wildcard']:
                if rzone not in wild_done:
                    out.append({'domain': f'{WILDCARD}.{rzone}', 'names': [f'*.{rzone}'], 'zone': parent})
                    wild_done.add(rzone)
            else:
                out.append({'domain': f'{name}.{rzone}', 'names': [f'{name}.{rzone}'], 'zone': parent})
    from . import devicedns, sitedns
    mine = devicedns.acme_cert(conn, exit_)      # the remote devices' encrypted DNS: dns.<zone> and *.dns.<zone>
    if mine:
        out.append(mine)
    out += sitedns.acme_certs(conn, exit_, network)    # sites' DNS names, signed here for the connector's own key (its request)
    return out


def cert_folder(conn, dom: str) -> str | None:
    """The wildcard folder a public domain's certificate is in, when its domain has one."""
    z = zone_of(conn, dom)
    if not z:
        return None
    row = conn.execute('SELECT wildcard, hosting FROM edge_domains WHERE name = ?', (z,)).fetchone()
    if row and row[0] and row[1] != 'manual' and (dom == z or dom.count('.') == z.count('.') + 1):
        return f'{WILDCARD}.{z}'
    return None


def acme_txt(ctl, conn, exit_: str, op: str, fqdn: str, value: str, now: int | None = None) -> dict:
    """An exit's DNS-01 proof: the TXT _acme-challenge.<name> set (op add) or taken away (op rm) in the zone that holds it, for a
    name the exit gets a certificate for over DNS-01 and nothing else; pushed at once."""
    now = int(now if now is not None else time.time())
    fq = str(fqdn or '').lower().rstrip('.')
    if op not in ('add', 'rm') or not fq.startswith('_acme-challenge.') or not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{20,128}', value):
        raise DnsError('an ACME proof is add or rm, _acme-challenge.<name> and the token\'s digest')
    target_name = fq[len('_acme-challenge.'):]
    allowed = {}
    for c in dns_certs(conn, exit_):
        for n in c['names']:
            allowed[n[2:] if n.startswith('*.') else n] = c['zone']
    zone = allowed.get(target_name)
    if not zone:
        raise DnsError(f'{exit_} gets no certificate for {target_name} over DNS-01', 403)
    rel = dr.relative(fq + '.', zone)
    label = f'acme:{exit_}'
    with store.tx(conn):
        row = conn.execute('SELECT values_json, managed FROM edge_records WHERE zone = ? AND name = ? AND type = ?', (zone, rel, 'TXT')).fetchone()
        if row and row[1] and not row[1].startswith('acme:'):
            raise DnsError(f'{fq} TXT is someone else\'s record', 409)
        vals = set(json.loads(row[0])) if row else set()
        v = f'"{value}"'
        vals = vals | {v} if op == 'add' else vals - {v}
        if vals:
            conn.execute('INSERT INTO edge_records (zone, name, type, ttl, values_json, managed, pinned, updated_at, updated_by) '
                         'VALUES (?, ?, ?, 60, ?, ?, 0, ?, ?) ON CONFLICT (zone, name, type) DO UPDATE SET values_json = excluded.values_json, '
                         'updated_at = excluded.updated_at', (zone, rel, 'TXT', json.dumps(sorted(vals)), label, now, label))
        else:
            conn.execute('DELETE FROM edge_records WHERE zone = ? AND name = ? AND type = ?', (zone, rel, 'TXT'))
        ctl.audit(conn, f'node:{exit_}', 'acme-dns', 'ok', zone, {'op': op, 'name': fq})
    return push(ctl, conn, zone, now)


# ── what an exit is given (edgeexits.exit_files) ────────────────────
def exit_files(conn, network, exit_: str) -> dict[str, str]:
    """exit/dns.json when the exit is a nameserver (its secondary's zones, the primary it transfers them from, its TSIG key sealed
    to it), and exit/internal.json when it has remote devices (the internal domains' rrsets its client DNS answers)."""
    files = {}
    zones = [d for d in domains(conn) if d['hosting'] == 'exits' and exit_ in d['exits']]
    ctl = edgenet.controller_of(network) if network else None
    row = conn.execute('SELECT name, exit_json FROM edge_dns_tsig WHERE exit = ?', (exit_,)).fetchone()
    if zones and ctl and row:
        files['dns.json'] = json.dumps({'version': 1, 'primary': [ctl['address'], dnsprimary.DNS_PORT],
                                        'tsig': {'name': row[0], 'algorithm': TSIG_ALGORITHM, 'secret': json.loads(row[1])},
                                        'zones': [{'name': d['name'],
                                                   'secondary': d['secondary']['address'] if d.get('secondary') else None} for d in zones]},
                                       sort_keys=True)
    # a private resource's name in an internal domain is this exit's own client address here: a device reaches every private
    # resource through its own exit (edgeexits.relayed_on), and its tunnel reaches nothing else
    from . import edgeexits
    client_net = edgedevices.load(conn)
    mine = None
    try:
        mine = edgedevices.exit_address(client_net, exit_) if client_net and edgedevices.slot_of(client_net, exit_) else None
    except edgedevices.DeviceError:
        mine = None
    reach = set(edgeexits.resources_on(conn, exit_)) | set(edgeexits.relayed_on(conn, network, exit_)) if mine else set()
    internal = {}
    for d in domains(conn):
        if d['kind'] != 'internal':
            continue
        rrs = []
        for r in records(conn, d['name']):
            rr = {k: r[k] for k in ('name', 'type', 'ttl', 'values')}
            m = r['managed'] or ''
            if mine and m.startswith('resource:') and r['type'] == 'A' and m[len('resource:'):] in reach:
                rr['values'] = [mine]
            rrs.append(rr)
        internal[d['name']] = rrs
    if internal:
        files['internal.json'] = json.dumps({'version': 1, 'zones': internal}, sort_keys=True)
    return files


def site_files(conn, network, sites: list[str]) -> dict:
    """A site connector's split horizon (sitedns.py): {'names': {<resource>.edge.internal: LAN address}, 'zones': {internal domain:
    rrsets}}. A resource with a target on one of sites (the site, and its pair) answers with that target's LAN address, its first
    that is not a backup; a resource's managed record elsewhere is left out, so another site's private resource is NXDOMAIN here and
    not an exit's address the LAN cannot use. A person's own records stay as they are."""
    from . import edgesites
    local = {}
    for site in sites:
        for t in sorted(edgesites.targets(conn, site), key=lambda t: (t['backup'], -int(t['weight'] or 0), t['address'])):
            if ':' not in t['address']:
                local.setdefault(t['resource'], t['address'])
    names = {}
    for name, audience in conn.execute('SELECT name, audience FROM edge_resources ORDER BY name').fetchall():
        if name in local and (audience or 'public') in ('private', 'both'):
            names[edgedevices.private_name(name)] = local[name]
    zones = {}
    for d in domains(conn):
        if d['kind'] != 'internal':
            continue
        rrs = []
        for r in records(conn, d['name']):
            m = r['managed'] or ''
            if m.startswith('resource:'):
                res = m[len('resource:'):]
                if r['type'] != 'A' or res not in local:
                    continue
                rrs.append({'name': r['name'], 'type': 'A', 'ttl': r['ttl'], 'values': [local[res]]})
                continue
            rrs.append({k: r[k] for k in ('name', 'type', 'ttl', 'values')})
        zones[d['name']] = rrs
    return {'names': names, 'zones': zones}


def private_certs(conn, resource: str) -> list[list[str]]:
    """[[name in its internal domain, its certificate's folder]] of a private resource: the internal domain's wildcard one, or its
    own (both proved over DNS-01 when there is an external domain above; self-signed until then)."""
    row = conn.execute('SELECT zone FROM edge_resources WHERE name = ?', (resource,)).fetchone()
    if not row or not row[0]:
        return []
    d = conn.execute('SELECT wildcard FROM edge_domains WHERE name = ?', (row[0],)).fetchone()
    return [[f'{resource}.{row[0]}', f'{WILDCARD}.{row[0]}' if d and d[0] else f'{resource}.{row[0]}']]


def private_names(conn, resource: str) -> list[str]:
    """The internal domain name of a private resource, beside <name>.edge.internal."""
    row = conn.execute('SELECT zone FROM edge_resources WHERE name = ?', (resource,)).fetchone()
    return [f'{resource}.{row[0]}'] if row and row[0] else []


# ── the signatures the exits serve ──────────────────────────────────
def served_expiry(zone: str, address: str) -> int | None:
    """When the signature over the zone's SOA, as the nameserver at address serves it, expires (epoch seconds); None: no answer, or
    an unsigned one. Over TCP, at the exit's public address: as a resolver sees it."""
    q = dns.message.make_query(zone + '.', dns.rdatatype.SOA, want_dnssec=True)
    try:
        r = dns.query.tcp(q, address, port=53, timeout=SIGNATURE_TIMEOUT)
    except (dns.exception.DNSException, OSError, ValueError):
        return None
    ends = [rd.expiration for rr in r.answer if rr.rdtype == dns.rdatatype.RRSIG for rd in rr]
    return min(ends) if ends else None


def check_signatures(conn) -> dict:
    """{zone: {exit: expiry}} for each signed domain the exits serve, kept for alerts(). An exit that does not answer is left out:
    that it is down is another alert's to say (node-silent)."""
    network, ask, out = edgenet.load(conn), SENDS.get('signatures') or served_expiry, {}
    for d in domains(conn):
        if d['hosting'] != 'exits' or not d['dnssec']:
            continue
        for x in d['exits']:
            address = _endpoint(network, x)
            end = ask(d['name'], address) if address else None
            if end:
                out.setdefault(d['name'], {})[x] = int(end)
    store.set_setting(conn, SIGNATURES, json.dumps(out, sort_keys=True))
    return out


# ── alerts (monitor.py) ─────────────────────────────────────────────
def alerts(conn, now: int | None = None) -> list[tuple[str, str, str, str, str]]:
    """[(kind, subject, level, title, text)]: dns-sync when a domain could not be pushed, dns-drift when its host has records
    changed by someone else, dns-signatures when an exit serves signatures that end within SIGNATURE_DAYS (check_signatures)."""
    now = int(now if now is not None else time.time())
    ends = json.loads(store.get_setting(conn, SIGNATURES) or '{}')
    out = []
    for d in domains(conn):
        old = {x: t for x, t in ends.get(d['name'], {}).items() if d['dnssec'] and x in d['exits'] and t - now < SIGNATURE_DAYS * 86400}
        if old:
            when = ', '.join(f'{x}: {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))}' for x, t in sorted(old.items()))
            out.append(('dns-signatures', d['name'], 'crit', f'DNSSEC signatures of {d["name"]} are running out',
                        f'An exit serves {d["name"]} with signatures that end soon ({when}): it has not transferred the zone since the hidden '
                        'primary signed it anew. Once they end, resolvers that check DNSSEC no longer answer for the domain.'))
        if d['sync_error']:
            out.append(('dns-sync', d['name'], 'crit', f'DNS of {d["name"]} could not be updated',
                        f'The records of {d["name"]} could not be pushed: {d["sync_error"][:300]}'))
        if d['drift']:
            names = ', '.join(f'{x["name"]} {x["type"]}' for x in d['drift'][:10])
            out.append(('dns-drift', d['name'], 'warn', f'DNS of {d["name"]} changed elsewhere',
                        f'{len(d["drift"])} rrsets of {d["name"]} differ from what was pushed ({names}). They are left as they are until '
                        'someone overwrites them or adopts them (Domains).'))
    return out


# ── the page ────────────────────────────────────────────────────────
def follow_ttl(conn, d: dict) -> dict:
    """The TTL of a domain's records that follow the exits (exithealth.py): as set, and as its host takes it."""
    from . import exithealth
    want = exithealth.settings(conn)['ttl']
    caps = dnsproviders.CLASSES[d['provider']].caps if d['hosting'] == 'provider' and d['provider'] in dnsproviders.CLASSES else None
    got = exithealth.effective_ttl(want, caps)
    return {'set': want, 'effective': got, 'why': (f'{dnsproviders.LABELS.get(d["provider"], d["provider"])} takes {got} s at least'
                                                   if got != want else None)}


def listing(conn) -> dict:
    out = []
    network = edgenet.load(conn)
    res = conn.execute('SELECT name, domain, audience, zone FROM edge_resources ORDER BY name').fetchall()
    for d in domains(conn):
        recs = records(conn, d['name'])
        uses = [r[0] for r in res if (r[1] and (r[2] or 'public') != 'private' and zone_of(conn, r[1]) == d['name']) or r[3] == d['name']]
        glue = [{'name': ns.rstrip('.'), 'address': _endpoint(network, x), 'exit': x} for ns, x in ns_hosts(d)]
        out.append({'name': d['name'], 'kind': d['kind'], 'hosting': d['hosting'], 'provider': d['provider'],
                    'provider_label': dnsproviders.LABELS.get(d['provider']) if d['provider'] else None,
                    'tested': dnsproviders.TESTED.get(d['provider']) if d['provider'] else None,
                    'options': d['options'], 'secret': bool(d['secret']), 'exits': d['exits'], 'secondary': d['secondary'],
                    'nameservers': [n.rstrip('.') for n in nameservers(d)] if d['hosting'] == 'exits' else [], 'glue': glue if d['hosting'] == 'exits' else [],
                    'dnssec': d['dnssec'], 'dnssec_algorithm': d['dnssec_algorithm'], 'dnssec_text': algorithm_text(d['dnssec_algorithm']),
                    'ds': d['ds'] or [], 'wildcard': d['wildcard'],
                    'lan': {k: v for k, v in (d['lan'] or {}).items() if k != 'secret'} or None,
                    'parent': parent_of(conn, d['name']) if d['kind'] == 'internal' else None,
                    'rrsets': len(recs), 'managed': sum(1 for r in recs if r['managed']), 'drift': d['drift'] or [],
                    'sync_error': d['sync_error'], 'synced_at': d['synced_at'], 'resources': uses, 'warnings': warnings(d),
                    'follow_ttl': follow_ttl(conn, d) if d['kind'] == 'external' else None})
    keys = [{'name': r[0], 'scopes': [scope_text(s) for s in json.loads(r[1])], 'created_at': r[2], 'created_by': r[3], 'last_used': r[4],
             'uses': r[5]} for r in conn.execute('SELECT name, scopes_json, created_at, created_by, last_used, uses FROM edge_dns_keys ORDER BY name')]
    return {'domains': out, 'keys': keys, 'providers': [{'kind': k, 'label': dnsproviders.LABELS[k], 'tested': dnsproviders.TESTED[k],
                                                         'options': list(dnsproviders.OPTIONS[k]), 'secrets': list(dnsproviders.SECRETS[k])}
                                                        for k in dnsproviders.KINDS],
            'types': list(dr.TYPES), 'lan_kinds': list(LAN_KINDS), 'by_hand': by_hand(conn, network),
            'dnssec_algorithms': [{'number': n, 'label': algorithm_text(n), 'default': n == dnsproviders.DNSSEC_DEFAULT}
                                  for n in dnsproviders.DNSSEC_ALGORITHMS],
            'lan': [{'kind': k, 'label': lanpush.LABELS[k], 'options': list(lanpush.OPTIONS[k]), 'secrets': list(lanpush.SECRETS[k])}
                    for k in lanpush.KINDS]}


def zone_detail(conn, zone: str) -> dict | None:
    d = domain(conn, zone)
    if d is None:
        return None
    recs = records(conn, zone)
    rrs = [{k: r[k] for k in ('name', 'type', 'ttl', 'values')} for r in recs]
    return {'name': zone, 'kind': d['kind'], 'hosting': d['hosting'], 'records': recs,
            'findings': check_whole(conn, zone, rrs), 'drift': d['drift'] or [], 'sync_error': d['sync_error']}


def export(conn, zone: str) -> str | None:
    d = domain(conn, zone)
    if d is None:
        return None
    recs = records(conn, zone)
    comments = {(r['name'], r['type']): r['managed'] + (' (pinned)' if r['pinned'] else '') for r in recs if r['managed']}
    soa = dnsprimary.SOA.format(zone=zone).replace(' 0 ', f' {time.strftime("%Y%m%d")}01 ', 1)
    return dr.export(zone, [{k: r[k] for k in ('name', 'type', 'ttl', 'values')} for r in recs], soa=soa, comments=comments)
