"""Encrypted DNS beside a site connector (docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, section 1): the private
DNS the exits give remote devices (clientdns.py, exitdoh.py), run inside a site's connector for that site's own LAN, with DNS over
TLS and DNS over HTTPS. Opt-in per site: a site without it opens no port, as before.

    who            the site's LAN ranges (private IPv4 ranges only: RFC 1918, never the edge network's, the client network's or a
                   Docker bridge's; IPv4 only, as listen is: the connector's network and listeners are IPv4, so an IPv6 question
                   would come from Docker's own address and never be answered). An outside source only with any_with_token,
                   only from the sources listed (never 0/0), and only with a token of the site's (dns-site-client: 160 random
                   bits, kept as SHA-256, shown once), in the DoH path (/dns-query/<token>) or as the first label of the DoT name
                   (<token>.<site>.dns.<zone>). Plain DNS on 53 is the LAN's only. Remote devices keep their exit's resolver; the site never serves the storage network's names
    names          split horizon: <resource>.edge.internal, and the internal domains' records, of resources with a target on this
                   site (or its pair) answer with that target's LAN address, so the LAN does not go out through an exit and back.
                   Another site's private resource is NXDOMAIN; <site>.dns.<zone> answers with listen. Every other name goes to the
                   upstream over DNS over TLS; to the connector's own resolver in the clear only with fallback_plain
    ports          53 (udp, tcp), 853 (DoT) and doh_port (DoH, 8853 by default, so a reverse proxy keeps 443), published by
                   compose.dns.yml on listen only: the LAN address of the connector's machine. Inside the container the listeners
                   are on 10053, 10853 and 10443 (no capability needed); its firewall lets the LAN ranges in on the LAN side only,
                   50 a second per source
    certificate    with zone a domain the exits can prove over DNS-01: a real one. The connector makes its key and a request
                   (CSR) for <site>.dns.<zone> and *.<site>.dns.<zone>, and sends the request with its status; the controller checks
                   it and hands it to one exit of the site, whose acme.sh has it signed over DNS-01 (the controller writes the TXT,
                   as for the exits' own names); the exit sends the certificate back with its status, the controller checks it is
                   for that request's key and names, and the site gets it in its bundle (site/cert.pem). The key never leaves the
                   connector. The controller takes a new request (a new key) at most once a CSR_GAP, and the exit has one
                   signed at most once a CSR_GAP too, so a connector that keeps changing its key cannot spend the ACME
                   authority's limits; the exit sends a chain back only until the controller holds it (held). Otherwise, and
                   until that certificate comes: the connector's own authority (exitdoh.ensure_cert),
                   name-constrained to <site>.dns.<zone> with every IP address excluded, checked and pinned here as an exit's is
                   (ca_reset). The leaf names the site's name only, no IP address: an address in it would need one in the
                   authority's constraint, which is what the exclusion closes; clients find listen by the name
    keeps going    the connector keeps the last set (node.restore) and answers from it with the controller away. After valid_days
                   without hearing from the controller it says stale in its status and logs, and still answers: never SERVFAIL for
                   being stale
    pair           two connectors on one LAN (an HA pair: two sites, each naming the other) answer the same names; DHCP lists both,
                   so plain DNS fails over. Encrypted DNS does not: each connector has its own name, certificate and tokens, and a
                   device set up for one (setup) names that one only

What a site gets: site/dns.json (0600: the settings and the tokens' hashes), site/internal.json (the internal domains' records as this
site answers them) and, once issued, site/cert.pem. Plans dns-site-set (settings permission) and dns-site-client (change), each
re-confirmed and audited; a token is never in a plan, the audit log or any log.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
import time

from . import compile_nginx as cn, devicedns, edgedevices, edgenet, store

KEY = 'site_dns'                       # {site: settings}
CERTS = 'site_dns_certs'               # {site: {pem, sha256, not_after, exit, at}}: certificates the exits had signed
CA_PINS = 'site_dns_ca'                # {site: {name, sha256, at}}: the connector's own authority first accepted
CSRS = 'site_dns_csrs'                 # {site: {pem, at}}: the request (the connector's key) an exit has signed, and when it was taken
CSR_GAP = 86400                        # a new request taken at most once a day
KINDS = ('dns-site-set', 'dns-site-client')
PERMISSION = {'dns-site-set': 'settings', 'dns-site-client': 'change'}
PUBLISHES = KINDS
STATUS = 'site_dns'                    # its part of a connector's status
DIR = 'site'
FILE, INTERNAL, CERT = 'site/dns.json', 'site/internal.json', 'site/cert.pem'
LABEL = devicedns.LABEL
SUFFIX = edgedevices.SUFFIX
PORTS = {'dns': 10053, 'dot': 10853, 'doh': 10443}         # inside the container
PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')]
DOCKER_DEFAULT = ipaddress.ip_network('172.17.0.0/16')     # docker0 on any Docker host, before the connector says its own
MAX_RANGES, MAX_SOURCES, MAX_CLIENTS = 16, 16, 200
DEFAULT = {'on': False, 'listen': None, 'lan_ranges': [], 'zone': SUFFIX, 'dot': True, 'doh': True, 'doh_port': 8853, 'upstream': [],
           'fallback_plain': False, 'any_with_token': False, 'token_sources': [], 'log_names': False, 'keep_days': devicedns.KEEP_DEFAULT,
           'valid_days': 7, 'pair': None}
CLIENT_LABEL = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
IPV4_ONLY = 'IPv4 only: the connector\'s network and listeners are IPv4, so a question over IPv6 would never be answered'
RATE = '50/second'


class SiteDnsError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── settings ────────────────────────────────────────────────────────
def _all(conn) -> dict:
    try:
        v = json.loads(store.get_setting(conn, KEY) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def of(conn, site: str) -> dict:
    return {**DEFAULT, **(_all(conn).get(site) or {})}


def _save(conn, site: str, s: dict) -> None:
    allv = _all(conn)
    allv[site] = {k: s[k] for k in DEFAULT}
    store.set_setting(conn, KEY, json.dumps(allv, sort_keys=True))


def name_of(site: str, zone: str) -> str:
    return f'{site}.{LABEL}.{zone}'


def _is_site(conn, site) -> bool:
    return isinstance(site, str) and edgedevices.NAME.fullmatch(site) is not None and bool(conn.execute(
        "SELECT 1 FROM edge_nodes n JOIN edge_sites s ON s.name = n.name WHERE n.name = ? AND n.kind = 'site' AND s.state != 'retired'",
        (site,)).fetchone())


def _status(conn, site: str) -> dict:
    row = conn.execute('SELECT status_json FROM edge_nodes WHERE name = ?', (site,)).fetchone()
    try:
        part = (json.loads(row[0] or '{}') if row else {}).get(STATUS)
    except ValueError:
        return {}
    return part if isinstance(part, dict) else {}


def docker_nets(conn, site: str) -> list:
    """The Docker networks the connector's container is on, as its status says them, and docker0's default."""
    out = [DOCKER_DEFAULT]
    for n in (_status(conn, site).get('docker_nets') or [])[:16]:
        try:
            out.append(ipaddress.ip_network(str(n), strict=False))
        except ValueError:
            continue
    return out


def _ranges(value, what: str) -> list[str]:
    items = value if isinstance(value, list) else [v for v in re.split(r'[\s,]+', str(value or '')) if v]
    out = []
    for v in items:
        try:
            n = ipaddress.ip_network(str(v).strip(), strict=False)
        except ValueError:
            raise SiteDnsError(f'{str(v)[:60]!r} in {what} is not a network (address/prefix)') from None
        if str(n) not in out:
            out.append(str(n))
    return out


def overlaps(conn, site: str, ranges: list[str]) -> str | None:
    """Why ranges cannot be a site's LAN, or None: each is a private range (RFC 1918 or ULA) and meets neither the edge network,
    the remote devices' client network, nor a Docker network of the connector (a source Docker proxied would be inside it, and the
    resolver would be open)."""
    edge, clients = edgenet.load(conn), edgedevices.load(conn)
    others = ([('the edge network', ipaddress.ip_network(edge['range']))] if edge else []) \
        + ([('the remote devices\' client network', ipaddress.ip_network(clients['range']))] if clients else []) \
        + [('a Docker network of the connector', n) for n in docker_nets(conn, site)]
    for r in ranges:
        n = ipaddress.ip_network(r)
        if not any(n.version == p.version and n.subnet_of(p) for p in PRIVATE):
            return f'{r} is not a private range (10/8, 172.16/12, 192.168/16 or fc00::/7)'
        for what, o in others:
            if n.version == o.version and n.overlaps(o):
                return f'{r} meets {what} ({o})'
    return None


def check_set(conn, p: dict) -> dict:
    """What a dns-site-set plan keeps: the site and its whole settings after the change."""
    site = p.get('site')
    if not _is_site(conn, site):
        raise SiteDnsError('site is an enrolled site connector\'s name (an exit has its own DNS for devices: dns-client-set)')
    before = of(conn, site)
    s = dict(before)
    for k in ('on', 'dot', 'doh', 'fallback_plain', 'any_with_token', 'log_names'):
        if k in p:
            if not isinstance(p[k], bool):
                raise SiteDnsError(f'{k} is true or false')
            s[k] = p[k]
    if 'listen' in p:
        try:
            a = ipaddress.ip_address(str(p['listen'] or ''))
        except ValueError:
            raise SiteDnsError('listen is the LAN address of the connector\'s machine the DNS is published on') from None
        if not any(a in n for n in PRIVATE):
            raise SiteDnsError(f'{a} is not a private address: the site\'s DNS is for its LAN only, never the internet')
        if a.version != 4:
            raise SiteDnsError(f'{a}: {IPV4_ONLY}')
        s['listen'] = str(a)
    if 'lan_ranges' in p:
        s['lan_ranges'] = _ranges(p['lan_ranges'], 'lan_ranges')
    if 'token_sources' in p:
        s['token_sources'] = _ranges(p['token_sources'], 'token_sources')
    for r in (s['lan_ranges'] if 'lan_ranges' in p else []) + (s['token_sources'] if 'token_sources' in p else []):
        if ':' in r:
            raise SiteDnsError(f'{r}: {IPV4_ONLY}')
    for k, lo, hi in (('doh_port', 1, 65535), ('keep_days', 1, devicedns.KEEP_MAX), ('valid_days', 1, 30)):
        if k in p:
            if type(p[k]) is not int or not lo <= p[k] <= hi:
                raise SiteDnsError(f'{k} is {lo} to {hi}')
            s[k] = p[k]
    if 'upstream' in p:
        try:
            s['upstream'] = devicedns._upstreams(p['upstream'])
        except devicedns.DnsClientError as exc:
            raise SiteDnsError(str(exc)) from None
    if 'zone' in p:
        z = str(p['zone'] or '').lower().rstrip('.')
        if z not in devicedns.zones(conn):
            raise SiteDnsError(f'{z[:80]!r}: the zone is {SUFFIX} or a domain kept here whose records are not kept by hand')
        s['zone'] = z
    if 'pair' in p:
        if p['pair'] in (None, ''):
            s['pair'] = None
        elif p['pair'] == site or not _is_site(conn, p['pair']):
            raise SiteDnsError('pair is the other site connector on the same LAN')
        else:
            s['pair'] = p['pair']
    reset = p.get('ca_reset', False)
    if not isinstance(reset, bool):
        raise SiteDnsError('ca_reset is true or false')
    if reset and not devicedns._pins(conn, CA_PINS).get(site):
        raise SiteDnsError(f'{site} has no pinned authority to reset')
    if s['on']:
        if not s['listen']:
            raise SiteDnsError('listen is needed: the LAN address of the connector\'s machine the DNS is published on')
        if not 1 <= len(s['lan_ranges']) <= MAX_RANGES:
            raise SiteDnsError(f'lan_ranges is 1 to {MAX_RANGES} networks: the LAN the site\'s DNS answers')
        why = overlaps(conn, site, s['lan_ranges'])
        if why:
            raise SiteDnsError(why)
        if s['doh_port'] in (53, 853) or (s['doh_port'] < 1024 and s['doh_port'] != 443):
            raise SiteDnsError('doh_port is 8853 (the default), 443, or another port from 1024')
        if not s['upstream'] and not s['fallback_plain']:
            raise SiteDnsError('other names need somewhere to go: an upstream over DNS over TLS (address#name), or fallback_plain to '
                               'pass them to the connector\'s own resolver in the clear')
        if s['any_with_token']:
            if not s['token_sources']:
                raise SiteDnsError('any_with_token needs the outside sources listed (token_sources): never every address')
            for r in s['token_sources']:
                if ipaddress.ip_network(r).prefixlen < (8 if ':' not in r else 16):
                    raise SiteDnsError(f'{r} is too wide a source: list the networks that ask (at most a /8, or /16 for IPv6)')
        elif s['token_sources']:
            raise SiteDnsError('token_sources go with any_with_token')
        if len(s['token_sources']) > MAX_SOURCES:
            raise SiteDnsError(f'at most {MAX_SOURCES} token_sources')
        if s['pair'] and of(conn, s['pair'])['on'] and of(conn, s['pair']).get('pair') not in (None, site):
            raise SiteDnsError(f'{s["pair"]} is paired with another site already')
    else:
        s['any_with_token'], s['token_sources'] = False, []
    if s == before and not reset:
        raise SiteDnsError('that changes nothing')
    return {'site': site, **{k: s[k] for k in DEFAULT}, **({'ca_reset': True} if reset else {})}


def cert_kind(conn, s: dict) -> dict:
    """{'kind': 'acme', 'txt_zone'} when an exit can have <site>.dns.<zone> signed over DNS-01, else {'kind': 'private'}."""
    return devicedns.cert_of(conn, s['zone'])


def issuer(conn, site: str, network=None) -> str | None:
    """The exit that has the site's certificate signed: the first, by name, of the active exits the site is linked to."""
    network = network if network is not None else edgenet.load(conn)
    for e in sorted(x for x, s in edgenet.links(conn) if s == site):
        m = edgenet.member(network, e) if network else None
        if m and m.get('state') == 'active' and m.get('kind') == 'exit' and not m.get('boot'):
            return e
    return None


def text(conn, site: str, s: dict | None = None, ca_reset: bool = False) -> dict:
    """A site's DNS as a plan's diff shows it, and the page."""
    s = s or of(conn, site)
    if not s['on']:
        return {'encrypted DNS for the site\'s LAN': 'off: the connector opens no port'}
    name = name_of(site, s['zone'])
    c = cert_kind(conn, s)
    port = s['doh_port']
    out = {'encrypted DNS for the site\'s LAN': 'on',
           'published on': f'{s["listen"]}: 53 (udp and tcp), {cn.DNS_DOT_PORT} (DNS over TLS)'
                           + (f', {port} (DNS over HTTPS)' if s['doh'] else '') + ' (compose.dns.yml)',
           'DNS over HTTPS': (f'https://{name}' + (f':{port}' if port != 443 else '') + '/dns-query') if s['doh'] else 'off',
           'DNS over TLS': f'{name}, port {cn.DNS_DOT_PORT}' if s['dot'] else 'off',
           'who': f'the LAN: {", ".join(s["lan_ranges"])}' + (f'; with a token of the site\'s, also {", ".join(s["token_sources"])}'
                                                               if s['any_with_token'] else ''),
           'names': f'<resource>.{SUFFIX} and the internal domains\' names of resources on this site answer with their LAN target',
           'other names': ('over DNS over TLS to ' + ', '.join(f'{u["address"]}#{u["name"]}' for u in s['upstream'])
                           if s['upstream'] else 'no upstream') + ('; else the connector\'s own resolver, in the clear' if s['fallback_plain'] else ''),
           'certificate': (f'{name} from the ACME authority, signed over DNS-01 by an exit of the site ({issuer(conn, site) or "none yet"}) '
                           'for a key that never leaves the connector' if c['kind'] == 'acme'
                           else f'the connector\'s own authority, limited to {name}: LAN devices install it'),
           'logging': (f'counts and every name asked, kept {s["keep_days"]} days' if s['log_names']
                       else f'counts only (questions, NXDOMAIN, refused), no name, kept {s["keep_days"]} days'),
           'without the controller': f'answers from the last set; says stale after {s["valid_days"]} days, and still answers'}
    if s['pair']:
        out['pair'] = (f'{s["pair"]}: both answer the same names over plain DNS, and DHCP hands out both. Encrypted DNS does not fail '
                       'over: each connector has its own name, certificate and tokens, and a device set up for this one names it only')
    if c['kind'] == 'private':
        st = ca_state(conn, site)
        out['the connector\'s own authority'] = ('pin reset: the next one the connector reports is checked and pinned' if ca_reset
                                                 else st['problem'] or (f'pinned, SHA-256 {st["sha256"]}' if st['sha256']
                                                                        else 'checked and pinned when first handed out'))
    return out


def current(conn, obj: str) -> dict | None:
    what, _, name = obj.partition(':')
    if what == 'site-dns':
        return text(conn, name)
    if what == 'site-dns-client':
        site, _, label = name.partition('/')
        row = conn.execute('SELECT created FROM edge_site_dns_clients WHERE site = ? AND label = ? AND revoked IS NULL', (site, label)).fetchone()
        return {'token': f'made {time.strftime("%Y-%m-%d %H:%M", time.gmtime(row[0]))} UTC' if row else 'none'}
    raise SiteDnsError(f'no such kind of object: {what}')


# ── plans ───────────────────────────────────────────────────────────
def plan(ctl, conn, kind: str, p: dict, now: int) -> tuple[dict, list[dict], str]:
    if kind == 'dns-site-set':
        kept = check_set(conn, p)
        site = kept['site']
        s = {k: kept[k] for k in DEFAULT}
        summary = f'encrypted DNS for site {site}\'s LAN: ' + (f'on, on {s["listen"]}' if s['on'] else 'off')
        return kept, [{'object': f'site-dns:{site}', 'before': text(conn, site), 'after': text(conn, site, s, bool(kept.get('ca_reset')))}], summary
    if kind == 'dns-site-client':
        site, label, revoke = p.get('site'), p.get('label'), bool(p.get('revoke', False))
        if not _is_site(conn, site):
            raise SiteDnsError('site is an enrolled site connector\'s name')
        if not isinstance(label, str) or not CLIENT_LABEL.fullmatch(label):
            raise SiteDnsError('label names the client: lower-case letters, digits and -')
        if not of(conn, site)['on']:
            raise SiteDnsError(f'encrypted DNS is off on {site}: turn it on first (dns-site-set)')
        before = current(conn, f'site-dns-client:{site}/{label}')
        if revoke:
            if before['token'] == 'none':
                raise SiteDnsError(f'{site} has no token for {label}', 404)
            after = {'token': 'none: refused from the bundle this plan publishes'}
        else:
            if conn.execute('SELECT count(*) FROM edge_site_dns_clients WHERE site = ? AND revoked IS NULL', (site,)).fetchone()[0] >= MAX_CLIENTS:
                raise SiteDnsError(f'{site} has {MAX_CLIENTS} tokens: revoke one first')
            after = {'token': 'a new one, shown once; ' + ('the old one stops working' if before['token'] != 'none' else 'kept as SHA-256 only')}
        return {'site': site, 'label': label, 'revoke': revoke}, [{'object': f'site-dns-client:{site}/{label}', 'before': before, 'after': after}], \
            f'{"revoke the" if revoke else "a"} DNS token {label} of site {site}'
    raise SiteDnsError(f'no such kind of plan: {kind}')


def do(ctl, conn, plan_: dict, actor: str, now: int, shown: dict) -> dict:
    kind, p = plan_['kind'], plan_['params']
    if kind == 'dns-site-set':
        was = of(conn, p['site'])
        s = {k: p[k] for k in DEFAULT}
        _save(conn, p['site'], s)
        if p.get('ca_reset') or was['zone'] != s['zone']:
            devicedns._set_pin(conn, p['site'], None, CA_PINS)
        if was['zone'] != s['zone'] or not s['on']:
            _drop_cert(conn, p['site'])
        dropped = 0
        if was['log_names'] and not s['log_names']:
            dropped = conn.execute('DELETE FROM edge_dns_names WHERE node = ?', (p['site'],)).rowcount
        ctl.audit(conn, actor, 'dns-site-set', 'ok', f'site-dns:{p["site"]}',
                  {**{k: s[k] for k in ('on', 'listen', 'lan_ranges', 'zone', 'dot', 'doh', 'doh_port', 'fallback_plain', 'log_names',
                                        'keep_days', 'pair')},
                   'outside_answered': s['any_with_token'], 'outside_sources': s['token_sources'],
                   'upstream': [f'{u["address"]}#{u["name"]}' for u in s['upstream']], 'plan': plan_['id'],
                   **({'ca_reset': True} if p.get('ca_reset') else {}), **({'names_deleted': dropped} if dropped else {})})
        return {'name': name_of(p['site'], s['zone']) if s['on'] else None}
    if kind == 'dns-site-client':
        site, label = p['site'], p['label']
        conn.execute('UPDATE edge_site_dns_clients SET revoked = ? WHERE site = ? AND label = ? AND revoked IS NULL', (now, site, label))
        if p['revoke']:
            ctl.audit(conn, actor, 'dns-site-client', 'ok', f'{site}/{label}', {'revoked': True, 'plan': plan_['id']})
            return {'revoked': label}
        token = devicedns.make_token()
        conn.execute('INSERT INTO edge_site_dns_clients (site, label, token_sha256, created) VALUES (?, ?, ?, ?)',
                     (site, label, devicedns.token_hash(token), now))
        shown['site_dns'] = setup(conn, site, token)
        # never the token: which site, which label, and that only its hash is kept
        ctl.audit(conn, actor, 'dns-site-client', 'ok', f'{site}/{label}', {'kept': 'sha-256 only', 'plan': plan_['id']})
        return {'label': label}
    raise SiteDnsError(f'no such kind of plan: {kind}')


def forget(conn, site: str) -> None:
    """A removed site's settings, tokens, certificate, pin and logged counts, inside the caller's transaction."""
    allv = _all(conn)
    if allv.pop(site, None) is not None:
        store.set_setting(conn, KEY, json.dumps(allv, sort_keys=True))
    devicedns._set_pin(conn, site, None, CA_PINS)
    _drop_cert(conn, site)
    _set_csr(conn, site, None)
    conn.execute('DELETE FROM edge_site_dns_clients WHERE site = ?', (site,))
    conn.execute('DELETE FROM edge_dns_counts WHERE node = ?', (site,))
    conn.execute('DELETE FROM edge_dns_names WHERE node = ?', (site,))


# ── the connector's authority, and its certificate ──────────────────
def ca_state(conn, site: str, pin: bool = False) -> dict:
    return devicedns.pinned_ca(conn, site, name_of(site, of(conn, site)['zone']), pin, CA_PINS, STATUS, 'connector',
                               'dns-site-set ca_reset')


def check_csr(pem, name: str):
    """The request a connector sent, when it is one an exit may have signed: its own signature good, an ECDSA P-384 key, and
    exactly name and *.name. Else None. (The connector is on a LAN, but what it reports is checked here, not taken on its word.)"""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    if not isinstance(pem, str) or len(pem) > 4096 or pem.count('-----BEGIN CERTIFICATE REQUEST-----') != 1:
        return None
    try:
        csr = x509.load_pem_x509_csr(pem.encode('ascii'))
        if not csr.is_signature_valid:
            return None
        names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except (ValueError, UnicodeError, x509.ExtensionNotFound):
        return None
    key = csr.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != 'secp384r1' or sorted(names) != sorted([name, f'*.{name}']):
        return None
    return csr


def _csrs(conn) -> dict:
    try:
        v = json.loads(store.get_setting(conn, CSRS) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _set_csr(conn, site: str, held: dict | None) -> None:
    allv = _csrs(conn)
    if held is None:
        if allv.pop(site, None) is None:
            return
    else:
        allv[site] = held
    store.set_setting(conn, CSRS, json.dumps(allv, sort_keys=True))


def take_csr(conn, site: str, now: int) -> bool:
    """The request in the connector's last status taken as the one to sign, inside the caller's transaction: when there is none
    yet, when the one held is not for the site's name now (its zone changed), or CSR_GAP after the last was taken. A connector
    sending a new key every round changes nothing more than once a day. Returns whether the one to sign changed."""
    s = of(conn, site)
    if not s['on'] or cert_kind(conn, s)['kind'] != 'acme':
        return False
    name = name_of(site, s['zone'])
    pem = _status(conn, site).get('csr')
    if check_csr(pem, name) is None:
        return False
    held = _csrs(conn).get(site) or {}
    if held.get('pem') == pem:
        return False
    if check_csr(held.get('pem'), name) is not None and now - int(held.get('at') or 0) < CSR_GAP:
        return False
    _set_csr(conn, site, {'pem': pem, 'at': int(now)})
    return True


def csr_of(conn, site: str) -> str | None:
    """The connector's request for its certificate, as take_csr took it, when it is one to sign."""
    s = of(conn, site)
    if not s['on'] or cert_kind(conn, s)['kind'] != 'acme':
        return None
    pem = (_csrs(conn).get(site) or {}).get('pem')
    return pem if check_csr(pem, name_of(site, s['zone'])) is not None else None


def acme_certs(conn, exit_: str, network=None) -> list[dict]:
    """The sites' certificates this exit has signed over DNS-01 (edgedns.dns_certs): [{domain, names, zone, csr, site, held}]; held:
    the SHA-256 of the certificate the controller has for that request, so the exit sends a chain back only until it is here."""
    out, certs = [], _certs(conn)
    for site in sorted(_all(conn)):
        s = of(conn, site)
        csr = csr_of(conn, site)
        if csr and _is_site(conn, site) and issuer(conn, site, network) == exit_:
            name = name_of(site, s['zone'])
            held = certs.get(site) or {}
            ok = check_chain(held['pem'], csr, name, time.time()) if held.get('pem') else None
            out.append({'domain': name, 'names': [name, f'*.{name}'], 'zone': cert_kind(conn, s)['txt_zone'], 'csr': csr, 'site': site,
                        'held': ok['sha256'] if ok else None})
    return out


def _certs(conn) -> dict:
    try:
        v = json.loads(store.get_setting(conn, CERTS) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _drop_cert(conn, site: str) -> None:
    allv = _certs(conn)
    if allv.pop(site, None) is not None:
        store.set_setting(conn, CERTS, json.dumps(allv, sort_keys=True))


def check_chain(pem, csr_pem: str, name: str, now: float) -> dict | None:
    """{sha256, not_after} of a chain an exit sent back, when its first certificate is for the request's key and names, and in date."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    if not isinstance(pem, str) or len(pem) > 16384 or not pem.startswith('-----BEGIN CERTIFICATE-----'):
        return None
    try:
        chain = x509.load_pem_x509_certificates(pem.encode('ascii'))
        leaf, csr = chain[0], x509.load_pem_x509_csr(csr_pem.encode('ascii'))
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except (ValueError, UnicodeError, IndexError, x509.ExtensionNotFound):
        return None
    der = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    at = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    if der(leaf.public_key()) != der(csr.public_key()) or name not in names or not leaf.not_valid_before_utc <= at < leaf.not_valid_after_utc:
        return None
    return {'sha256': hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest(), 'not_after': int(leaf.not_valid_after_utc.timestamp())}


def take_certs(conn, exit_: str, status: dict, now: int) -> list[str]:
    """The sites' certificates an exit sent with its status (site_certs: {site: chain}), each kept only from the exit that signs
    for that site and only when it is for the site's own request. Inside the caller's transaction. Returns the sites whose changed."""
    got = (status or {}).get('site_certs')
    if not isinstance(got, dict):
        return []
    allv, changed = _certs(conn), []
    for site, pem in list(got.items())[:MAX_CLIENTS]:
        if not isinstance(site, str) or issuer(conn, site) != exit_:
            continue
        csr = csr_of(conn, site)
        ok = check_chain(pem, csr, name_of(site, of(conn, site)['zone']), now) if csr else None
        if ok is None or (allv.get(site) or {}).get('sha256') == ok['sha256']:
            continue
        allv[site] = {'pem': pem, **ok, 'exit': exit_, 'at': now}
        changed.append(site)
    if changed:
        store.set_setting(conn, CERTS, json.dumps(allv, sort_keys=True))
    return changed


def cert_for(conn, site: str, now: int | None = None) -> str | None:
    """The chain the site's bundle carries: the one an exit had signed for its current request."""
    held = _certs(conn).get(site)
    csr = csr_of(conn, site)
    if not held or not csr:
        return None
    ok = check_chain(held['pem'], csr, name_of(site, of(conn, site)['zone']), now if now is not None else time.time())
    return held['pem'] if ok else None


# ── what a site's bundle holds ──────────────────────────────────────
def site_part(conn, network, site: str, now: int | None = None) -> dict[str, tuple[int, str]] | None:
    """{path: (mode, content)} of a site's DNS (dns.json, internal.json, cert.pem), or None when it is off there."""
    from . import edgedns
    s = of(conn, site)
    if not s['on'] or not _is_site(conn, site):
        return None
    name = name_of(site, s['zone'])
    split = edgedns.site_files(conn, network, [site] + ([s['pair']] if s['pair'] else []))
    tokens = {h: label for label, h in conn.execute('SELECT label, token_sha256 FROM edge_site_dns_clients WHERE site = ? AND revoked IS NULL '
                                                    'ORDER BY label', (site,)).fetchall()}
    cfg = {'version': 1, 'site': site, 'name': name, 'listen': s['listen'], 'ranges': s['lan_ranges'], 'dot': s['dot'], 'doh': s['doh'],
           'upstream': s['upstream'], 'fallback_plain': s['fallback_plain'], 'any_with_token': s['any_with_token'],
           'token_sources': s['token_sources'], 'tokens': tokens, 'names': split['names'], 'cert': cert_kind(conn, s)['kind'],
           'log': {'names': s['log_names'], 'keep_days': s['keep_days']}, 'valid_days': s['valid_days']}
    out = {FILE: (0o600, json.dumps(cfg, indent=1, sort_keys=True) + '\n'),
           INTERNAL: (0o644, json.dumps({'version': 1, 'zones': split['zones']}, sort_keys=True) + '\n')}
    pem = cert_for(conn, site, now)
    if pem:
        out[CERT] = (0o644, pem)
    return out


# ── on the connector: site/dns.json ─────────────────────────────────
NODE_KEYS = {'version', 'site', 'name', 'listen', 'ranges', 'dot', 'doh', 'upstream', 'fallback_plain', 'any_with_token', 'token_sources',
             'tokens', 'names', 'cert', 'log', 'valid_days'}


def parse(text: str | None, node: str | None = None, avoid=()) -> dict | None:
    """A site/dns.json the connector may take, None for none, or SiteDnsError. avoid: the container's own networks, which no LAN
    range may meet (a source Docker proxied would fall inside one, and the resolver would be open)."""
    if not text:
        return None
    try:
        cfg = json.loads(text)
    except ValueError:
        raise SiteDnsError('site/dns.json is not JSON') from None
    if not isinstance(cfg, dict) or set(cfg) != NODE_KEYS or cfg['version'] != 1:
        raise SiteDnsError(f'site/dns.json has exactly {", ".join(sorted(NODE_KEYS))} (version 1)')
    if node is not None and cfg['site'] != node:
        raise SiteDnsError(f'site/dns.json is for {cfg["site"]!r}, not {node}')
    if not isinstance(cfg['name'], str) or not devicedns.DOMAIN.fullmatch(cfg['name']) or not cfg['name'].startswith(f'{cfg["site"]}.{LABEL}.'):
        raise SiteDnsError('the site\'s DNS name is <site>.dns.<zone>')
    try:
        listen = ipaddress.ip_address(cfg['listen'])
        ranges = [ipaddress.ip_network(r) for r in cfg['ranges']]
        sources = [ipaddress.ip_network(r) for r in cfg['token_sources']]
        mine = [ipaddress.ip_network(str(a), strict=False) for a in avoid]
    except (ValueError, TypeError):
        raise SiteDnsError('listen is an address, ranges and token_sources are networks') from None
    if not any(listen in n for n in PRIVATE) or not 1 <= len(ranges) <= MAX_RANGES or len(sources) > MAX_SOURCES:
        raise SiteDnsError('listen is a private address, and there are 1 to 16 LAN ranges')
    if listen.version != 4 or any(n.version != 4 for n in ranges + sources):
        raise SiteDnsError(IPV4_ONLY)
    for r in ranges:
        if not any(r.version == p.version and r.subnet_of(p) for p in PRIVATE):
            raise SiteDnsError(f'{r} is not a private range')
        for m in mine:
            if r.version == m.version and r.overlaps(m):
                raise SiteDnsError(f'{r} meets the container\'s own network {m}: refused, or every source Docker passes on would be answered')
    if any(s.prefixlen < (8 if s.version == 4 else 16) for s in sources) or (sources and not cfg['any_with_token']):
        raise SiteDnsError('token_sources are listed networks, with any_with_token, never every address')
    for k in ('dot', 'doh', 'fallback_plain', 'any_with_token'):
        if not isinstance(cfg[k], bool):
            raise SiteDnsError(f'{k} is true or false')
    if cfg['cert'] not in ('acme', 'private') or type(cfg['valid_days']) is not int or not 1 <= cfg['valid_days'] <= 30:
        raise SiteDnsError('cert is acme or private, valid_days 1 to 30')
    if not isinstance(cfg['tokens'], dict) or len(cfg['tokens']) > MAX_CLIENTS or \
            any(not re.fullmatch(r'[0-9a-f]{64}', str(h)) or not isinstance(d, str) or not CLIENT_LABEL.fullmatch(d) for h, d in cfg['tokens'].items()):
        raise SiteDnsError('tokens is {sha-256 hex: label}')
    if not isinstance(cfg['names'], dict) or len(cfg['names']) > 1000:
        raise SiteDnsError('names is {<resource>.edge.internal: address}')
    for n, a in cfg['names'].items():
        try:
            ok = isinstance(n, str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}\.' + re.escape(SUFFIX), n) and ipaddress.IPv4Address(a)
        except ValueError:
            ok = False
        if not ok:
            raise SiteDnsError(f'{str(n)[:80]!r}: a name is <resource>.{SUFFIX}, at an IPv4 address of the site\'s LAN')
    lg = cfg['log']
    if not isinstance(lg, dict) or not isinstance(lg.get('names'), bool) or type(lg.get('keep_days')) is not int or not 1 <= lg['keep_days'] <= 14:
        raise SiteDnsError('log is {names: true or false, keep_days: 1 to 14}')
    try:
        if devicedns._upstreams(cfg['upstream']) != cfg['upstream']:
            raise devicedns.DnsClientError('not as the controller writes it')
    except devicedns.DnsClientError:
        raise SiteDnsError('upstream is at most 3 servers, each {address, port, name}') from None
    return cfg


def files_of(folder) -> dict[str, str]:
    """site/'s files in a set: {dns.json, internal.json, cert.pem} as they are there."""
    from pathlib import Path
    out = {}
    for rel in (FILE, INTERNAL, CERT):
        p = Path(folder) / rel
        if p.is_file() and not p.is_symlink():
            out[rel] = p.read_text()
    return out


# ── what LAN devices set ────────────────────────────────────────────
def setup(conn, site: str, token: str | None = None) -> dict:
    """What the LAN's devices and DHCP are set to: the addresses (DHCP's, plain DNS, has the pair's too), the DoH URL and DoT name,
    the authority when it is the connector's own, and the lines for Apple, Android, Windows and Linux (devicedns's, which name no
    product). The encrypted settings name this connector only: the pair has another name, certificate and tokens, so a device
    sent to its address with this one's name would fail the TLS check (pair_note says so)."""
    s = of(conn, site)
    name = name_of(site, s['zone'])
    pair = of(conn, s['pair']) if s['pair'] else None
    addrs = [s['listen']] + ([pair['listen']] if pair and pair['on'] and pair['listen'] else [])
    port = f':{s["doh_port"]}' if s['doh_port'] != 443 else ''
    doh = f'https://{name}{port}/dns-query' + (f'/{token}' if token else '')
    dot = f'{token}.{name}' if token else name
    c = cert_kind(conn, s)
    st = ca_state(conn, site, pin=True) if c['kind'] == 'private' else {'pem': None, 'problem': None}
    return {'site': site, 'name': name, 'addresses': addrs, 'doh_url': doh, 'dot_host': dot, 'dot_port': cn.DNS_DOT_PORT,
            'token_included': bool(token), 'certificate': c['kind'], 'ca_pem': st['pem'] or '', 'ca_problem': st['problem'] or '',
            'dhcp': f'DNS servers: {", ".join(addrs)}, then the LAN\'s own resolver last',
            'pair_note': (f'plain DNS fails over to {s["pair"]}; encrypted DNS does not: set a device up for {s["pair"]} from its own setup '
                          'to use that one' if len(addrs) > 1 else ''),
            'mobileconfig': devicedns.mobileconfig(f'{site}-lan', doh, [s['listen']], [], st['pem']),
            'android': devicedns.android_text(dot, True, c['kind']),
            'windows': devicedns.windows_text(doh, s['listen'], None),
            'linux': devicedns.linux_text(dot, s['listen'], [], c['kind'])}


def listing(conn) -> dict:
    """The Sites page's encrypted DNS: per site, its settings, as text, its tokens (labels only) and its certificate's state."""
    sites = [r[0] for r in conn.execute("SELECT n.name FROM edge_nodes n JOIN edge_sites s ON s.name = n.name WHERE n.kind = 'site' "
                                        "AND s.state != 'retired' ORDER BY n.name").fetchall()]
    certs = _certs(conn)
    out = []
    for site in sites:
        s = of(conn, site)
        st = _status(conn, site)
        out.append({'site': site, **s, 'name': name_of(site, s['zone']), 'text': text(conn, site), 'certificate': cert_kind(conn, s)['kind'],
                    'issuer': issuer(conn, site), 'cert_not_after': (certs.get(site) or {}).get('not_after'), 'ca': bool(ca_state(conn, site)['pem']),
                    'state': st.get('state') or ('off' if not s['on'] else 'not reported yet'),
                    'clients': [{'label': r[0], 'created': r[1]} for r in conn.execute(
                        'SELECT label, created FROM edge_site_dns_clients WHERE site = ? AND revoked IS NULL ORDER BY label', (site,)).fetchall()]})
    return {'sites': out, 'zones': devicedns.zones(conn)}


# ── the crypto inventory ────────────────────────────────────────────
def inventory_rows(conn, row, first: str) -> list:
    """The site rows of the crypto inventory (inventory.py, beside devicedns.inventory_rows): always listed, saying which sites."""
    try:
        live = sorted(x for x in _all(conn) if of(conn, x)['on'])
        private = [x for x in live if cert_kind(conn, of(conn, x))['kind'] == 'private']
    except Exception:          # noqa: BLE001 - a database from before this: nothing on
        live, private = [], []
    where = f'Sites with it on: {", ".join(live)}. ' if live else 'No site has it on. '
    return [
        row('site-dns-tls', 'Sites', 'Encrypted DNS for a site\'s LAN (DNS over TLS and over HTTPS, in the site connector)',
            f'TLS 1.2 and 1.3, {first} first, then classical', 'classical-exception',
            f'{where}The connector terminates TLS itself, offering the hybrid groups first. Recorded exception: a LAN device whose DNS '
            'client has no hybrid group (Android\'s Private DNS, older stacks) gets the classical fallback (X25519, P-384, P-256), or it '
            'could not use encrypted DNS at all. Until: the fallback goes when the LAN devices\' resolvers offer ML-KEM.'),
        row('site-dns-ca', 'Sites', 'Encrypted DNS for a site\'s LAN: the connector\'s own authority and certificate',
            'ECDSA P-384, name-constrained to <site>.dns.<zone>, every IP address excluded', 'classical-exception',
            (f'Sites using it: {", ".join(private)}. ' if private else 'No site uses it. ')
            + 'Used when the name is not in a domain an exit can prove over DNS-01 (there a public certificate is signed for the '
            'connector\'s own P-384 key, which never leaves it). Made and kept in the connector\'s state volume; a stolen one signs for '
            'that site\'s name only, never an exit\'s or another site\'s. Recorded exception: no LAN device accepts a post-quantum '
            'certificate yet.'),
    ]
