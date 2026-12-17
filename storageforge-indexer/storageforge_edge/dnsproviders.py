"""Where a domain's DNS is hosted, behind one small interface (the SF Edge design, "DNS hosting"):

    p = make(kind, options, secret)        options: what is not secret (a URL, a server); secret: a token or a TSIG key, unsealed
    p.list(zone)        -> [rrset]         every rrset of the zone as the host has it (dnsrecords' form), but its SOA
    p.apply(zone, upsert=[rrset], delete=[(name, type)])
    p.caps              {'types', 'alias', 'min_ttl', 'apex_ns', 'tested'}

    kind        what it talks to                                              tested here against
    pdns        PowerDNS Authoritative's HTTP API (X-API-Key): also the        a real PowerDNS container (test_edge_dns_live)
                hidden primary, through PowerDNS's own extras below
    rfc2136     any server that takes dynamic updates with TSIG (BIND, Knot,   a real PowerDNS container
                PowerDNS), read with a zone transfer
    desec       deSEC (desec.io), its rrsets API (Token)                       a fake of its documented API only
    hetzner     Hetzner's DNS in its Cloud API (api.hetzner.cloud, Bearer)     a fake of its documented API only
    cloudflare  Cloudflare's API v4 (Bearer token, Zone.DNS edit)              a fake of its documented API only
    ovh         OVH's API (application key, secret and consumer key, signed)   a fake of its documented API only
    gandi       Gandi's LiveDNS v5 (a personal access token)                   a fake of its documented API only

Every call over HTTPS uses Python's TLS with the system's certificates and OpenSSL's default groups (X25519MLKEM768 first with
OpenSSL 3.5): the provider's server chooses, which is why it is a recorded exception in the crypto inventory once a domain is at a
provider (dns-provider-tls). Nothing follows a redirect, and a token is never in a URL, a log line or an error's text.

send(method, url, headers, body) -> (status, body) is the one way out, so the tests put a fake in its place.
"""
from __future__ import annotations

import hashlib
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
import dns.update

from . import dnsrecords as dr

KINDS = ('pdns', 'rfc2136', 'desec', 'hetzner', 'cloudflare', 'ovh', 'gandi')
LABELS = {'pdns': 'PowerDNS (its HTTP API)', 'rfc2136': 'RFC 2136 dynamic updates (BIND, Knot, PowerDNS)', 'desec': 'deSEC',
          'hetzner': 'Hetzner DNS', 'cloudflare': 'Cloudflare', 'ovh': 'OVH', 'gandi': 'Gandi LiveDNS'}
TESTED = {'pdns': 'real', 'rfc2136': 'real', 'desec': 'fake', 'hetzner': 'fake', 'cloudflare': 'fake', 'ovh': 'fake', 'gandi': 'fake'}
SECRETS = {'pdns': ('api_key',), 'rfc2136': ('tsig_secret',), 'desec': ('token',), 'hetzner': ('token',), 'cloudflare': ('token',),
           'ovh': ('application_secret', 'consumer_key'), 'gandi': ('token',)}
OPTIONS = {'pdns': ('url', 'server_id', 'cafile'), 'rfc2136': ('server', 'port', 'tsig_name', 'tsig_algorithm'), 'desec': (),
           'hetzner': (), 'cloudflare': (), 'ovh': ('endpoint', 'application_key'), 'gandi': ()}
TSIG_ALGORITHMS = ('hmac-sha256', 'hmac-sha384', 'hmac-sha512')
# what the hidden primary may sign a domain with: DNSSEC's number -> (PowerDNS's name, what a person reads). Only what RFC 8624 still
# recommends for signing or allows: never the SHA-1 ones (5, 7), and not RSA (8, 10), whose signatures are several times larger
DNSSEC_ALGORITHMS = {13: ('ecdsap256sha256', 'ECDSA P-256'), 14: ('ecdsap384sha384', 'ECDSA P-384'), 15: ('ed25519', 'Ed25519')}
DNSSEC_DEFAULT = 13
TIMEOUT = 30
OVH_ENDPOINTS = {'ovh-eu': 'https://eu.api.ovh.com/1.0', 'ovh-ca': 'https://ca.api.ovh.com/1.0', 'ovh-us': 'https://api.us.ovhcloud.com/1.0'}


class ProviderError(RuntimeError):
    """A host that refused or could not be reached. The text never holds a token."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def https_send(method: str, url: str, headers: dict, body: bytes | None, cafile: str | None = None, pinned: bool = False) -> tuple[int, bytes]:
    """pinned: the server's certificate is cafile itself (the controller's internal one), so its name is not checked."""
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    if pinned and cafile:
        ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, method=method, headers={'User-Agent': 'dns-client', **headers})
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            return r.status, r.read(8 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(64 * 1024)
    except (urllib.error.URLError, OSError) as exc:
        raise ProviderError(f'{urllib.parse.urlsplit(url).hostname} could not be reached: {getattr(exc, "reason", exc)}') from None


class Provider:
    kind = ''
    caps = {'types': dr.TYPES, 'alias': False, 'min_ttl': dr.MIN_TTL, 'apex_ns': False}

    def __init__(self, options: dict | None, secret: dict | None, send=None):
        self.options, self.secret = dict(options or {}), dict(secret or {})
        self._send = send
        for k in SECRETS.get(self.kind, ()):
            if not self.secret.get(k):
                raise ProviderError(f'{LABELS[self.kind]} needs its {k.replace("_", " ")}')

    @property
    def capabilities(self) -> dict:
        return {**self.caps, 'tested': TESTED[self.kind], 'label': LABELS[self.kind]}

    # an HTTP JSON call; the error names the host and the status, never the headers
    def call(self, method: str, url: str, headers: dict, payload=None, ok=(200, 201, 202, 204)):
        body = json.dumps(payload).encode() if payload is not None else None
        hdrs = {'Accept': 'application/json', **({'Content-Type': 'application/json'} if body is not None else {}), **headers}
        send = self._send or (lambda m, u, h, b: https_send(m, u, h, b, self.options.get('cafile'), self.options.get('pinned') == '1'))
        status, raw = send(method, url, hdrs, body)
        if status not in ok:
            msg = ''
            try:
                got = json.loads(raw or b'{}')
                msg = str(got.get('error') or got.get('message') or got.get('detail') or got.get('errors') or '')[:300]
            except (ValueError, AttributeError):
                msg = (raw or b'')[:200].decode('utf-8', 'replace')
            raise ProviderError(f'{LABELS[self.kind]} answered {status} to {method} {urllib.parse.urlsplit(url).path}' + (f': {msg}' if msg else ''))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            raise ProviderError(f'{LABELS[self.kind]} answered something that is not JSON') from None

    def list(self, zone: str) -> list[dict]:
        raise NotImplementedError

    def apply(self, zone: str, upsert=(), delete=()) -> None:
        raise NotImplementedError

    def check_types(self, rrsets) -> None:
        for rr in rrsets:
            if rr['type'] == 'ALIAS' and not self.caps['alias']:
                raise ProviderError(f'{LABELS[self.kind]} has no ALIAS: give {rr["name"]} A and AAAA records instead')
            if rr['type'] not in self.caps['types'] and rr['type'] != 'ALIAS':
                raise ProviderError(f'{LABELS[self.kind]} does not take {rr["type"]} records')
            if rr['ttl'] < self.caps['min_ttl']:
                raise ProviderError(f'{LABELS[self.kind]} takes a TTL of {self.caps["min_ttl"]} seconds or more ({rr["name"]} {rr["type"]})')


def _read(zone: str, name: str, rtype: str, ttl, values) -> dict | None:
    """An rrset a host gave, in the kept form; None for one this page does not keep (SOA, DNSSEC's own)."""
    rtype = str(rtype).upper()
    if rtype not in dr.TYPES:
        return None
    try:
        return dr.check_rrset(zone, name, rtype, max(dr.MIN_TTL, min(dr.MAX_TTL, int(ttl or dr.DEFAULT_TTL))), list(values))
    except dr.RecordError:
        return None


# ── PowerDNS ────────────────────────────────────────────────────────
class PowerDNS(Provider):
    """PowerDNS Authoritative's API v1. options: url (http(s)://host:8081, or the server's own URL ending in /servers/<id>),
    server_id (localhost), cafile (to trust a private certificate). The hidden primary is one of these, with the extras below."""
    kind = 'pdns'
    caps = {'types': dr.TYPES, 'alias': True, 'min_ttl': dr.MIN_TTL, 'apex_ns': True}

    @property
    def base(self) -> str:
        url = str(self.options.get('url') or '').rstrip('/')
        if not url.startswith(('http://', 'https://')):
            raise ProviderError('the PowerDNS API is an http:// or https:// address')
        if '/servers/' not in url:
            url = f'{url}/api/v1/servers/{self.options.get("server_id") or "localhost"}'
        return url

    def req(self, method, path, payload=None, ok=(200, 201, 204)):
        return self.call(method, self.base + path, {'X-API-Key': self.secret['api_key']}, payload, ok)

    @staticmethod
    def zid(zone: str) -> str:
        return urllib.parse.quote(zone + '.', safe='.')

    def zones(self) -> list[str]:
        return sorted(z['name'].rstrip('.') for z in self.req('GET', '/zones') or [])

    def zone(self, zone: str) -> dict | None:
        try:
            return self.req('GET', f'/zones/{self.zid(zone)}')
        except ProviderError as exc:
            if ' 404 ' in str(exc) or ' 422 ' in str(exc):
                return None
            raise

    def list(self, zone):
        z = self.zone(zone)
        if z is None:
            raise ProviderError(f'PowerDNS has no zone {zone}')
        out = []
        for rs in z.get('rrsets') or []:
            rr = _read(zone, rs['name'], rs['type'], rs.get('ttl'), [r['content'] for r in rs.get('records') or [] if not r.get('disabled')])
            if rr:
                out.append(rr)
        return out

    def apply(self, zone, upsert=(), delete=()):
        self.check_types(upsert)
        rrsets = [{'name': dr.fqdn(rr['name'], zone), 'type': rr['type'], 'ttl': rr['ttl'], 'changetype': 'REPLACE',
                   'records': [{'content': v, 'disabled': False} for v in rr['values']]} for rr in upsert]
        rrsets += [{'name': dr.fqdn(n, zone), 'type': t, 'changetype': 'DELETE'} for n, t in delete]
        if rrsets:
            self.req('PATCH', f'/zones/{self.zid(zone)}', {'rrsets': rrsets})

    # the hidden primary's extras
    def create_zone(self, zone: str, nameservers: list[str], kind: str = 'Master', soa: str | None = None, soa_ttl: int = 3600,
                    soa_edit: str = '') -> None:
        body = {'name': zone + '.', 'kind': kind, 'nameservers': nameservers, 'soa_edit_api': 'DEFAULT', 'soa_edit': soa_edit}
        if soa:                  # else PowerDNS makes one from its default-soa-content
            body['rrsets'] = [{'name': zone + '.', 'type': 'SOA', 'ttl': soa_ttl, 'records': [{'content': soa, 'disabled': False}]}]
        self.req('POST', '/zones', body)

    @staticmethod
    def soa_of(zone: str, z: dict) -> str | None:
        """The content of the apex SOA in a zone as zone() gave it (list() leaves the SOA out)."""
        for rs in z.get('rrsets') or []:
            if rs.get('type') == 'SOA' and str(rs.get('name', '')).rstrip('.').lower() == zone:
                return next((r['content'] for r in rs.get('records') or [] if not r.get('disabled')), None)
        return None

    def set_soa(self, zone: str, content: str, ttl: int = 3600) -> None:
        self.req('PATCH', f'/zones/{self.zid(zone)}', {'rrsets': [{'name': zone + '.', 'type': 'SOA', 'ttl': ttl, 'changetype': 'REPLACE',
                                                                    'records': [{'content': content, 'disabled': False}]}]})

    def set_soa_edit(self, zone: str, kind: str) -> None:
        self.req('PUT', f'/zones/{self.zid(zone)}', {'soa_edit': kind})

    def delete_zone(self, zone: str) -> None:
        self.req('DELETE', f'/zones/{self.zid(zone)}', ok=(200, 204, 404))

    def set_metadata(self, zone: str, kind: str, values: list[str]) -> None:
        self.req('PUT', f'/zones/{self.zid(zone)}/metadata/{kind}', {'kind': kind, 'metadata': values}, ok=(200, 204))

    def notify(self, zone: str) -> None:
        self.req('PUT', f'/zones/{self.zid(zone)}/notify', ok=(200, 204))

    def tsigkeys(self) -> dict:
        return {k['name'].rstrip('.'): k for k in self.req('GET', '/tsigkeys') or []}

    def put_tsigkey(self, name: str, secret_b64: str, algorithm: str = 'hmac-sha256') -> None:
        have = self.tsigkeys()
        if name in have:
            self.req('PUT', f'/tsigkeys/{urllib.parse.quote(have[name]["id"], safe="")}', {'name': name, 'algorithm': algorithm, 'key': secret_b64})
        else:
            self.req('POST', '/tsigkeys', {'name': name, 'algorithm': algorithm, 'key': secret_b64})

    def delete_tsigkey(self, name: str) -> None:
        have = self.tsigkeys()
        if name in have:
            self.req('DELETE', f'/tsigkeys/{urllib.parse.quote(have[name]["id"], safe="")}', ok=(200, 204, 404))

    def cryptokeys(self, zone: str) -> list[dict]:
        return self.req('GET', f'/zones/{self.zid(zone)}/cryptokeys') or []

    def add_cryptokey(self, zone: str, algorithm: int = DNSSEC_DEFAULT) -> dict:
        # one combined key, of one of DNSSEC_ALGORITHMS: classical, as all of DNSSEC is (a recorded exception)
        if algorithm not in DNSSEC_ALGORITHMS:
            raise ProviderError(f'DNSSEC algorithm {algorithm} is not one this controller signs with')
        return self.req('POST', f'/zones/{self.zid(zone)}/cryptokeys', {'keytype': 'csk', 'active': True, 'published': True,
                                                                         'algorithm': DNSSEC_ALGORITHMS[algorithm][0]})

    def delete_cryptokey(self, zone: str, key_id) -> None:
        self.req('DELETE', f'/zones/{self.zid(zone)}/cryptokeys/{int(key_id)}', ok=(200, 204, 404))


# ── RFC 2136 ────────────────────────────────────────────────────────
class Rfc2136(Provider):
    """Dynamic updates (RFC 2136) signed with TSIG, and a zone transfer (with the same key) to read the zone. options: server (an
    address), port (53), tsig_name, tsig_algorithm (hmac-sha256)."""
    kind = 'rfc2136'
    caps = {'types': tuple(t for t in dr.TYPES if t != 'ALIAS'), 'alias': False, 'min_ttl': dr.MIN_TTL, 'apex_ns': True}

    def _tsig(self) -> dict:
        name = str(self.options.get('tsig_name') or '')
        alg = str(self.options.get('tsig_algorithm') or 'hmac-sha256')
        if not name or alg not in TSIG_ALGORITHMS:
            raise ProviderError(f'RFC 2136 needs a TSIG key name and one of {", ".join(TSIG_ALGORITHMS)}')
        return {'name': name, 'algorithm': alg, 'secret': self.secret['tsig_secret']}

    @property
    def where(self) -> tuple[str, int]:
        return str(self.options.get('server') or ''), int(self.options.get('port') or 53)

    def list(self, zone):
        server, port = self.where
        try:
            rrsets, _notes = dr.axfr(server, zone, port, self._tsig())
        except dr.RecordError as exc:
            raise ProviderError(str(exc)) from None
        return rrsets

    def apply(self, zone, upsert=(), delete=()):
        self.check_types(upsert)
        t = self._tsig()
        ring = dns.tsigkeyring.from_text({t['name']: (t['algorithm'], t['secret'])})
        u = dns.update.UpdateMessage(zone + '.', keyring=ring, keyname=dns.name.from_text(t['name']),
                                     keyalgorithm=dns.name.from_text(t['algorithm']))
        for n, ty in delete:
            u.delete(dr.fqdn(n, zone), ty)
        for rr in upsert:
            u.replace(dr.fqdn(rr['name'], zone), rr['ttl'], rr['type'], *rr['values'])
        server, port = self.where
        try:
            resp = dns.query.tcp(u, server, port=port, timeout=TIMEOUT)
        except (dns.exception.DNSException, OSError) as exc:
            raise ProviderError(f'the update to {server}: {exc or type(exc).__name__}') from None
        if resp.rcode() != dns.rcode.NOERROR:
            raise ProviderError(f'{server} refused the update: {dns.rcode.to_text(resp.rcode())}')


# ── deSEC ───────────────────────────────────────────────────────────
class DeSEC(Provider):
    """deSEC's API: GET and a bulk PATCH of /domains/<zone>/rrsets/; an rrset with no records is deleted. deSEC signs every zone
    itself (DNSSEC on by default) and keeps the apex NS, DNSKEY and CDS/CDNSKEY its own."""
    kind = 'desec'
    caps = {'types': tuple(t for t in dr.TYPES if t != 'ALIAS'), 'alias': False, 'min_ttl': 3600, 'apex_ns': False}
    BASE = 'https://desec.io/api/v1'

    def _h(self):
        return {'Authorization': f'Token {self.secret["token"]}'}

    def list(self, zone):
        got = self.call('GET', f'{self.BASE}/domains/{zone}/rrsets/', self._h()) or []
        out = []
        for rs in got:
            if rs['type'] == 'NS' and not rs.get('subname'):
                continue                                   # deSEC's own
            rr = _read(zone, rs.get('subname') or '@', rs['type'], rs.get('ttl'), rs.get('records') or [])
            if rr:
                out.append(rr)
        return out

    def apply(self, zone, upsert=(), delete=()):
        self.check_types(upsert)
        body = [{'subname': '' if rr['name'] == '@' else rr['name'], 'type': rr['type'], 'ttl': rr['ttl'], 'records': rr['values']}
                for rr in upsert]
        body += [{'subname': '' if n == '@' else n, 'type': t, 'records': []} for n, t in delete]
        if body:
            self.call('PATCH', f'{self.BASE}/domains/{zone}/rrsets/', self._h(), body)


# ── Hetzner ─────────────────────────────────────────────────────────
class Hetzner(Provider):
    """Hetzner's DNS in the Cloud API: /zones/<zone>/rrsets, paged. An rrset is replaced by deleting it and making it again (the
    API's create refuses one that is there)."""
    kind = 'hetzner'
    caps = {'types': tuple(t for t in dr.TYPES if t not in ('ALIAS', 'SVCB', 'HTTPS', 'SSHFP')), 'alias': False, 'min_ttl': 60, 'apex_ns': False}
    BASE = 'https://api.hetzner.cloud/v1'

    def _h(self):
        return {'Authorization': f'Bearer {self.secret["token"]}'}

    def list(self, zone):
        out, page = [], 1
        while True:
            got = self.call('GET', f'{self.BASE}/zones/{zone}/rrsets?page={page}&per_page=100', self._h()) or {}
            for rs in got.get('rrsets') or []:
                if rs['type'] in ('SOA',) or (rs['type'] == 'NS' and rs['name'] == '@'):
                    continue
                rr = _read(zone, rs['name'], rs['type'], rs.get('ttl'), [r['value'] for r in rs.get('records') or []])
                if rr:
                    out.append(rr)
            pag = ((got.get('meta') or {}).get('pagination') or {})
            if not pag.get('next_page') or page >= int(pag.get('last_page') or page):
                return out
            page += 1

    def apply(self, zone, upsert=(), delete=()):
        self.check_types(upsert)
        have = {dr.key(r) for r in self.list(zone)} if upsert else set()
        for n, t in delete:
            self.call('DELETE', f'{self.BASE}/zones/{zone}/rrsets/{urllib.parse.quote(n, safe="@")}/{t}', self._h(), ok=(200, 201, 204, 404))
        for rr in upsert:
            if dr.key(rr) in have:
                self.call('DELETE', f'{self.BASE}/zones/{zone}/rrsets/{urllib.parse.quote(rr["name"], safe="@")}/{rr["type"]}', self._h())
            self.call('POST', f'{self.BASE}/zones/{zone}/rrsets', self._h(),
                      {'name': rr['name'], 'type': rr['type'], 'ttl': rr['ttl'], 'records': [{'value': v} for v in rr['values']]})


# ── Cloudflare ──────────────────────────────────────────────────────
def _unq(v: str) -> str:
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


class Cloudflare(Provider):
    """Cloudflare's API v4: one record per value. Names without the final dot; MX's preference, and SRV, CAA, SSHFP, TLSA, HTTPS and
    SVCB's fields, in their own keys. An ALIAS is Cloudflare's CNAME at the apex, which it flattens."""
    kind = 'cloudflare'
    caps = {'types': dr.TYPES, 'alias': True, 'min_ttl': 60, 'apex_ns': False}
    BASE = 'https://api.cloudflare.com/client/v4'

    def _h(self):
        return {'Authorization': f'Bearer {self.secret["token"]}'}

    def _zone_id(self, zone) -> str:
        got = self.call('GET', f'{self.BASE}/zones?name={urllib.parse.quote(zone)}', self._h()) or {}
        res = got.get('result') or []
        if not res:
            raise ProviderError(f'Cloudflare has no zone {zone} this token may see')
        return res[0]['id']

    def _records(self, zid: str) -> list[dict]:
        out, page = [], 1
        while True:
            got = self.call('GET', f'{self.BASE}/zones/{zid}/dns_records?per_page=1000&page={page}', self._h()) or {}
            out += got.get('result') or []
            info = got.get('result_info') or {}
            if page >= int(info.get('total_pages') or 1):
                return out
            page += 1

    @staticmethod
    def _value(r: dict) -> tuple[str, str]:
        t, d, c = r['type'], r.get('data') or {}, str(r.get('content') or '')
        dot = lambda h: h if h.endswith('.') else h + '.'          # noqa: E731
        if t == 'MX':
            return t, f'{r.get("priority", 0)} {dot(c)}'
        if t == 'SRV' and d:
            return t, f'{d["priority"]} {d["weight"]} {d["port"]} {dot(d["target"])}'
        if t == 'CAA' and d:
            return t, f'{d.get("flags", 0)} {d["tag"]} "{d["value"]}"'
        if t == 'SSHFP' and d:
            return t, f'{d["algorithm"]} {d["type"]} {d["fingerprint"]}'
        if t == 'TLSA' and d:
            return t, f'{d["usage"]} {d["selector"]} {d["matching_type"]} {d["certificate"]}'
        if t in ('HTTPS', 'SVCB') and d:
            return t, f'{d["priority"]} {dot(d["target"])} {d.get("value") or ""}'.strip()
        if t in ('CNAME', 'NS', 'PTR'):
            return t, dot(c)
        return t, c

    def list(self, zone):
        zid = self._zone_id(zone)
        sets: dict = {}
        for r in self._records(zid):
            t, v = self._value(r)
            name = r['name'].rstrip('.')
            if t == 'CNAME' and name == zone:
                t = 'ALIAS'
            if t == 'NS' and name == zone:
                continue
            k = (name, t)
            sets.setdefault(k, {'ttl': r.get('ttl') or 300, 'values': []})['values'].append(v)
        out = []
        for (name, t), s in sets.items():
            rr = _read(zone, name + '.', t, 300 if s['ttl'] == 1 else s['ttl'], s['values'])
            if rr:
                out.append(rr)
        return out

    def _body(self, zone: str, rr: dict, value: str) -> dict:
        t = 'CNAME' if rr['type'] == 'ALIAS' else rr['type']
        body = {'type': t, 'name': dr.fqdn(rr['name'], zone).rstrip('.'), 'ttl': rr['ttl']}
        f = value.split()
        if t == 'MX':
            body.update(priority=int(f[0]), content=f[1].rstrip('.'))
        elif t == 'SRV':
            body['data'] = {'priority': int(f[0]), 'weight': int(f[1]), 'port': int(f[2]), 'target': f[3].rstrip('.')}
        elif t == 'CAA':
            body['data'] = {'flags': int(f[0]), 'tag': f[1], 'value': _unq(value.split(None, 2)[2])}
        elif t == 'SSHFP':
            body['data'] = {'algorithm': int(f[0]), 'type': int(f[1]), 'fingerprint': f[2]}
        elif t == 'TLSA':
            body['data'] = {'usage': int(f[0]), 'selector': int(f[1]), 'matching_type': int(f[2]), 'certificate': f[3]}
        elif t in ('HTTPS', 'SVCB'):
            body['data'] = {'priority': int(f[0]), 'target': f[1], 'value': ' '.join(f[2:])}
        elif t in ('CNAME', 'NS', 'PTR'):
            body['content'] = value.rstrip('.')
        else:
            body['content'] = value
        return body

    def apply(self, zone, upsert=(), delete=()):
        self.check_types(upsert)
        zid = self._zone_id(zone)
        by_key: dict = {}
        for r in self._records(zid):
            t = r['type']
            name = r['name'].rstrip('.')
            n = '@' if name == zone else name[:-len(zone) - 1]
            if t == 'CNAME' and n == '@':
                t = 'ALIAS'
            by_key.setdefault((n, t), []).append(r['id'])
        for k in [*delete, *(dr.key(rr) for rr in upsert)]:
            for rid in by_key.pop(k, []):
                self.call('DELETE', f'{self.BASE}/zones/{zid}/dns_records/{rid}', self._h())
        for rr in upsert:
            for v in rr['values']:
                self.call('POST', f'{self.BASE}/zones/{zid}/dns_records', self._h(), self._body(zone, rr, v))


# ── OVH ─────────────────────────────────────────────────────────────
class OVH(Provider):
    """OVH's API: one record per value under /domain/zone/<zone>/record, then /refresh. Every request is signed: $1$ and the SHA-1
    of the application secret, the consumer key, the method, the URL, the body and the time (OVH's scheme, not ours: a
    recorded exception of the provider's)."""
    kind = 'ovh'
    caps = {'types': tuple(t for t in dr.TYPES if t not in ('ALIAS', 'HTTPS', 'SVCB')), 'alias': False, 'min_ttl': 60, 'apex_ns': False}

    @property
    def base(self) -> str:
        ep = str(self.options.get('endpoint') or 'ovh-eu')
        if ep not in OVH_ENDPOINTS:
            raise ProviderError(f'the OVH endpoint is one of {", ".join(OVH_ENDPOINTS)}')
        return OVH_ENDPOINTS[ep]

    def ovh(self, method, path, payload=None, now=None):
        url = self.base + path
        body = json.dumps(payload) if payload is not None else ''
        ts = str(int(now if now is not None else time.time()))
        sig = '$1$' + hashlib.sha1('+'.join([self.secret['application_secret'], self.secret['consumer_key'], method, url, body, ts]).encode()).hexdigest()  # noqa: S324 - OVH's own signing scheme
        return self.call(method, url, {'X-Ovh-Application': str(self.options.get('application_key') or ''), 'X-Ovh-Consumer': self.secret['consumer_key'],
                                       'X-Ovh-Timestamp': ts, 'X-Ovh-Signature': sig}, payload)

    def _ids(self, zone):
        return self.ovh('GET', f'/domain/zone/{zone}/record') or []

    def list(self, zone):
        sets: dict = {}
        for rid in self._ids(zone):
            r = self.ovh('GET', f'/domain/zone/{zone}/record/{int(rid)}') or {}
            t, sub = r.get('fieldType'), r.get('subDomain') or '@'
            if t == 'NS' and sub == '@':
                continue
            sets.setdefault((sub, t), {'ttl': r.get('ttl') or 3600, 'values': []})['values'].append(str(r.get('target') or ''))
        return [rr for (n, t), s in sets.items() if (rr := _read(zone, n, t, s['ttl'], s['values']))]

    def apply(self, zone, upsert=(), delete=()):
        self.check_types(upsert)
        drop = {*delete, *(dr.key(rr) for rr in upsert)}
        for rid in self._ids(zone):
            r = self.ovh('GET', f'/domain/zone/{zone}/record/{int(rid)}') or {}
            if ((r.get('subDomain') or '@'), r.get('fieldType')) in drop:
                self.ovh('DELETE', f'/domain/zone/{zone}/record/{int(rid)}')
        for rr in upsert:
            for v in rr['values']:
                self.ovh('POST', f'/domain/zone/{zone}/record', {'fieldType': rr['type'], 'subDomain': '' if rr['name'] == '@' else rr['name'],
                                                                  'target': v, 'ttl': rr['ttl']})
        self.ovh('POST', f'/domain/zone/{zone}/refresh')


# ── Gandi ───────────────────────────────────────────────────────────
class Gandi(Provider):
    """Gandi's LiveDNS v5: /livedns/domains/<zone>/records, an rrset per name and type, with a personal access token."""
    kind = 'gandi'
    caps = {'types': dr.TYPES, 'alias': True, 'min_ttl': 300, 'apex_ns': False}
    BASE = 'https://api.gandi.net/v5/livedns'

    def _h(self):
        return {'Authorization': f'Bearer {self.secret["token"]}'}

    def list(self, zone):
        out = []
        for rs in self.call('GET', f'{self.BASE}/domains/{zone}/records', self._h()) or []:
            if rs['rrset_type'] == 'NS' and rs['rrset_name'] == '@':
                continue
            rr = _read(zone, rs['rrset_name'], rs['rrset_type'], rs.get('rrset_ttl'), rs.get('rrset_values') or [])
            if rr:
                out.append(rr)
        return out

    def apply(self, zone, upsert=(), delete=()):
        self.check_types(upsert)
        for n, t in delete:
            self.call('DELETE', f'{self.BASE}/domains/{zone}/records/{urllib.parse.quote(n, safe="@")}/{t}', self._h(), ok=(200, 204, 404))
        for rr in upsert:
            self.call('PUT', f'{self.BASE}/domains/{zone}/records/{urllib.parse.quote(rr["name"], safe="@")}/{rr["type"]}', self._h(),
                      {'rrset_ttl': rr['ttl'], 'rrset_values': rr['values']})


CLASSES = {'pdns': PowerDNS, 'rfc2136': Rfc2136, 'desec': DeSEC, 'hetzner': Hetzner, 'cloudflare': Cloudflare, 'ovh': OVH, 'gandi': Gandi}


def make(kind: str, options: dict | None, secret: dict | None, send=None) -> Provider:
    if kind not in CLASSES:
        raise ProviderError(f'the DNS host is one of {", ".join(KINDS)}')
    return CLASSES[kind](options, secret, send)


def check_options(kind: str, options) -> dict:
    """The options a plan keeps for a provider (never a secret), checked."""
    if kind not in CLASSES:
        raise ProviderError(f'the DNS host is one of {", ".join(KINDS)}')
    if not isinstance(options, dict):
        options = {}
    out = {}
    for k in OPTIONS[kind]:
        v = options.get(k)
        if v in (None, ''):
            continue
        v = str(v).strip()
        if len(v) > 300 or any(c in v for c in '\n\r\x00 '):
            raise ProviderError(f'{k} is one word of at most 300 characters')
        out[k] = v
    if kind == 'pdns':
        url = out.get('url', '')
        if not url.startswith(('http://', 'https://')):
            raise ProviderError('the PowerDNS API is an http:// or https:// address, such as https://pdns.lan:8081')
    if kind == 'rfc2136':
        if not out.get('server'):
            raise ProviderError('RFC 2136 needs the server\'s address')
        if out.get('port') and not (out['port'].isdigit() and 1 <= int(out['port']) <= 65535):
            raise ProviderError('the port is 1 to 65535')
        if not out.get('tsig_name'):
            raise ProviderError('RFC 2136 needs the TSIG key\'s name')
        if out.get('tsig_algorithm', 'hmac-sha256') not in TSIG_ALGORITHMS:
            raise ProviderError(f'the TSIG algorithm is one of {", ".join(TSIG_ALGORITHMS)}')
    if kind == 'ovh':
        if out.get('endpoint', 'ovh-eu') not in OVH_ENDPOINTS:
            raise ProviderError(f'the OVH endpoint is one of {", ".join(OVH_ENDPOINTS)}')
        if not out.get('application_key'):
            raise ProviderError('OVH needs the application key')
    return out


def check_secret(kind: str, secret) -> dict:
    """The secret of a provider, as typed once: {name: text}, each field it needs and nothing else."""
    if not isinstance(secret, dict):
        raise ProviderError(f'{LABELS.get(kind, kind)} needs {", ".join(SECRETS.get(kind, ()))}')
    out = {}
    for k in SECRETS[kind]:
        v = secret.get(k)
        if not isinstance(v, str) or not v.strip() or len(v) > 4096 or any(c in v for c in '\n\r\x00'):
            raise ProviderError(f'{LABELS[kind]} needs its {k.replace("_", " ")}, one line')
        out[k] = v.strip()
    if kind == 'rfc2136':
        try:
            dns.tsigkeyring.from_text({'k': ('hmac-sha256', out['tsig_secret'])})
        except Exception:                                       # noqa: BLE001 - dnspython raises several kinds for bad base64
            raise ProviderError('the TSIG secret is base64') from None
    return out
