"""An internal domain's names pushed to the LAN's own DNS server, so the LAN's devices find them where they already ask (the SF Edge
design, "Internal DNS on the LAN"). The other way is the controller's own resolver: the hidden primary published on the LAN
(STORAGEFORGE_EDGE_DNS_BIND), answering the internal domains to private addresses only; the LAN's server forwards the domain to it.

    kind         what it talks to                                                   what it takes
    technitium   Technitium DNS Server's HTTP API (an API token)                   A, AAAA, CNAME, TXT, in a primary zone it is made
    pihole       Pi-hole v6's API (the app password: a session per push)            A and AAAA (local DNS records), CNAME
    adguard      AdGuard Home's API (a user and password: basic auth over TLS)      A, AAAA and CNAME, as DNS rewrites
    opnsense     OPNsense's Unbound API (an API key and secret)                     A and AAAA, as host overrides; then reconfigure

Every name inside the internal domain on that server is taken as this controller's: one it does not have is removed there, so the
domain is the controller's on it alone. Each is tested against a fake of its documented API only (tests/test_edge_dns.py). The
server's TLS is the server's (a recorded exception with the providers', dns-provider-tls); a server with a self-signed certificate
is trusted by its certificate's file (cafile), never by turning the check off.
"""
from __future__ import annotations

import base64
import json
import urllib.parse

from . import dnsproviders, dnsrecords as dr

KINDS = ('technitium', 'pihole', 'adguard', 'opnsense')
LABELS = {'technitium': 'Technitium DNS Server', 'pihole': 'Pi-hole', 'adguard': 'AdGuard Home', 'opnsense': 'OPNsense (Unbound)'}
SECRETS = {'technitium': ('token',), 'pihole': ('password',), 'adguard': ('password',), 'opnsense': ('api_secret',)}
OPTIONS = {'technitium': (), 'pihole': (), 'adguard': ('user',), 'opnsense': ('api_key',)}
TAKES = {'technitium': ('A', 'AAAA', 'CNAME', 'TXT'), 'pihole': ('A', 'AAAA', 'CNAME'), 'adguard': ('A', 'AAAA', 'CNAME'),
         'opnsense': ('A', 'AAAA')}
MARK = 'internal domain'                  # the description OPNsense's overrides get: no product name


class LanError(ValueError):
    pass


def check(v) -> dict:
    """{kind, url, options..., secret: {..}} as typed, checked. The caller seals the secret."""
    if not isinstance(v, dict) or v.get('kind') not in KINDS:
        raise LanError(f'the LAN\'s DNS server is one of {", ".join(KINDS)}')
    kind, url = v['kind'], str(v.get('url') or '').strip().rstrip('/')
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ('https', 'http') or not parts.hostname or parts.query or parts.fragment or len(url) > 300:
        raise LanError('the server\'s address is https://host[:port] (http:// on a trusted LAN only)')
    out = {'kind': kind, 'url': url}
    for k in (*OPTIONS[kind], 'cafile'):
        if v.get(k):
            s = str(v[k]).strip()
            if len(s) > 300 or any(c in s for c in '\n\r\x00'):
                raise LanError(f'{k} is one line')
            out[k] = s
    secret = v.get('secret')
    if not isinstance(secret, dict):
        raise LanError(f'{LABELS[kind]} needs {", ".join(SECRETS[kind])}')
    sec = {}
    for k in SECRETS[kind]:
        s = secret.get(k)
        if not isinstance(s, str) or not s.strip() or len(s) > 1024 or any(c in s for c in '\n\r\x00'):
            raise LanError(f'{LABELS[kind]} needs its {k.replace("_", " ")}, one line')
        sec[k] = s.strip()
    for k in OPTIONS[kind]:
        if not out.get(k):
            raise LanError(f'{LABELS[kind]} needs its {k.replace("_", " ")}')
    out['secret'] = sec
    return out


def entries(zone: str, rrsets: list[dict], kind: str) -> set[tuple[str, str, str]]:
    """(name, type, value) the server is to have: absolute names without the final dot."""
    out = set()
    for rr in rrsets:
        if rr['type'] not in TAKES[kind]:
            continue
        name = dr.fqdn(rr['name'], zone).rstrip('.')
        for v in rr['values']:
            out.add((name, rr['type'], v.rstrip('.') if rr['type'] == 'CNAME' else v))
    return out


class _Server:
    def __init__(self, cfg: dict, secret: dict, send=None):
        self.cfg, self.secret, self._send = cfg, secret, send

    def http(self, method: str, path: str, headers=None, body=None, form=None, ok=(200, 201, 204)):
        hdrs = {'Accept': 'application/json', **(headers or {})}
        raw = None
        if form is not None:
            raw = urllib.parse.urlencode(form).encode()
            hdrs['Content-Type'] = 'application/x-www-form-urlencoded'
        elif body is not None:
            raw = json.dumps(body).encode()
            hdrs['Content-Type'] = 'application/json'
        url = self.cfg['url'] + path
        send = self._send or (lambda m, u, h, b: dnsproviders.https_send(m, u, h, b, self.cfg.get('cafile')))
        status, got = send(method, url, hdrs, raw)
        if status not in ok:
            raise LanError(f'{LABELS[self.cfg["kind"]]} answered {status} to {method} {urllib.parse.urlsplit(url).path}')
        try:
            return json.loads(got) if got else None
        except ValueError:
            raise LanError(f'{LABELS[self.cfg["kind"]]} answered something that is not JSON') from None


def _in(zone: str, name: str) -> bool:
    return name == zone or name.endswith('.' + zone)


class Technitium(_Server):
    def _f(self, **kw):
        return {'token': self.secret['token'], **kw}

    def _ok(self, got):
        if not isinstance(got, dict) or got.get('status') != 'ok':
            raise LanError(f'Technitium refused: {str((got or {}).get("errorMessage") or "")[:200]}')
        return got.get('response') or {}

    def sync(self, zone, want):
        zones = self._ok(self.http('POST', '/api/zones/list', form=self._f()))
        if zone not in {z.get('name') for z in zones.get('zones') or []}:
            self._ok(self.http('POST', '/api/zones/create', form=self._f(zone=zone, type='Primary')))
        got = self._ok(self.http('POST', '/api/zones/records/get', form=self._f(domain=zone, zone=zone, listZone='true')))
        have = set()
        for r in got.get('records') or []:
            t, d = r.get('type'), r.get('rData') or {}
            v = {'A': d.get('ipAddress'), 'AAAA': d.get('ipAddress'), 'CNAME': d.get('cname'), 'TXT': d.get('text')}.get(t)
            if v is not None and _in(zone, r.get('name', '')):
                have.add((r['name'], t, f'"{v}"' if t == 'TXT' else v))
        for n, t, v in sorted(have - want):
            self._ok(self.http('POST', '/api/zones/records/delete', form=self._f(domain=n, zone=zone, type=t, **self._value(t, v))))
        for n, t, v in sorted(want - have):
            self._ok(self.http('POST', '/api/zones/records/add', form=self._f(domain=n, zone=zone, type=t, ttl='300', **self._value(t, v))))
        return len(want - have), len(have - want)

    @staticmethod
    def _value(t, v):
        return {'A': {'ipAddress': v}, 'AAAA': {'ipAddress': v}, 'CNAME': {'cname': v}, 'TXT': {'text': v.strip('"')}}[t]


class PiHole(_Server):
    def sync(self, zone, want):
        auth = self.http('POST', '/api/auth', body={'password': self.secret['password']})
        sid = ((auth or {}).get('session') or {}).get('sid')
        if not sid:
            raise LanError('Pi-hole did not take the password')
        h = {'X-FTL-SID': sid}
        try:
            cfg = (self.http('GET', '/api/config/dns', headers=h) or {}).get('config', {}).get('dns', {})
            have = set()
            for line in cfg.get('hosts') or []:
                parts = line.split()
                if len(parts) >= 2 and _in(zone, parts[1]):
                    have.add((parts[1], 'AAAA' if ':' in parts[0] else 'A', parts[0]))
            for line in cfg.get('cnameRecords') or []:
                parts = line.split(',')
                if len(parts) >= 2 and _in(zone, parts[0]):
                    have.add((parts[0], 'CNAME', parts[1]))
            for n, t, v in sorted(have - want):
                self.http('DELETE', self._path(n, t, v), headers=h)
            for n, t, v in sorted(want - have):
                self.http('PUT', self._path(n, t, v), headers=h)
        finally:
            self.http('DELETE', '/api/auth', headers=h, ok=(200, 204, 401, 404, 410))
        return len(want - have), len(have - want)

    @staticmethod
    def _path(n, t, v):
        item = f'{n},{v}' if t == 'CNAME' else f'{v} {n}'
        return f'/api/config/dns/{"cnameRecords" if t == "CNAME" else "hosts"}/{urllib.parse.quote(item, safe="")}'


class AdGuard(_Server):
    def sync(self, zone, want):
        basic = base64.b64encode(f'{self.cfg["user"]}:{self.secret["password"]}'.encode()).decode()
        h = {'Authorization': f'Basic {basic}'}
        have = set()
        for r in self.http('GET', '/control/rewrite/list', headers=h) or []:
            n, a = r.get('domain', ''), r.get('answer', '')
            if _in(zone, n):
                t = 'AAAA' if ':' in a else 'A' if a.replace('.', '').isdigit() else 'CNAME'
                have.add((n, t, a))
        for n, t, v in sorted(have - want):
            self.http('POST', '/control/rewrite/delete', headers=h, body={'domain': n, 'answer': v})
        for n, t, v in sorted(want - have):
            self.http('POST', '/control/rewrite/add', headers=h, body={'domain': n, 'answer': v})
        return len(want - have), len(have - want)


class OPNsense(_Server):
    def sync(self, zone, want):
        basic = base64.b64encode(f'{self.cfg["api_key"]}:{self.secret["api_secret"]}'.encode()).decode()
        h = {'Authorization': f'Basic {basic}'}
        got = self.http('POST', '/api/unbound/settings/searchHostOverride', headers=h, body={'current': 1, 'rowCount': -1}) or {}
        have, ids = set(), {}
        for r in got.get('rows') or []:
            n = f'{r.get("hostname")}.{r.get("domain")}' if r.get('hostname') else r.get('domain', '')
            if _in(zone, n) and r.get('rr') in ('A', 'AAAA'):
                k = (n, r['rr'], r.get('server', ''))
                have.add(k)
                ids[k] = r.get('uuid')
        for k in sorted(have - want):
            self.http('POST', f'/api/unbound/settings/delHostOverride/{urllib.parse.quote(str(ids[k]), safe="")}', headers=h, body={})
        for n, t, v in sorted(want - have):
            host, _, dom = n.partition('.') if n != zone else ('', '', zone)
            self.http('POST', '/api/unbound/settings/addHostOverride', headers=h,
                      body={'host': {'enabled': '1', 'hostname': host, 'domain': dom, 'rr': t, 'server': v, 'description': MARK}})
        if want != have:
            self.http('POST', '/api/unbound/service/reconfigure', headers=h, body={})
        return len(want - have), len(have - want)


CLASSES = {'technitium': Technitium, 'pihole': PiHole, 'adguard': AdGuard, 'opnsense': OPNsense}


def push(cfg: dict, secret: dict, zone: str, rrsets: list[dict], send=None) -> dict:
    """The internal domain's names onto the LAN's server. {added, removed}, or LanError."""
    server = CLASSES[cfg['kind']](cfg, secret, send)
    try:
        added, removed = server.sync(zone, entries(zone, rrsets, cfg['kind']))
    except dnsproviders.ProviderError as exc:
        raise LanError(str(exc)) from None
    return {'added': added, 'removed': removed}
