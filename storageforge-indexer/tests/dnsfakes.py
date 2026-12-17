"""Fakes of the DNS hosts' HTTP APIs, each as a send(method, url, headers, body) -> (status, body) for dnsproviders: they keep a
zone in memory, as each API documents it, and check the token. Nothing here touches the network.

    FakePowerDNS   PowerDNS Authoritative's API v1 (also the hidden primary's, and what pdnsapi.py copies)
    FakeDeSEC, FakeHetzner, FakeCloudflare, FakeOVH, FakeGandi
"""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit

TOKEN = 'tok-secret-123'


def _j(status, obj=None):
    return status, (json.dumps(obj).encode() if obj is not None else b'')


class Fake:
    def __init__(self, zone='example.com'):
        self.zones = {zone: {}} if zone else {}   # zone -> {(name, type): {'ttl', 'values'}}; name relative, '@' the apex
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url))
        payload = json.loads(body) if body else None
        return self.handle(method, urlsplit(url), headers, payload)

    def sets(self, zone='example.com'):
        return {k: dict(v) for k, v in self.zones[zone].items()}


class FakePowerDNS(Fake):
    # PowerDNS's own default-soa-content: what a zone made without an SOA got before the hidden primary's configuration set one
    DEFAULT_SOA = 'a.misconfigured.dns.server.invalid hostmaster.@ 0 10800 3600 604800 3600'

    def __init__(self, zone='example.com', key=TOKEN):
        super().__init__(zone)
        self.key, self.meta, self.tsig, self.notified, self.crypto = key, {}, {}, [], {}
        self.kinds = {zone: 'Native'} if zone else {}
        self.soa = {zone: f'ns1.{zone}. h.{zone}. 1 1 1 1 1'} if zone else {}   # zone -> the SOA's content, as PowerDNS keeps it
        self.default_soa = self.DEFAULT_SOA
        self.soa_edit = {}                       # zone -> its SOA-EDIT

    def serial(self, zone):
        return int(self.soa[zone].split()[2])

    def _fq(self, zone, name):
        return (zone + '.') if name == '@' else f'{name}.{zone}.'

    def handle(self, method, u, headers, p):
        if headers.get('X-API-Key') != self.key:
            return _j(401, {'error': 'Unauthorized'})
        path = u.path
        m = re.fullmatch(r'/api/v1/servers/localhost(/.*)?', path)
        if not m:
            return _j(404, {'error': 'Not Found'})
        rest = m.group(1) or ''
        if rest == '/zones' and method == 'GET':
            return _j(200, [{'name': z + '.', 'id': z + '.', 'kind': self.kinds.get(z, 'Native')} for z in self.zones])
        if rest == '/zones' and method == 'POST':
            z = p['name'].rstrip('.')
            if z in self.zones:
                return _j(409, {'error': 'Conflict'})
            self.zones[z] = {('@', 'NS'): {'ttl': 3600, 'values': sorted(p.get('nameservers') or [])}} if p.get('nameservers') else {}
            self.kinds[z] = p.get('kind', 'Native')
            given = [r['content'] for rs in p.get('rrsets') or [] if rs['type'] == 'SOA' for r in rs['records']]
            self.soa[z] = given[0] if given else self.default_soa.replace('@', z)
            self.soa_edit[z] = p.get('soa_edit', '')
            return _j(201, {'name': p['name']})
        if rest == '/tsigkeys':
            if method == 'GET':
                return _j(200, [{'name': n + '.', 'id': n + '.', 'algorithm': a} for n, (a, _k) in self.tsig.items()])
            self.tsig[p['name'].rstrip('.')] = (p['algorithm'], p['key'])
            return _j(201, {})
        m = re.fullmatch(r'/tsigkeys/(.+)', rest)
        if m:
            n = unquote(m.group(1)).rstrip('.')
            if method == 'DELETE':
                self.tsig.pop(n, None)
                return _j(204)
            self.tsig[n] = (p['algorithm'], p['key'])
            return _j(200, {})
        m = re.fullmatch(r'/zones/([^/]+)(/.*)?', rest)
        if not m:
            return _j(404, {'error': 'Not Found'})
        z, sub = unquote(m.group(1)).rstrip('.'), m.group(2) or ''
        if z not in self.zones:
            return _j(404, {'error': 'Not Found'})
        if sub == '' and method == 'GET':
            rrsets = [{'name': self._fq(z, n), 'type': t, 'ttl': s['ttl'], 'records': [{'content': v, 'disabled': False} for v in s['values']],
                       'comments': []} for (n, t), s in sorted(self.zones[z].items())]
            rrsets.append({'name': z + '.', 'type': 'SOA', 'ttl': 3600, 'records': [{'content': self.soa.setdefault(z, f'ns1.{z}. h.{z}. 1 1 1 1 1'), 'disabled': False}]})
            return _j(200, {'name': z + '.', 'id': z + '.', 'kind': self.kinds.get(z), 'soa_edit': self.soa_edit.get(z, ''), 'rrsets': rrsets})
        if sub == '' and method == 'PUT':             # the zone's properties
            self.soa_edit[z] = p.get('soa_edit', self.soa_edit.get(z, ''))
            return _j(204)
        if sub == '' and method == 'PATCH':
            for rs in p['rrsets']:
                name = rs['name'].rstrip('.')
                rel = '@' if name == z else name[:-len(z) - 1]
                if rs['type'] == 'SOA':
                    self.soa[z] = rs['records'][0]['content']
                elif rs['changetype'] == 'DELETE':
                    self.zones[z].pop((rel, rs['type']), None)
                else:
                    self.zones[z][(rel, rs['type'])] = {'ttl': rs['ttl'], 'values': sorted(r['content'] for r in rs['records'])}
            return _j(204)
        if sub == '' and method == 'DELETE':
            self.zones.pop(z)
            self.soa.pop(z, None)
            return _j(204)
        if sub == '/notify':
            self.notified.append(z)
            return _j(200, {'result': 'Notification queued'})
        m = re.fullmatch(r'/metadata/([A-Z-]+)', sub)
        if m:
            if m.group(1) in ('SOA-EDIT-API', 'NSEC3PARAM', 'PRESIGNED', 'LUA-AXFR-SCRIPT', 'API-RECTIFY'):
                return _j(422, {'error': f"Unsupported metadata kind '{m.group(1)}'"})  # as PowerDNS 5 answers: zone properties
            self.meta[(z, m.group(1))] = p['metadata']
            return _j(200, p)
        if sub == '/cryptokeys':
            if method == 'GET':
                return _j(200, list(self.crypto.get(z, [])))
            n = {'ecdsap256sha256': 13, 'ecdsap384sha384': 14, 'ed25519': 15}.get(p['algorithm'])
            if n is None:
                return _j(422, {'error': f"Unknown algorithm: {p['algorithm']}"})
            k = {'id': len(self.crypto.get(z, [])) + 1, 'keytype': 'csk', 'active': True, 'algorithm': p['algorithm'].upper(),
                 'ds': [f'12345 {n} 2 {"ab" * 32}', f'12345 {n} 4 {"cd" * 48}'], 'dnskey': f'257 3 {n} AAAA'}
            self.crypto.setdefault(z, []).append(k)
            return _j(201, k)
        m = re.fullmatch(r'/cryptokeys/(\d+)', sub)
        if m:
            self.crypto[z] = [k for k in self.crypto.get(z, []) if k['id'] != int(m.group(1))]
            return _j(204)
        return _j(404, {'error': 'Not Found'})


class FakeDeSEC(Fake):
    def handle(self, method, u, headers, p):
        if headers.get('Authorization') != f'Token {TOKEN}':
            return _j(401, {'detail': 'Invalid token.'})
        m = re.fullmatch(r'/api/v1/domains/([^/]+)/rrsets/', u.path)
        if not m or m.group(1) not in self.zones:
            return _j(404, {'detail': 'Not found.'})
        z = self.zones[m.group(1)]
        if method == 'GET':
            out = [{'subname': '' if n == '@' else n, 'type': t, 'ttl': s['ttl'], 'records': s['values']} for (n, t), s in sorted(z.items())]
            out.append({'subname': '', 'type': 'NS', 'ttl': 3600, 'records': ['ns1.desec.io.', 'ns2.desec.org.']})
            return _j(200, out)
        for rs in p:
            k = (rs['subname'] or '@', rs['type'])
            if rs['records']:
                if rs['ttl'] < 3600:
                    return _j(400, [{'ttl': ['Ensure this value is greater than or equal to 3600.']}])
                z[k] = {'ttl': rs['ttl'], 'values': sorted(rs['records'])}
            else:
                z.pop(k, None)
        return _j(200, [])


class FakeHetzner(Fake):
    PER_PAGE = 2                     # small, so the paging is walked

    def handle(self, method, u, headers, p):
        if headers.get('Authorization') != f'Bearer {TOKEN}':
            return _j(401, {'error': {'code': 'unauthorized', 'message': 'unable to authenticate'}})
        m = re.fullmatch(r'/v1/zones/([^/]+)/rrsets(?:/([^/]+)/([A-Z]+))?', u.path)
        if not m or m.group(1) not in self.zones:
            return _j(404, {'error': {'code': 'not_found', 'message': 'zone not found'}})
        z = self.zones[m.group(1)]
        if method == 'GET':
            items = [{'name': n, 'type': t, 'ttl': s['ttl'], 'records': [{'value': v, 'comment': ''} for v in s['values']]}
                     for (n, t), s in sorted(z.items())]
            items.insert(0, {'name': '@', 'type': 'SOA', 'ttl': 3600, 'records': [{'value': 'hydrogen.ns.hetzner.com. x 1 1 1 1 1'}]})
            page = int(parse_qs(u.query).get('page', ['1'])[0])
            last = max(1, -(-len(items) // self.PER_PAGE))
            return _j(200, {'rrsets': items[(page - 1) * self.PER_PAGE:page * self.PER_PAGE],
                            'meta': {'pagination': {'page': page, 'last_page': last, 'next_page': page + 1 if page < last else None}}})
        if method == 'POST':
            k = (p['name'], p['type'])
            if k in z:
                return _j(409, {'error': {'code': 'uniqueness_error', 'message': 'exists'}})
            z[k] = {'ttl': p['ttl'], 'values': sorted(r['value'] for r in p['records'])}
            return _j(201, {'rrset': p})
        if method == 'DELETE':
            k = (unquote(m.group(2)), m.group(3))
            if k not in z:
                return _j(404, {'error': {'code': 'not_found', 'message': 'no rrset'}})
            del z[k]
            return _j(201, {'action': {'status': 'running'}})
        return _j(405, {})


class FakeCloudflare(Fake):
    def __init__(self, zone='example.com'):
        super().__init__(zone)
        self.records, self.next = {}, 1          # id -> api record; self.zones is not used

    def sets(self, zone='example.com'):
        from storageforge_edge import dnsproviders
        p = dnsproviders.Cloudflare({}, {'token': TOKEN}, self)
        return {(r['name'], r['type']): {'ttl': r['ttl'], 'values': r['values']} for r in p.list(zone)}

    def handle(self, method, u, headers, p):
        if headers.get('Authorization') != f'Bearer {TOKEN}':
            return _j(403, {'success': False, 'errors': [{'code': 10000, 'message': 'Authentication error'}]})
        if u.path == '/client/v4/zones':
            name = parse_qs(u.query).get('name', [''])[0]
            return _j(200, {'success': True, 'result': [{'id': 'z1', 'name': name}] if name == 'example.com' else []})
        m = re.fullmatch(r'/client/v4/zones/z1/dns_records(?:/(\w+))?', u.path)
        if not m:
            return _j(404, {'success': False})
        if method == 'GET':
            return _j(200, {'success': True, 'result': [{'id': i, **r} for i, r in sorted(self.records.items())],
                            'result_info': {'page': 1, 'total_pages': 1}})
        if method == 'POST':
            rid = f'r{self.next}'
            self.next += 1
            self.records[rid] = dict(p)
            return _j(200, {'success': True, 'result': {'id': rid}})
        if method == 'DELETE':
            self.records.pop(m.group(1), None)
            return _j(200, {'success': True, 'result': {'id': m.group(1)}})
        return _j(405, {})


class FakeOVH(Fake):
    APP_SECRET, CONSUMER = 'app-secret-xyz', 'consumer-abc'

    def __init__(self, zone='example.com'):
        super().__init__(zone)
        self.records, self.next, self.refreshed = {}, 1, 0

    def sets(self, zone='example.com'):
        out = {}
        for r in self.records.values():
            out.setdefault((r['subDomain'] or '@', r['fieldType']), {'ttl': r['ttl'], 'values': []})['values'].append(r['target'])
        return out

    def handle(self, method, u, headers, p):
        url = f'{u.scheme}://{u.netloc}{u.path}' + (f'?{u.query}' if u.query else '')
        body = json.dumps(p) if p is not None else ''
        want = '$1$' + hashlib.sha1('+'.join([self.APP_SECRET, self.CONSUMER, method, url, body, headers['X-Ovh-Timestamp']]).encode()).hexdigest()
        if headers.get('X-Ovh-Signature') != want or headers.get('X-Ovh-Consumer') != self.CONSUMER:
            return _j(403, {'message': 'Invalid signature'})
        m = re.fullmatch(r'/1.0/domain/zone/example.com/(record|refresh)(?:/(\d+))?', u.path)
        if not m:
            return _j(404, {'message': 'not found'})
        if m.group(1) == 'refresh':
            self.refreshed += 1
            return _j(200)
        if method == 'GET' and not m.group(2):
            return _j(200, sorted(self.records))
        if method == 'GET':
            r = self.records[int(m.group(2))]
            return _j(200, {'id': int(m.group(2)), 'zone': 'example.com', **r})
        if method == 'POST':
            self.records[self.next] = dict(p)
            self.next += 1
            return _j(200, {'id': self.next - 1})
        if method == 'DELETE':
            self.records.pop(int(m.group(2)), None)
            return _j(200)
        return _j(405, {})


class FakeGandi(Fake):
    def handle(self, method, u, headers, p):
        if headers.get('Authorization') != f'Bearer {TOKEN}':
            return _j(403, {'message': 'Access was denied'})
        m = re.fullmatch(r'/v5/livedns/domains/([^/]+)/records(?:/([^/]+)/([A-Z]+))?', u.path)
        if not m or m.group(1) not in self.zones:
            return _j(404, {'message': 'not found'})
        z = self.zones[m.group(1)]
        if method == 'GET':
            out = [{'rrset_name': n, 'rrset_type': t, 'rrset_ttl': s['ttl'], 'rrset_values': s['values']} for (n, t), s in sorted(z.items())]
            out.append({'rrset_name': '@', 'rrset_type': 'NS', 'rrset_ttl': 10800, 'rrset_values': ['ns-1.gandi.net.']})
            return _j(200, out)
        k = (unquote(m.group(2)), m.group(3))
        if method == 'PUT':
            if p['rrset_ttl'] < 300:
                return _j(400, {'message': 'ttl too small'})
            z[k] = {'ttl': p['rrset_ttl'], 'values': sorted(p['rrset_values'])}
            return _j(201, {'message': 'DNS Record Created'})
        if method == 'DELETE':
            z.pop(k, None)
            return _j(204)
        return _j(405, {})
