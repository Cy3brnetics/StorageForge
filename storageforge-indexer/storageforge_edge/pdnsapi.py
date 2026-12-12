"""The PowerDNS-compatible API: what Proxmox VE's SDN DNS plugin (PowerDNS) and acme.sh's dns_pdns (Proxmox's ACME DNS plugin among
them) call, served from the domains here with a scoped key (the SF Edge design, "DNS API for Proxmox and ACME clients").

    GET    /api/v1/servers                               the one server, localhost
    GET    /api/v1/servers/localhost
    GET    /api/v1/servers/localhost/zones[?zone=<z>.]   the zones the key has a scope in
    GET    /api/v1/servers/localhost/zones/<z>.[?rrsets=false]
    PATCH  /api/v1/servers/localhost/zones/<z>.          {rrsets: [{name, type, ttl, changetype REPLACE|DELETE, records: [{content, disabled}]}]}
    PUT    /api/v1/servers/localhost/zones/<z>./notify   (pushes the zone again: the exits' secondaries are notified by the primary)
    PUT    /api/v1/servers/localhost/zones/<z>./rectify  (nothing to do: the primary rectifies itself)

The key is X-API-Key, one made by a dnskey-add plan and shown once; only its SHA-256 is kept. Its scopes say in which zones, at which
names (patterns such as _acme-challenge.*, pve or *) and for which types it may change records: a PATCH with any rrset outside
them is refused whole (403) and changes nothing. A key's change is the one change here that is not a plan: it applies at once, is
in the audit chain as key:<name>, and the records it writes are labelled with its name on the Domains page.

**Private only.** The API answers addresses of private networks only (RFC 1918, 100.64/10 and IPv6 ULA, and loopback): the
controller's private bind, the edge network and the exits' client networks. Anything else gets 403 whatever key it shows, so a
page an operator chose to publish on the internet does not put this API there. A wrong key is counted against the address (10 a
minute).
"""
from __future__ import annotations

import ipaddress
import json
import time

from flask import request

from . import access, dnsrecords as dr, edgedns

SERVER = 'localhost'
BASE = f'/api/v1/servers/{SERVER}'
LIMIT = '120 per minute'
BAD_KEY_LIMIT = '10 per minute'
PRIVATE = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8',
                                                  'fc00::/7', '::1/128'))


def private(addr: str) -> bool:
    """An address of a private network (RFC 1918, 100.64/10, IPv6 ULA) or this host. Not Python's is_private: that counts the
    documentation ranges in, which are public."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in n for n in PRIVATE if n.version == ip.version)


def _json(app, obj, status=200):
    return app.response_class(json.dumps(obj, sort_keys=True, separators=(',', ':')), status=status, mimetype='application/json')


def _err(app, status: int, text: str):
    return _json(app, {'error': text}, status)


def _zone_obj(zone: str, serial: int) -> dict:
    return {'id': zone + '.', 'name': zone + '.', 'kind': 'Native', 'url': f'{BASE}/zones/{zone}.', 'serial': serial,
            'notified_serial': serial, 'edited_serial': serial, 'masters': [], 'dnssec': False, 'account': '', 'api_rectify': False,
            'nsec3param': '', 'nsec3narrow': False, 'presigned': False, 'soa_edit': '', 'soa_edit_api': 'DEFAULT'}


def _rrset(zone: str, rr: dict) -> dict:
    rtype = rr['type']
    return {'comments': [], 'name': dr.fqdn(rr['name'], zone), 'records': [{'content': v, 'disabled': False} for v in rr['values']],
            'ttl': rr['ttl'], 'type': rtype}


def install(app, ctl, limiter, trusted: access.Trusted) -> None:
    needs = app.extensions.setdefault('sfedge_needs', {})

    def key_route(rule: str, methods=('GET',)):
        def wrap(view):
            needs[view.__name__] = 'key'
            return app.route(rule, methods=list(methods), endpoint=view.__name__)(limiter.limit(LIMIT)(view))
        return wrap

    def client() -> str:
        return access.client_address(request.remote_addr, request.headers, trusted)

    bad = limiter.shared_limit(BAD_KEY_LIMIT, scope='dns-bad-key', key_func=client, deduct_when=lambda r: r.status_code == 401)

    def who(conn):
        """(key, None) or (None, an error response)."""
        if not private(client()):
            return None, _err(app, 403, 'this API answers private networks only')
        k = edgedns.key_row(conn, request.headers.get('X-API-Key', ''))
        if k is None:
            return None, _err(app, 401, 'Unauthorized')
        return k, None

    def serial(conn, zone: str) -> int:
        row = conn.execute('SELECT max(updated_at) FROM edge_records WHERE zone = ?', (zone,)).fetchone()
        return int(row[0] or 1)

    def zone_param(z: str) -> str | None:
        try:
            return dr.zone_name(z)
        except dr.RecordError:
            return None

    server = {'type': 'Server', 'id': SERVER, 'url': BASE, 'daemon_type': 'authoritative', 'version': '4.9.0',
              'config_url': f'{BASE}/config{{/config_setting}}', 'zones_url': f'{BASE}/zones{{/zone}}'}

    @key_route('/api/v1/servers')
    @bad
    def pdns_servers():
        with ctl.connect() as conn:
            _k, err = who(conn)
            return err or _json(app, [server])

    @key_route(BASE)
    @bad
    def pdns_server():
        with ctl.connect() as conn:
            _k, err = who(conn)
            return err or _json(app, server)

    @key_route(f'{BASE}/zones')
    @bad
    def pdns_zones():
        with ctl.connect() as conn:
            k, err = who(conn)
            if err:
                return err
            zones = edgedns.key_zones(k)
            want = request.args.get('zone')
            if want is not None:
                z = zone_param(want)
                zones = [x for x in zones if x == z]
            return _json(app, [_zone_obj(z, serial(conn, z)) for z in zones])

    @key_route(f'{BASE}/zones/<zid>', ('GET', 'PATCH', 'PUT', 'DELETE'))
    @bad
    def pdns_zone(zid: str):
        with ctl.connect() as conn:
            k, err = who(conn)
            if err:
                return err
            zone = zone_param(zid)
            if zone is None or zone not in edgedns.key_zones(k) or not edgedns.domain(conn, zone):
                return _err(app, 404, 'Not Found')
            if request.method == 'GET':
                out = _zone_obj(zone, serial(conn, zone))
                if request.args.get('rrsets', 'true') != 'false':
                    # the rrsets the key may see: those in its scope, by name and type
                    out['rrsets'] = [_rrset(zone, rr) for rr in edgedns.rrsets(conn, zone) if edgedns.allows(k, zone, rr['name'], rr['type'])]
                return _json(app, out)
            if request.method != 'PATCH':
                return _err(app, 405, 'Method Not Allowed')
            body = request.get_json(silent=True)
            if not isinstance(body, dict) or not isinstance(body.get('rrsets'), list) or len(body['rrsets']) > 200:
                return _err(app, 422, 'rrsets is a list')
            upsert, delete = [], []
            try:
                for rs in body['rrsets']:
                    if not isinstance(rs, dict):
                        return _err(app, 422, 'an rrset is an object')
                    name, rtype = dr.relative(rs.get('name'), zone), str(rs.get('type') or '').upper()
                    change = str(rs.get('changetype') or '').upper()
                    if change == 'DELETE' or (change == 'REPLACE' and not [r for r in rs.get('records') or [] if not r.get('disabled')]):
                        if rtype not in dr.TYPES:
                            return _err(app, 422, f'type {rtype[:20]} is not served here')
                        delete.append((name, rtype))
                    elif change == 'REPLACE':
                        values = [r.get('content') for r in rs['records'] if isinstance(r, dict) and not r.get('disabled')]
                        ttl = rs.get('ttl') if type(rs.get('ttl')) is int else dr.DEFAULT_TTL
                        upsert.append(dr.check_rrset(zone, name, rtype, max(dr.MIN_TTL, min(dr.MAX_TTL, ttl)), values))
                    else:
                        return _err(app, 422, 'changetype is REPLACE or DELETE')
            except dr.RecordError as exc:
                return _err(app, 422, str(exc))
            try:
                edgedns.key_change(ctl, conn, k, zone, upsert, delete, client())
            except edgedns.DnsError as exc:
                return _err(app, exc.status, str(exc))
            return app.response_class(status=204)

    @key_route(f'{BASE}/zones/<zid>/<action>', ('PUT',))
    @bad
    def pdns_zone_action(zid: str, action: str):
        with ctl.connect() as conn:
            k, err = who(conn)
            if err:
                return err
            zone = zone_param(zid)
            if zone is None or zone not in edgedns.key_zones(k) or action not in ('notify', 'rectify'):
                return _err(app, 404, 'Not Found')
            if action == 'notify':
                edgedns.push(ctl, conn, zone, int(time.time()))
                return _json(app, {'result': 'Notification queued'})
            return _json(app, {'result': 'Rectified'})

