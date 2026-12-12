"""The Datacenter page (/datacenter): the whole estate at a glance, read from the index, and where each machine stands.

overview() puts together what other views already hold: the hosts and how fresh their scans are, pools from the graph, capacity from
mount_usage (capacity.usage, each filesystem once: a network mount counts on the host that holds it), 3-2-1 protection from the graph's health, and per host its disks and S.M.A.R.T. as the last scan read them.
It runs nothing on a host. Jobs and logs are read by the page from their own routes, each behind its own permission.

Locations are the one thing here a person types: site, room, rack and rack unit, and a free-text note, per machine (host_locations,
migration 097). Saving and clearing one takes map.edit, as the map's annotations do, and is in the audit log.
"""
from __future__ import annotations

import time

from .db import Conn, epoch, loads

STALE_SECS = 7 * 86400          # a scan older than this is stale: the page says so, and counts it apart
FIELDS = ('site', 'room', 'rack')
MAX_FIELD = 64
MAX_NOTE = 2000
MAX_U = 99
PROTECTION = ('protected', 'local-only', 'broken', 'unknown')


# ── locations ──────────────────────────────────────────────────────────

def locations(conn: Conn) -> dict[str, dict]:
    rows = conn.dicts('SELECT hostname, site, room, rack, rack_u, note, updated_by, updated_at FROM host_locations ORDER BY hostname')
    return {r['hostname']: {k: r[k] for k in ('site', 'room', 'rack', 'rack_u', 'note', 'updated_by', 'updated_at')} for r in rows}


def clean(body: dict) -> dict:
    """What a person typed, checked: short single-line names, a rack unit from 1 to 99 or none, and a note of at most 2000 characters."""
    if not isinstance(body, dict):
        raise ValueError('send a JSON object')
    out = {}
    for f in FIELDS:
        v = body.get(f)
        v = '' if v is None else str(v).strip()
        if len(v) > MAX_FIELD:
            raise ValueError(f'{f} is at most {MAX_FIELD} characters')
        if any(ord(ch) < 32 for ch in v):
            raise ValueError(f'{f} is one line of text')
        out[f] = v
    u = body.get('rack_u')
    if u in (None, ''):
        out['rack_u'] = None
    else:
        try:
            u = int(str(u).strip())
        except ValueError:
            raise ValueError('rack_u is a whole number') from None
        if not 1 <= u <= MAX_U:
            raise ValueError(f'rack_u is from 1 to {MAX_U}')
        out['rack_u'] = u
    note = body.get('note')
    note = '' if note is None else str(note).replace('\r\n', '\n').strip()
    if len(note) > MAX_NOTE:
        raise ValueError(f'the note is at most {MAX_NOTE} characters')
    if any(ord(ch) < 32 and ch not in '\n\t' for ch in note):
        raise ValueError('the note has control characters')
    out['note'] = note
    return out


def save_location(conn: Conn, host: str, body: dict, actor: str) -> dict:
    """Sets where `host` stands (a scanned host only). All fields empty clears it."""
    if not conn.scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': host}):
        raise LookupError(f'{host} has not been scanned')
    v = clean(body)
    if not any(v[f] for f in FIELDS) and v['rack_u'] is None and not v['note']:
        clear_location(conn, host)
        return {'host': host, 'location': None}
    now = int(time.time())
    conn.execute("""INSERT INTO host_locations (hostname, site, room, rack, rack_u, note, updated_by, updated_at)
                    VALUES (:h, :site, :room, :rack, :u, :note, :by, :t)
                    ON CONFLICT (hostname) DO UPDATE SET site = excluded.site, room = excluded.room, rack = excluded.rack,
                        rack_u = excluded.rack_u, note = excluded.note, updated_by = excluded.updated_by, updated_at = excluded.updated_at""",
                 {'h': host, 'site': v['site'], 'room': v['room'], 'rack': v['rack'], 'u': v['rack_u'], 'note': v['note'], 'by': actor, 't': now})
    return {'host': host, 'location': locations(conn).get(host)}


def clear_location(conn: Conn, host: str) -> bool:
    had = bool(conn.scalar('SELECT 1 FROM host_locations WHERE hostname = :h', {'h': host}))
    conn.execute('DELETE FROM host_locations WHERE hostname = :h', {'h': host})
    return had


# ── the overview ───────────────────────────────────────────────────────

def _state(last: int | None, last_job: str | None, now: int) -> str:
    if not last:
        return 'never'
    if last_job == 'failed':
        return 'offline'          # the last attempt to reach it failed
    if now - last > STALE_SECS:
        return 'stale'
    return 'online'


def _hardware(conn: Conn) -> dict[str, dict]:
    """Per host: its disks as lsblk listed them and their S.M.A.R.T. from the health collector, where it runs."""
    from . import steps_storage
    out: dict[str, dict] = {}
    try:
        listed = steps_storage.disks_of(conn)
    except Exception:            # an inventory the parser cannot read must not take the page with it
        listed = []
    for h in listed:
        out[h['host']] = {'disks': [{'name': d['name'], 'model': d.get('model'), 'media': d.get('media'), 'bus': d.get('bus'), 'size': d.get('size') or 0}
                                    for d in h['disks']]}
    for name, inv in conn.all('SELECT hostname, inventory_json FROM hosts'):
        inv = loads(inv, {}) or {}
        report = inv.get('health') if isinstance(inv, dict) else None
        smart = (report or {}).get('disks') or {}
        hw = out.setdefault(name, {'disks': []})
        hw['smart_collected'] = bool(report)
        for d in hw['disks']:
            s = smart.get(d['name'])
            d['smart'] = s.get('smart') if s else None
            d['temp'] = s.get('temp') if s else None
            d['power_on_hours'] = s.get('power_on_hours') if s else None
    return out


def _export(source: str | None) -> str:
    """The folder a network mount's source names on its server: 'nas:/srv/x[/sub]' → '/srv/x', '//nas/share' → 'share'."""
    src = (source or '').split('[')[0]
    if src.startswith('//'):
        return src[2:].partition('/')[2].lower()
    return src.partition(':')[2] or src


def overview(conn: Conn, now: int | None = None) -> dict:
    from .capacity import mount_rows, remote_of, scanned_hosts, usage
    from .graph import peer_names, worst
    now = int(now or time.time())
    hosts = conn.dicts('SELECT hostname, ip_address AS ip, os_info AS os, last_scanned_at FROM hosts ORDER BY hostname')
    last_job = dict(conn.all("""SELECT j.host, j.status FROM scan_jobs j
                                WHERE j.job_id = (SELECT max(k.job_id) FROM scan_jobs k WHERE k.host = j.host AND k.status NOT IN ('queued', 'running'))"""))
    where = locations(conn)
    hw = _hardware(conn)
    nodes = conn.all("SELECT kind, label, host, health, props_json FROM graph_nodes WHERE kind IN ('StoragePool', 'MountPoint') AND host IS NOT NULL ORDER BY node_id")
    info, peers, scanned = mount_rows(conn), peer_names(conn), scanned_hosts(conn)
    pools, places = [], {}
    for kind, label, host, health, props in nodes:
        p = loads(props, {}) or {}
        if kind == 'StoragePool':
            pools.append({'host': host, 'name': label, 'type': p.get('type'), 'level': p.get('level'), 'state': p.get('state'),
                          'usable': p.get('usable_bytes'), 'raw': p.get('raw_bytes'), 'health': health})
        elif not p.get('bind'):
            # 3-2-1 protection is of the data in each place it lives. A network mount from a host we scan is that host's mount point,
            # counted there; one from a server we do not scan counts once per export, however many binds and clients show it.
            row = info.get((host, label))
            rem = remote_of(row, peers, scanned)
            if rem and rem['host']:
                continue
            key = ('remote', rem['server'].lower(), _export(row.get('source'))) if rem else (host, label)
            h = health if health in PROTECTION else 'unknown'
            if key in places:
                places[key] = (places[key][0], worst(places[key][1], h))
            else:
                places[key] = (host, h)
    prot, prot_host = dict.fromkeys(PROTECTION, 0), {}
    for host, h in places.values():
        prot[h] += 1
        prot_host.setdefault(host, dict.fromkeys(PROTECTION, 0))[h] += 1
    pools.sort(key=lambda x: (x['host'] or '', x['name'] or ''))

    cap = usage(conn)
    mounts = []
    for m in cap['filesystems']:
        pts = m.get('points') or []
        growth = None
        if len(pts) >= 2 and pts[-1][0] > pts[0][0]:
            growth = int((pts[-1][1] - pts[0][1]) * 86400 / (pts[-1][0] - pts[0][0]))     # bytes a day over the window
        mounts.append({'host': m['host'], 'mount': m['mount'], 'used': m['used'], 'total': m['total'], 'days_left': m.get('days_left'), 'growth_per_day': growth,
                       'server': m['server'], 'also': m['also']})
    mounts.sort(key=lambda x: (x['host'], x['mount']))
    elsewhere = {}
    for e in cap['elsewhere']:
        elsewhere.setdefault(e['host'], []).append({k: e[k] for k in ('mount', 'used', 'total', 'fstype', 'server', 'counted_on', 'view')})

    out_hosts, states = [], dict.fromkeys(('online', 'offline', 'stale', 'never'), 0)
    for h in hosts:
        last = epoch(h['last_scanned_at'])
        st = _state(last, last_job.get(h['hostname']), now)
        states[st] += 1
        mine = [m for m in mounts if m['host'] == h['hostname'] and not m['server']]     # its own storage, not what it mounts from elsewhere
        disks = (hw.get(h['hostname']) or {}).get('disks') or []
        smart = [d.get('smart') for d in disks]
        out_hosts.append({
            'host': h['hostname'], 'ip': h['ip'], 'os': h['os'], 'last_scanned_at': last, 'state': st,
            'location': where.get(h['hostname']),
            'disks': disks, 'disk_count': len(disks), 'disk_bytes': sum(d['size'] for d in disks),
            'smart_collected': (hw.get(h['hostname']) or {}).get('smart_collected', False),
            'smart': {'ok': smart.count('ok'), 'warn': smart.count('warn'), 'fail': smart.count('fail'), 'none': smart.count(None)},
            'max_temp': max((d['temp'] for d in disks if isinstance(d.get('temp'), (int, float))), default=None),
            'pools': sum(1 for p in pools if p['host'] == h['hostname']),
            'used': sum(m['used'] or 0 for m in mine), 'total': sum(m['total'] or 0 for m in mine),
            'protection': prot_host.get(h['hostname'], dict.fromkeys(PROTECTION, 0)),
            'elsewhere': elsewhere.get(h['hostname'], []),
        })
    alerts_open = conn.scalar("SELECT count(*) FROM alerts WHERE state = 'open'") or 0
    used = sum(m['used'] or 0 for m in mounts)
    total = sum(m['total'] or 0 for m in mounts)
    return {
        'now': now, 'stale_after': STALE_SECS,
        'fleet': {'hosts': len(hosts), **states, 'pools': len(pools), 'pools_degraded': sum(1 for p in pools if p['health'] == 'broken'),
                  'alerts': int(alerts_open), 'disks': sum(h['disk_count'] for h in out_hosts),
                  'smart_fail': sum(h['smart']['fail'] for h in out_hosts), 'smart_warn': sum(h['smart']['warn'] for h in out_hosts)},
        'storage': {'used': used, 'total': total, 'free': max(0, total - used), 'filesystems': len(mounts), 'mounts': mounts, 'pools': pools, 'protection': prot,
                    'growing': sorted((m for m in mounts if (m['growth_per_day'] or 0) > 0), key=lambda m: -m['growth_per_day'])[:5],
                    'largest': sorted(mounts, key=lambda m: -(m['used'] or 0))[:5]},
        'hosts': out_hosts,
    }
