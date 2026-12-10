"""The network dashboard: how the fleet stands at a glance, and what to handle first. Reads only what readings already hold, plus a small
history (netdash_samples) written after each round of device reads, so clients over time, 30-day availability and each device against its
own usual hour of day can be worked out.

    summary      reachability, clients, wireless clients, things to handle and 30-day availability
    devices      each device with its role, version, an update the device itself already knows of, CPU, memory and clients
    mix          how many routers, switches, access points, firewalls and Linux hosts
    talkers      the busiest interfaces over the last day, from the traffic counters (when traffic is on)
    activity     the latest network changes and reads, from the audit log
    insights     things to handle, worst first: unreachable devices, stale reads, routing sessions down, CPU and memory pressure, spanning
                 tree, firmware the device says is out, Telnet and old ciphers, changes still on a timer, traffic out of the ordinary
    capacity     CPU and memory per device, highest first
    anomalies    a device's clients or CPU in the last 30 minutes, against the same hour of day over 14 days (2.5 standard deviations)
"""
from __future__ import annotations

import json
import statistics
import time

from . import netdevice, netfacts, netmap, traffic
from .db import Conn, loads

SAMPLE_EVERY = 280               # a little under five minutes: the security pass runs every minute
KEEP_SECS = 30 * 86400
RANGES = {'1h': 3600, '6h': 6 * 3600, '24h': 86400, '7d': 7 * 86400, '30d': 30 * 86400}
BUCKETS = 48
SIGMA = 2.5
MIN_BASELINE = 6
CPU_WARN, MEM_WARN = 85.0, 90.0
HOST_STALE = 26 * 3600


def _fleet(conn: Conn) -> list[dict]:
    """Each device with what its reading says about it now."""
    now = int(time.time())
    every = netdevice.READ_OFTEN if traffic.enabled(conn) else netdevice.READ_EVERY
    out = []
    for d in netdevice.list_devices(conn):
        net = netfacts.reading(conn, d['name']) or {}
        facts = netdevice.facts_of(conn, d['name']) or {}
        leases = [x for x in facts.get('leases') or [] if str(x.get('state') or 'bound').lower() == 'bound']
        wifi = facts.get('wireless_clients') or []
        out.append({'name': d['name'], 'platform': d['platform'], 'label': d['label'], 'address': d['address'], 'status': netmap._status(d, now, every), 'error': d.get('last_error'),
                    'read_at': d.get('last_read_at'), 'role': netmap.device_role(d, net, facts), 'version': facts.get('version'), 'latest': facts.get('latest_version'),
                    'update': _newer(facts.get('latest_version'), facts.get('version')), 'model': facts.get('board'), 'uptime': facts.get('uptime'), 'cpu': facts.get('cpu'), 'mem': facts.get('mem'),
                    'wireless': len({w.get('mac') for w in wifi if w.get('mac')}), 'leases': len(leases), 'connections': facts.get('connections'),
                    '_macs': {w.get('mac') for w in wifi if w.get('mac')} | {x.get('mac') for x in leases if x.get('mac')}, '_wifi': {w.get('mac') for w in wifi if w.get('mac')},
                    '_facts': facts, '_d': d})
    return out


def _vtuple(v) -> tuple:
    import re
    m = re.match(r'(\d+)\.(\d+)(?:\.(\d+))?', str(v or ''))
    return tuple(int(x or 0) for x in m.groups()) if m else ()


def _newer(latest, current) -> bool:
    a, b = _vtuple(latest), _vtuple(current)
    return bool(a and b and a > b)


def _hosts(conn: Conn) -> tuple[int, int]:
    now = int(time.time())
    rows = conn.all('SELECT h.hostname, h.last_scanned_at FROM hosts h WHERE NOT EXISTS (SELECT 1 FROM network_devices d WHERE lower(d.name) = lower(h.hostname))')
    fresh = 0
    for _name, at in rows:
        try:
            t = int(at) if at is not None and not hasattr(at, 'timestamp') else int(at.timestamp()) if at is not None else None
        except (TypeError, ValueError):
            t = None
        fresh += bool(t and now - t < HOST_STALE)
    return len(rows), fresh


# ── history ─────────────────────────────────────────────────────────
def record(conn: Conn, now: int | None = None) -> bool:
    """One sample, unless one was taken in the last SAMPLE_EVERY seconds. Called after each round of device reads."""
    now = now or int(time.time())
    last = conn.scalar('SELECT MAX(at) FROM netdash_samples')
    if last and now - int(last) < SAMPLE_EVERY:
        return False
    fleet = _fleet(conn)
    if not fleet:
        return False
    macs, wifi = set(), set()
    for d in fleet:
        macs |= d['_macs']
        wifi |= d['_wifi']
    hosts, hosts_ok = _hosts(conn)
    data = {'devices': len(fleet), 'online': sum(1 for d in fleet if d['status'] == 'up'), 'clients': len(macs), 'wireless': len(wifi), 'hosts': hosts, 'hosts_ok': hosts_ok,
            'per': {d['name']: [1 if d['status'] == 'up' else 0, d['cpu'], len(d['_macs'])] for d in fleet}}
    with conn.tx():
        conn.execute('INSERT INTO netdash_samples (at, data_json) VALUES (:t, :d) ON CONFLICT (at) DO NOTHING', {'t': now, 'd': json.dumps(data)})
        conn.execute('DELETE FROM netdash_samples WHERE at < :t', {'t': now - KEEP_SECS})
    return True


def tick(db) -> bool:
    from . import errlog
    conn = db.connect()
    try:
        return record(conn)
    except Exception:
        errlog.trace()
        return False
    finally:
        conn.close()


def _samples(conn: Conn, since: int) -> list[tuple[int, dict]]:
    return [(int(at), loads(d) or {}) for at, d in conn.all('SELECT at, data_json FROM netdash_samples WHERE at >= :t ORDER BY at', {'t': since})]


def series(conn: Conn, span: str = '6h') -> dict:
    """Clients and wireless clients over the range, in up to BUCKETS buckets: the largest count each bucket saw."""
    secs = RANGES.get(span, RANGES['6h'])
    now = int(time.time())
    width = max(300, secs // BUCKETS)
    out: dict[int, dict] = {}
    for at, d in _samples(conn, now - secs):
        b = at - at % width
        got = out.setdefault(b, {'at': b, 'clients': 0, 'wireless': 0, 'online': 0, 'devices': 0})
        for k in ('clients', 'wireless', 'online', 'devices'):
            got[k] = max(got[k], int(d.get(k) or 0))
    return {'range': span, 'bucket': width, 'points': [out[k] for k in sorted(out)]}


def availability(conn: Conn, days: int = 30) -> dict:
    """Per device: the share of samples it answered in, how many outages and the longest, over the days asked."""
    rows = _samples(conn, int(time.time()) - days * 86400)
    per: dict[str, dict] = {}
    prev_at = None
    for at, d in rows:
        step = min(at - prev_at, 2 * SAMPLE_EVERY + 60) if prev_at else SAMPLE_EVERY
        prev_at = at
        for name, v in (d.get('per') or {}).items():
            p = per.setdefault(name, {'up': 0, 'all': 0, 'outages': 0, 'longest': 0, '_run': 0, '_down': False})
            p['all'] += 1
            if v and v[0]:
                p['up'] += 1
                p['_down'], p['_run'] = False, 0
            else:
                if not p['_down']:
                    p['outages'] += 1
                p['_down'] = True
                p['_run'] += step
                p['longest'] = max(p['longest'], p['_run'])
    out = {n: {'pct': round(100 * p['up'] / p['all'], 2) if p['all'] else None, 'outages': p['outages'], 'longest_secs': p['longest'], 'samples': p['all']} for n, p in per.items()}
    known = [v['pct'] for v in out.values() if v['pct'] is not None]
    return {'devices': out, 'fleet': round(statistics.fmean(known), 2) if known else None, 'days': days}


def anomalies(conn: Conn, now: int | None = None) -> list[dict]:
    """Each device's last 30 minutes of clients and CPU against the same hour of day over the last 14 days."""
    now = now or int(time.time())
    rows = _samples(conn, now - 14 * 86400 - 3600)
    recent: dict[str, dict] = {}
    base: dict[str, dict] = {}
    hour = time.localtime(now).tm_hour
    for at, d in rows:
        is_recent = at >= now - 1800
        same_hour = time.localtime(at).tm_hour == hour and at < now - 86400 + 3600
        for name, v in (d.get('per') or {}).items():
            if not v or not v[0]:
                continue
            for i, metric in ((1, 'cpu'), (2, 'clients')):
                if v[i] is None:
                    continue
                if is_recent:
                    recent.setdefault(name, {}).setdefault(metric, []).append(float(v[i]))
                elif same_hour:
                    base.setdefault(name, {}).setdefault(metric, []).append(float(v[i]))
    out = []
    for name, metrics in recent.items():
        for metric, vals in metrics.items():
            hist = (base.get(name) or {}).get(metric) or []
            if len(hist) < MIN_BASELINE:
                continue
            mean, dev = statistics.fmean(hist), statistics.pstdev(hist)
            cur = statistics.fmean(vals)
            spread = max(dev, 1.0 if metric == 'clients' else 2.0)
            z = (cur - mean) / spread
            if abs(z) >= SIGMA:
                word = 'more' if z > 0 else 'fewer'
                text = (f'{cur:.0f} clients, {word} than its usual {mean:.0f} at this hour' if metric == 'clients'
                        else f'CPU at {cur:.0f}%, against a usual {mean:.0f}% at this hour')
                out.append({'device': name, 'metric': metric, 'value': round(cur, 1), 'usual': round(mean, 1), 'sigma': round(z, 1), 'text': text})
    return sorted(out, key=lambda a: -abs(a['sigma']))


# ── what to handle ──────────────────────────────────────────────────
def insights(conn: Conn, fleet: list[dict], stp: dict | None = None) -> list[dict]:
    out = []

    def add(level, device, text, kind):
        out.append({'level': level, 'device': device, 'text': text, 'kind': kind})
    for d in fleet:
        if d['status'] == 'down':
            add('crit', d['name'], f'{d["name"]} is not answering: {str(d["error"] or "")[:160]}', 'unreachable')
        elif d['status'] == 'stale':
            add('warn', d['name'], f'{d["name"]} has not been read for a while', 'stale')
        elif d['status'] == 'unknown':
            add('note', d['name'], f'{d["name"]} has never been read', 'unread')
        if d['cpu'] is not None and d['cpu'] >= CPU_WARN:
            add('warn', d['name'], f'{d["name"]} CPU at {d["cpu"]:.0f}%', 'cpu')
        if d['mem'] is not None and d['mem'] >= MEM_WARN:
            add('warn', d['name'], f'{d["name"]} memory {d["mem"]:.0f}% used', 'memory')
        if d['update']:
            add('note', d['name'], f'{d["name"]} runs {d["version"]}; the device says {d["latest"]} is out', 'firmware')
        routing = d['_facts'].get('routing') or {}
        for o in routing.get('ospf') or []:
            if str(o.get('state') or '').lower() not in ('full', ''):
                add('warn', d['name'], f'{d["name"]}: OSPF neighbour {o.get("neighbor_id") or o.get("address")} on {o.get("iface") or "?"} is {o.get("state")}', 'ospf')
        for b in routing.get('bgp') or []:
            if b.get('state') != 'established':
                add('warn', d['name'], f'{d["name"]}: BGP session to {b.get("neighbor")} is {b.get("state") or "down"}', 'bgp')
    for w in netdevice.warnings(conn):
        add('warn' if w['level'] == 'warn' else 'note', w['device'], w['text'], 'transport')
    for c in netdevice.changes_of(conn, limit=20):
        if c['status'] in ('unconfirmed', 'applying', 'rolling-back', 'lost'):
            add('crit' if c['status'] == 'lost' else 'warn', c['device'], f'change #{c["id"]} on {c["device"]} is {c["status"]}', 'change')
    for a in traffic.anomalies(conn):
        add('warn', a['host'], f'{a["host"]} {a["iface"]}: {a["text"]}', 'traffic')
    for n in (stp or {}).get('notes') or []:
        add(n['level'], None, n['text'], 'stp')
    for a in anomalies(conn):
        add('note', a['device'], f'{a["device"]}: {a["text"]}', 'anomaly')
    rank = {'crit': 0, 'warn': 1, 'note': 2}
    return sorted(out, key=lambda x: (rank.get(x['level'], 3), x['device'] or ''))


def talkers(conn: Conn, limit: int = 8) -> list[dict]:
    """The interfaces that moved the most bytes over the last day, a counter reset left out."""
    since = int(time.time()) - 86400
    out = []
    for host, iface in conn.all('SELECT DISTINCT host, iface FROM traffic_samples WHERE at >= :t', {'t': since}):
        rows = conn.all('SELECT at, rx_bytes, tx_bytes, rx_drop, tx_drop, rx_error, tx_error FROM traffic_samples WHERE host = :h AND iface = :i AND at >= :t ORDER BY at', {'h': host, 'i': iface, 't': since})
        total = 0
        for a, b in zip(rows, rows[1:]):
            rx, tx = b[1] - a[1], b[2] - a[2]
            if rx >= 0 and tx >= 0:
                total += rx + tx
        if total:
            out.append({'host': host, 'iface': iface, 'bytes': total})
    return sorted(out, key=lambda x: -x['bytes'])[:limit]


ACTIVITY = ('device.%', 'dsl.%', 'netscan.%', 'traffic.%', 'netmap.%')


def activity(conn: Conn, limit: int = 15) -> list[dict]:
    where = ' OR '.join(f'action LIKE :a{i}' for i in range(len(ACTIVITY)))
    rows = conn.dicts(f'SELECT ts_us, actor, action, target_host, outcome, detail_json FROM audit_log WHERE {where} ORDER BY audit_id DESC LIMIT :l',
                      {**{f'a{i}': a for i, a in enumerate(ACTIVITY)}, 'l': limit})
    out = []
    for r in rows:
        detail = loads(r['detail_json']) or {}
        out.append({'at': int(r['ts_us']) // 1_000_000, 'actor': r['actor'], 'action': r['action'], 'host': r['target_host'], 'outcome': r['outcome'],
                    'detail': {k: v for k, v in detail.items() if k in ('error', 'change', 'status', 'platform', 'enabled', 'steps', 'plan', 'name')}})
    return out


def dashboard(conn: Conn, span: str = '6h', secure: bool = True) -> dict:
    fleet = _fleet(conn)
    try:
        stp = netmap.spanning_tree({f'dev:{d["name"]}': (d['_d'], {}, d['_facts']) for d in fleet}, {f'dev:{d["name"]}': {'type': d['role']} for d in fleet})
    except Exception:
        stp = None
    macs, wifi = set(), set()
    for d in fleet:
        macs |= d['_macs']
        wifi |= d['_wifi']
    found = insights(conn, fleet, stp)
    if not secure:        # a rule or a change's state says how to get in
        found = [i for i in found if i['kind'] not in ('change', 'transport')]
    avail = availability(conn)
    hosts, hosts_ok = _hosts(conn)
    devices = [{k: v for k, v in d.items() if not k.startswith('_')} | {'availability': (avail['devices'].get(d['name']) or {}).get('pct')} for d in fleet]
    mix: dict[str, int] = {}
    for d in fleet:
        mix[d['role']] = mix.get(d['role'], 0) + 1
    if hosts:
        mix['host'] = hosts
    online = sum(1 for d in fleet if d['status'] == 'up')
    return {'summary': {'devices': len(fleet), 'online': online, 'clients': len(macs), 'wireless': len(wifi), 'hosts': hosts, 'hosts_ok': hosts_ok,
                        'attention': sum(1 for i in found if i['level'] in ('crit', 'warn')), 'critical': sum(1 for i in found if i['level'] == 'crit'),
                        'availability': avail['fleet'], 'updates': sum(1 for d in fleet if d['update'])},
            'devices': devices, 'series': series(conn, span), 'mix': mix, 'talkers': talkers(conn), 'activity': activity(conn) if secure else [],
            'insights': found, 'capacity': sorted(({'name': d['name'], 'cpu': d['cpu'], 'mem': d['mem']} for d in fleet if d['cpu'] is not None or d['mem'] is not None),
                                                  key=lambda c: -max(c['cpu'] or 0, c['mem'] or 0)),
            'updates': [{'name': d['name'], 'version': d['version'], 'latest': d['latest']} for d in fleet if d['update']], 'traffic': traffic.enabled(conn)}
