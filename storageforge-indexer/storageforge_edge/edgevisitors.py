"""What the exits' logs say, counted on the edge controller (the SF Edge design, "Visitors: addresses, countries, and a map" and
"Logging and monitoring"). The lines a node ships (logship.py) are counted here and dropped: the controller keeps counts, never the
lines themselves, and every count with an address in it for 14 days (owner's answer 17), then deletes it (prune).

    edge_visitors   per resource and client address: first and last seen, requests, errors, refusals by a rule, the WAF's matches
                    and blocks, bytes both ways, the country and network (ASN) the exit's GeoIP gave it
    edge_traffic    per resource and hour: the same, without the address, for the 24-hour and 7-day figures and the spike alert
    edge_node_traffic  per exit and hour: its requests and bytes, for the Exits view (a relayed line is counted here, not per resource)
    edge_paths      per resource and day: requests and errors per path (never a query string), at most MAX_PATHS a day, the rest
                    counted as one "(other paths)"
    edge_waf        each rule the WAF matched: when, which resource, the client, the rule's id and message, whether it blocked
    edge_rule_hits  per access rule (by accessrules.rule_key, so a rule keeps its hits when others move): when it last matched and how
                    often. It names no address, so it is not pruned: "matched nothing for 30 days" needs more than 14 days
    edge_device_hits per remote device, resource and day (edgedevices.py): requests, refusals and bytes, matched by the device's
                    address on its exit's client network; 14 days, as the visitors

A batch is counted inside the same transaction that takes its number (controller.take_logs), so a batch sent twice is counted once.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import time

from storageforge_index import accessrules

KEEP_DAYS = 14
MAX_VISITORS = 200_000
MAX_PATHS = 300
OTHER_PATHS = '(other paths)'
OTHERS = '(others)'
MAX_WAF_ROWS = 1000
KINDS = ('access', 'stream', 'waf', 'worker', 'dns')   # worker and dns lines are kept by edgeworkers and devicedns, not counted here
MAX_LINES = 2000


class BatchError(ValueError):
    pass


def _ts(text, now: int) -> int:
    """nginx's $time_iso8601 (or ModSecurity's time stamp) as unix seconds; now when it does not read, or is in the future."""
    try:
        t = int(dt.datetime.fromisoformat(str(text).replace('Z', '+00:00')).timestamp())
    except (ValueError, TypeError, OverflowError):
        try:
            t = int(dt.datetime.strptime(str(text), '%a %b %d %H:%M:%S %Y').replace(tzinfo=dt.timezone.utc).timestamp())
        except (ValueError, TypeError):
            return now
    return min(t, now)


def check_batch(batch) -> dict:
    """The batch as the controller takes it, or BatchError. Each line is checked again by the counting below."""
    if not isinstance(batch, dict) or type(batch.get('seq')) is not int or batch['seq'] < 1:
        raise BatchError('a batch has a number (seq) of 1 or more')
    lines = batch.get('lines') or {}
    if not isinstance(lines, dict) or set(lines) - set(KINDS) or not all(isinstance(v, list) for v in lines.values()):
        raise BatchError(f'a batch\'s lines are lists of {", ".join(KINDS)}')
    if sum(len(v) for v in lines.values()) > MAX_LINES:
        raise BatchError(f'a batch has at most {MAX_LINES} lines')
    if not isinstance(batch.get('status') or {}, dict):
        raise BatchError('a batch\'s status is an object')
    return batch


def _addr(v) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v)))
    except ValueError:
        return None


def _int(v) -> int:
    return v if type(v) is int and v >= 0 else 0


def _text(v, n: int) -> str:
    return ''.join(ch for ch in str(v or '') if ch.isprintable())[:n]


# ── counting a batch ────────────────────────────────────────────────
def ingest(conn, node: str, batch: dict, now: int) -> dict:
    """Counts a batch's lines. Inside the caller's transaction. Returns how many lines were counted, and how many named no resource
    the controller knows (the exit's default server, a resource removed since)."""
    resources = {r[0]: r[1] for r in conn.execute('SELECT name, domain FROM edge_resources').fetchall()}
    by_domain = {d: n for n, d in resources.items() if d}
    vis: dict[tuple, dict] = {}
    traffic: dict[tuple, dict] = {}
    paths: dict[tuple, list] = {}
    hits: dict[tuple, list] = {}
    device_hits: dict[tuple, dict] = {}
    node_hours: dict[int, dict] = {}            # this node's own requests and bytes per hour (the Exits view)
    from . import edgedevices
    devices = edgedevices.by_address(conn, node)
    counted = unknown = 0
    lines = batch.get('lines') or {}

    def visitor(res, addr):
        return vis.setdefault((res, addr), {'country': '', 'asn': None, 'asn_name': '', 'first': None, 'last': None, 'requests': 0,
                                            'errors': 0, 'denied': 0, 'waf': 0, 'blocked': 0, 'in': 0, 'out': 0})

    def hour_of(res, t):
        return traffic.setdefault((res, t - t % 3600), {'requests': 0, '4xx': 0, '5xx': 0, 'denied': 0, 'waf': 0, 'blocks': 0, 'in': 0, 'out': 0})

    for kind in ('access', 'stream'):
        for line in lines.get(kind) or []:
            if not isinstance(line, dict):
                continue
            res, addr = str(line.get('resource') or ''), _addr(line.get('client'))
            if res not in resources or addr is None:
                unknown += 1
                continue
            t = _ts(line.get('time'), now)
            nt = node_hours.setdefault(t - t % 3600, {'requests': 0, 'denied': 0, 'in': 0, 'out': 0})
            nt['requests'] += 1
            nt['in'] += _int(line.get('bytes_in'))
            nt['out'] += _int(line.get('bytes_out'))
            if line.get('verdict') in ('relay', 'acme'):
                # relay: passed on for another exit's remote device, counted there by the exit that decided; acme: a certificate
                # authority checking a challenge, not a visitor of the resource
                counted += 1
                continue
            status, verdict = _int(line.get('status')), _text(line.get('verdict'), 10)
            denied = verdict in ('deny', 'close')
            nt['denied'] += int(denied)
            v = visitor(res, addr)
            v['first'] = t if v['first'] is None else min(v['first'], t)
            v['last'] = t if v['last'] is None else max(v['last'], t)
            v['requests'] += 1
            v['denied'] += int(denied)
            v['errors'] += int(not denied and status >= 400 and kind == 'access')
            v['in'] += _int(line.get('bytes_in'))
            v['out'] += _int(line.get('bytes_out'))
            if line.get('country'):
                v['country'] = _text(line['country'], 3).upper()
            if type(line.get('asn')) is int:
                v['asn'] = line['asn']
                v['asn_name'] = _text(line.get('asn_org'), 120)
            h = hour_of(res, t)
            h['requests'] += 1
            h['denied'] += int(denied)
            if kind == 'access' and not denied:
                h['4xx'] += int(400 <= status < 500)
                h['5xx'] += int(status >= 500)
            h['in'] += _int(line.get('bytes_in'))
            h['out'] += _int(line.get('bytes_out'))
            if kind == 'access':
                p = paths.setdefault((res, t - t % 86400, _text(str(line.get('path') or '').split('?', 1)[0], 200) or '/'), [0, 0])
                p[0] += 1
                p[1] += int(not denied and status >= 400)
            if addr in devices:
                d = device_hits.setdefault((devices[addr], res, t - t % 86400), {'requests': 0, 'denied': 0, 'in': 0, 'out': 0, 'last': t})
                d['requests'] += 1
                d['denied'] += int(denied or (kind == 'access' and status == 403))
                d['in'] += _int(line.get('bytes_in'))
                d['out'] += _int(line.get('bytes_out'))
                d['last'] = max(d['last'], t)
            key = _text(line.get('rule_key'), 20)
            if key.startswith('r-'):
                r = hits.setdefault((res, key), [t, 0])
                r[0] = max(r[0], t)
                r[1] += 1
            counted += 1

    waf_rows = []
    for w in lines.get('waf') or []:
        if not isinstance(w, dict):
            continue
        addr = _addr(w.get('client'))
        res = by_domain.get(_text(w.get('host'), 253).lower())
        if addr is None:
            continue
        t = _ts(w.get('time'), now)
        blocked = bool(w.get('blocked'))
        if res is not None:
            v = visitor(res, addr)
            v['first'] = t if v['first'] is None else min(v['first'], t)
            v['last'] = t if v['last'] is None else max(v['last'], t)
            v['waf'] += 1
            v['blocked'] += int(blocked)
            h = hour_of(res, t)
            h['waf'] += 1
            h['blocks'] += int(blocked)
        for r in (w.get('rules') or [])[:20]:
            if isinstance(r, dict) and str(r.get('id') or '').isdigit() and len(waf_rows) < MAX_WAF_ROWS:
                waf_rows.append((t, node, res, addr, _text(w.get('method'), 16), _text(str(w.get('path') or '').split('?', 1)[0], 200),
                                 _int(w.get('status')), int(blocked), str(r['id'])[:7], _text(r.get('message'), 300)))
        counted += 1

    _write(conn, vis, traffic, paths, hits, waf_rows)
    for hour, h in node_hours.items():
        conn.execute('INSERT INTO edge_node_traffic (node, hour, requests, denied, bytes_in, bytes_out) VALUES (?, ?, ?, ?, ?, ?) '
                     'ON CONFLICT (node, hour) DO UPDATE SET requests = requests + excluded.requests, denied = denied + excluded.denied, '
                     'bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out',
                     (node, hour, h['requests'], h['denied'], h['in'], h['out']))
    for (device, res, day), d in device_hits.items():
        conn.execute('INSERT INTO edge_device_hits (device, resource, day, requests, denied, bytes_in, bytes_out, last_at) '
                     'VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (device, resource, day) DO UPDATE SET '
                     'requests = requests + excluded.requests, denied = denied + excluded.denied, bytes_in = bytes_in + excluded.bytes_in, '
                     'bytes_out = bytes_out + excluded.bytes_out, last_at = max(last_at, excluded.last_at)',
                     (device, res, day, d['requests'], d['denied'], d['in'], d['out'], d['last']))
    return {'counted': counted, 'unknown': unknown}


def _write(conn, vis, traffic, paths, hits, waf_rows) -> None:
    have = conn.execute('SELECT count(*) FROM edge_visitors').fetchone()[0]
    for (res, addr), v in vis.items():
        exists = conn.execute('SELECT 1 FROM edge_visitors WHERE resource = ? AND address = ?', (res, addr)).fetchone()
        if not exists:
            if have >= MAX_VISITORS:
                addr = OTHERS                       # bounded: past the cap, new addresses are counted together
            else:
                have += 1
        first, last = v['first'] or v['last'], v['last'] or v['first']
        if first is None:
            continue
        conn.execute(
            'INSERT INTO edge_visitors (resource, address, country, asn, asn_name, first_seen, last_seen, requests, errors, denied, '
            'waf_matches, blocked, bytes_in, bytes_out) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) '
            'ON CONFLICT (resource, address) DO UPDATE SET '
            'country = CASE WHEN excluded.country != \'\' THEN excluded.country ELSE edge_visitors.country END, '
            'asn = coalesce(excluded.asn, edge_visitors.asn), '
            'asn_name = CASE WHEN excluded.asn IS NOT NULL THEN excluded.asn_name ELSE edge_visitors.asn_name END, '
            'first_seen = min(edge_visitors.first_seen, excluded.first_seen), last_seen = max(edge_visitors.last_seen, excluded.last_seen), '
            'requests = edge_visitors.requests + excluded.requests, errors = edge_visitors.errors + excluded.errors, '
            'denied = edge_visitors.denied + excluded.denied, waf_matches = edge_visitors.waf_matches + excluded.waf_matches, '
            'blocked = edge_visitors.blocked + excluded.blocked, bytes_in = edge_visitors.bytes_in + excluded.bytes_in, '
            'bytes_out = edge_visitors.bytes_out + excluded.bytes_out',
            (res, addr, v['country'], v['asn'], v['asn_name'], first, last, v['requests'], v['errors'], v['denied'], v['waf'],
             v['blocked'], v['in'], v['out']))
    conn.executemany(
        'INSERT INTO edge_traffic (resource, hour, requests, errors_4xx, errors_5xx, denied, waf_matches, waf_blocks, bytes_in, bytes_out) '
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (resource, hour) DO UPDATE SET requests = requests + excluded.requests, '
        'errors_4xx = errors_4xx + excluded.errors_4xx, errors_5xx = errors_5xx + excluded.errors_5xx, denied = denied + excluded.denied, '
        'waf_matches = waf_matches + excluded.waf_matches, waf_blocks = waf_blocks + excluded.waf_blocks, '
        'bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out',
        [(r, hr, h['requests'], h['4xx'], h['5xx'], h['denied'], h['waf'], h['blocks'], h['in'], h['out']) for (r, hr), h in traffic.items()])
    known: dict[tuple, int] = {}
    for (res, day, path), (n, err) in sorted(paths.items(), key=lambda kv: -kv[1][0]):
        if (res, day) not in known:
            known[(res, day)] = conn.execute('SELECT count(*) FROM edge_paths WHERE resource = ? AND day = ?', (res, day)).fetchone()[0]
        if not conn.execute('SELECT 1 FROM edge_paths WHERE resource = ? AND day = ? AND path = ?', (res, day, path)).fetchone():
            if known[(res, day)] >= MAX_PATHS:
                path = OTHER_PATHS
            else:
                known[(res, day)] += 1
        conn.execute('INSERT INTO edge_paths (resource, day, path, requests, errors) VALUES (?, ?, ?, ?, ?) ON CONFLICT (resource, day, path) '
                     'DO UPDATE SET requests = requests + excluded.requests, errors = errors + excluded.errors', (res, day, path, n, err))
    for (res, key), (last, n) in hits.items():
        conn.execute('INSERT INTO edge_rule_hits (resource, rule_key, first_seen, last_hit, hits) VALUES (?, ?, ?, ?, ?) '
                     'ON CONFLICT (resource, rule_key) DO UPDATE SET last_hit = max(coalesce(last_hit, 0), excluded.last_hit), '
                     'hits = hits + excluded.hits', (res, key, last, last, n))
    geo: dict[tuple, tuple] = {}
    for row in waf_rows:
        res, addr = row[2], row[3]
        if (res, addr) not in geo:
            g = conn.execute('SELECT country, asn FROM edge_visitors WHERE resource = ? AND address = ?', (res, addr)).fetchone() \
                if res is not None else None
            geo[(res, addr)] = (g[0] or '', g[1]) if g else ('', None)
        conn.execute('INSERT INTO edge_waf (at, node, resource, client, method, path, status, blocked, rule_id, message, country, asn) '
                     'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (*row, *geo[(res, addr)]))


def know_rules(conn, resource: str, rules: list[dict], now: int) -> None:
    """The controller starts counting a rule's 30 days from when it first knows it. Inside the caller's transaction."""
    keys = [accessrules.rule_key(r) for r in rules]
    conn.execute(f'DELETE FROM edge_rule_hits WHERE resource = ? AND rule_key NOT IN ({", ".join("?" * len(keys))})', (resource, *keys))
    for r in rules:
        conn.execute('INSERT INTO edge_rule_hits (resource, rule_key, first_seen, hits) VALUES (?, ?, ?, 0) ON CONFLICT DO NOTHING',
                     (resource, accessrules.rule_key(r), now))


def rule_hits(conn, resource: str) -> dict:
    """{rule_key: {first_seen, last_hit, hits}}, as accessrules.findings reads them."""
    return {r[0]: {'first_seen': r[1], 'last_hit': r[2], 'hits': r[3]}
            for r in conn.execute('SELECT rule_key, first_seen, last_hit, hits FROM edge_rule_hits WHERE resource = ?', (resource,)).fetchall()}


# ── the retention ───────────────────────────────────────────────────
def prune(conn, now: int | None = None, days: int = KEEP_DAYS) -> dict:
    """Deletes what is older than the retention (14 days): visitors not seen since, the hourly and daily counts, the WAF's matches,
    and alerts cleared since. Inside the caller's transaction. Returns how many rows went from each."""
    now = int(now if now is not None else time.time())
    cut = now - days * 86400
    out = {}
    for table, where in (('edge_visitors', 'last_seen < ?'), ('edge_traffic', 'hour < ?'), ('edge_paths', 'day < ?'),
                         ('edge_waf', 'at < ?'), ('edge_device_hits', 'day < ?'), ('edge_alerts', 'cleared_at IS NOT NULL AND cleared_at < ?'),
                         ('edge_node_traffic', 'hour < ?'), ('edge_probes', 'at < ?')):
        out[table] = conn.execute(f'DELETE FROM {table} WHERE {where}', (cut - (86400 if table in ('edge_paths', 'edge_device_hits') else 0),)).rowcount
    return out


# ── the views ───────────────────────────────────────────────────────
def _filters(resource=None, country=None, since=None) -> tuple[str, list]:
    where, args = ['address != ?'], [OTHERS]
    if resource:
        where.append('resource = ?')
        args.append(resource)
    if country:
        where.append('country = ?')
        args.append(country)
    if since:
        where.append('last_seen >= ?')
        args.append(int(since))
    return ' AND '.join(where), args


def countries(conn, resource=None, since=None) -> list[dict]:
    """Per country: requests, addresses, refusals and WAF blocks, and the resources reached from it, busiest first. '' is an address
    the GeoIP databases do not know (or no database yet)."""
    where, args = _filters(resource, None, since)
    rows = conn.execute(f'SELECT coalesce(country, \'\'), sum(requests), count(DISTINCT address), sum(denied), sum(blocked), '
                        f'group_concat(DISTINCT resource) FROM edge_visitors WHERE {where} GROUP BY coalesce(country, \'\') '
                        f'ORDER BY sum(requests) DESC', args).fetchall()
    return [{'country': r[0], 'requests': r[1] or 0, 'addresses': r[2], 'denied': r[3] or 0, 'blocked': r[4] or 0,
             'resources': sorted((r[5] or '').split(',')) if r[5] else []} for r in rows]


def addresses(conn, resource=None, country=None, since=None, limit: int = 200) -> list[dict]:
    """Per address: its country and network, and per resource it reached how many requests, refusals and blocks, first and last seen."""
    where, args = _filters(resource, country, since)
    rows = conn.execute(f'SELECT address, max(country), max(asn), max(asn_name), min(first_seen), max(last_seen), sum(requests), '
                        f'sum(denied), sum(waf_matches), sum(blocked), sum(bytes_in), sum(bytes_out), '
                        f'json_group_array(json_object(\'resource\', resource, \'requests\', requests, \'blocked\', blocked, \'denied\', denied)) '
                        f'FROM edge_visitors WHERE {where} GROUP BY address ORDER BY sum(requests) DESC, address LIMIT ?',
                        [*args, int(limit)]).fetchall()
    return [{'address': r[0], 'country': r[1] or '', 'asn': r[2], 'asn_name': r[3] or '', 'first_seen': r[4], 'last_seen': r[5],
             'requests': r[6], 'denied': r[7], 'waf_matches': r[8], 'blocked': r[9], 'bytes_in': r[10], 'bytes_out': r[11],
             'resources': sorted(json.loads(r[12]), key=lambda x: -x['requests'])} for r in rows]
