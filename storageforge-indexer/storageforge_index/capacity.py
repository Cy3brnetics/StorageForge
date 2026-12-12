"""Capacity math (pool layouts, binary vs decimal units) and drive power estimates.

The pool formulas match the StorageForge dashboard's RAID calculator so a report
and the dashboard agree on usable space for the same blueprint.
"""
from __future__ import annotations

import math
import re

KiB = 1024
MiB = KiB ** 2
GiB = KiB ** 3
TiB = KiB ** 4


def _fmt(n, base, units, digits):
    if n is None:
        return 'n/a'
    v, i = float(n), 0
    while abs(v) >= base and i < len(units) - 1:
        v /= base
        i += 1
    return f'{v:.0f} {units[i]}' if i < 2 else f'{v:.{digits}f} {units[i]}'


def fmt_bin(n, digits=2):
    return _fmt(n, 1024, ('B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'), digits)


def fmt_dec(n, digits=2):
    return _fmt(n, 1000, ('B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'), digits)


def both(n, digits=2):
    return 'n/a' if n is None else f'{fmt_bin(n, digits)} ({fmt_dec(n, digits)})'


# parse_size strips the text first, so spaces can only sit between the number and the unit, and digits split one
# way: linear time (two runs of spaces or digits side by side are quadratic on a long one)
_SIZE_RE = re.compile(r'([0-9]+(?:\.[0-9]+)?|\.[0-9]+)\s*([kmgtpe]?)(i?)(b?)', re.IGNORECASE)


def parse_size(text) -> int:
    """'100MB' → 10**8 (decimal); '100MiB' and '100M' → 100·2**20 (binary, as df, du and find print)."""
    m = _SIZE_RE.fullmatch(str(text).strip())
    if not m:
        raise ValueError(f'unrecognised size {text!r}; use e.g. 500K, 100MB, 1.5GiB or 2T')
    num, unit, binary, b = m.groups()
    if not unit:
        return int(float(num))
    power = 'kmgtpe'.index(unit.lower()) + 1
    base = 1024 if (binary or not b) else 1000
    return int(float(num) * base ** power)


FS_RESERVE = {
    'ext4': lambda reserve: (0.05 if reserve else 0.0) + 0.0156,   # root reserve + inode tables at 16 KiB/inode
    'ext3': lambda reserve: (0.05 if reserve else 0.0) + 0.0156,
    'xfs': lambda reserve: 0.008,
    'btrfs': lambda reserve: 0.01,
}


def raidz_efficiency(width: int, parity: int, recordsize: int, ashift: int) -> float:
    sector = 2 ** ashift
    d = math.ceil(recordsize / sector)
    p = parity * math.ceil(d / (width - parity))
    total = math.ceil((d + p) / (parity + 1)) * (parity + 1)
    return d / total


def _btrfs_alloc(sizes, copies, raid10=False):
    free = list(sizes)
    chunk = max(sizes) / 1500
    cap = 0.0
    for _ in range(200_000):
        idx = sorted((i for i, f in enumerate(free) if f >= chunk), key=lambda i: -free[i])
        if raid10:
            k = len(idx) - len(idx) % 2
            if k < 4:
                break
            for i in idx[:k]:
                free[i] -= chunk
            cap += chunk * k / 2
        else:
            if len(idx) < copies:
                break
            for i in idx[:copies]:
                free[i] -= chunk
            cap += chunk
    return cap


def pool_capacity(kind, level, sizes, *, width=None, recordsize=128 * KiB, ashift=12, fs=None, ext4_reserve=True) -> dict:
    """Usable space, parity and overhead for a pool. Sizes are bytes; returns floats in bytes."""
    sizes = [s for s in sizes if s]
    n, raw = len(sizes), float(sum(sizes))
    r = {'raw': raw, 'usable': 0.0, 'parity': 0.0, 'overhead': 0.0, 'fs_reserve': 0.0, 'waste': 0.0,
         'unused': 0.0, 'tolerance': 0, 'layout': f'{kind} {level}'}
    if not n:
        return r
    kind, level = (kind or '').lower(), (level or '').lower()
    if kind == 'zfs':
        P = {'raidz': 1, 'raidz1': 1, 'raidz2': 2, 'raidz3': 3}.get(level, 0)
        if level == 'mirror':
            w = max(2, min(width or 2, n))
        elif level in ('stripe', 'disk', ''):
            w = 1
        else:
            w = max(P + 1, min(width or n, n))
        groups, data, pad = n // w, 0.0, 0.0
        for g in range(groups):
            v = sizes[g * w:(g + 1) * w]
            m = min(v)
            r['waste'] += sum(v) - m * w
            if level == 'mirror':
                data += m
                r['parity'] += m * (w - 1)
            elif w == 1:
                data += m
            else:
                actual = m * w * raidz_efficiency(w, P, recordsize, ashift)
                data += actual
                r['parity'] += m * P
                pad += (w - P) * m - actual
        r['unused'] = float(sum(sizes[groups * w:]))
        slop = min(data / 32, 128 * GiB)
        r['overhead'] = pad + slop
        r['usable'] = data - slop
        r['tolerance'] = w - 1 if level == 'mirror' else P
        r['layout'] = f'zfs {level}' + (f' · {groups}×{w}-wide' if w > 1 else f' · {n} single-disk vdevs')
    elif kind in ('md', 'mdadm') or (kind == 'lvm' and level.startswith('raid')):   # LVM RAID is md raid underneath
        m = min(sizes)
        r['waste'] = raw - m * n
        lv = level.replace('raid', '')
        data, parity, tol = {'0': (n * m, 0, 0), '1': (m, (n - 1) * m, n - 1), '5': ((n - 1) * m, m, 1),
                             '6': ((n - 2) * m, 2 * m, 2), '10': (n * m / 2, n * m / 2, 1)}.get(lv, (n * m, 0, 0))
        reserve = max(0.0, data) * FS_RESERVE.get(fs or '', lambda _: 0.0)(ext4_reserve)      # too few members leave data below 0: no reserve of less than nothing
        r.update(parity=float(parity), tolerance=tol, fs_reserve=reserve, usable=data - reserve,
                 layout=f'{"LVM" if kind == "lvm" else "mdadm"} {level} · {n} {"legs" if kind == "lvm" else "members"}')
    elif kind == 'btrfs' and level in ('raid5', 'raid6'):
        p = 1 if level == 'raid5' else 2               # parity per stripe; stripes span the devices with space left
        par = float(sum(sorted(sizes)[-p:])) if n > p else raw
        data = raw - par
        meta = data * 0.01 + 512 * MiB
        r.update(parity=par, overhead=meta, usable=data - meta, tolerance=p if n > p else 0,
                 layout=f'btrfs {level} · {n} devices')
    elif kind == 'btrfs':
        copies = {'raid1': 2, 'raid1c3': 3, 'raid1c4': 4, 'raid10': 2}.get(level, 1)
        data = raw if copies == 1 else _btrfs_alloc(sizes, copies, level == 'raid10')
        meta = data * 0.01 + 512 * MiB
        r.update(parity=data * (copies - 1), waste=max(0.0, raw - data * copies), overhead=meta,
                 usable=data - meta, tolerance=copies - 1, layout=f'btrfs {level} · {n} devices')
    else:
        reserve = raw * FS_RESERVE.get(fs or '', lambda _: 0.0)(ext4_reserve)
        r.update(usable=raw - reserve, fs_reserve=reserve, layout=f'{kind or "linear"} {level}'.strip())
    r['usable'] = max(0.0, r['usable'])      # too few devices for the level: nothing usable, never less
    # and nothing survived: a layout that holds no data tolerates no failure, and no pool outlives all its disks (the planner says the same;
    # found by test_props_capacity: a one-disk mirror said it survived one failure)
    r['tolerance'] = 0 if r['usable'] <= 0 else min(r['tolerance'], n - 1)
    return r


def forecast(points: list[tuple[int, int]], total: int, window: int = 30 * 86400) -> int | None:
    """Days until full from (time, used bytes), by a least-squares line over the last window. None when flat, shrinking,
    or there is under a day of history to draw a line through."""
    if not points or not total:
        return None
    newest = max(t for t, _ in points)
    recent = [(t, u) for t, u in points if t >= newest - window]
    if len(recent) < 2 or newest - min(t for t, _ in recent) < 86400:
        return None
    mt, mu = sum(t for t, _ in recent) / len(recent), sum(u for _, u in recent) / len(recent)
    spread = sum((t - mt) ** 2 for t, _ in recent)
    slope = sum((t - mt) * (u - mu) for t, u in recent) / spread if spread else 0
    if slope * 86400 < 1 << 20:      # under 1 MiB a day is noise
        return None
    last = max(recent)[1]
    return max(0, round((total - last) / (slope * 86400)))


UNION_FS = frozenset({'fuse.mergerfs', 'mergerfs', 'fuse.unionfs', 'fuse.unionfs-fuse', 'fuse.mhddfs'})   # a view over other mounts
SAME_DISK_SLACK = 1 << 30        # two readings of one remote disk, taken at different times, are this close (or 0.1% of its size)


def _base(source: str | None) -> str:
    """'/dev/sda2[/@home]' → '/dev/sda2': findmnt names a subvolume or bind by its filesystem and the folder in brackets."""
    return (source or '').split('[')[0]


def mount_rows(conn) -> dict[tuple[str, str], dict]:
    """{(hostname, mount point): what the last scan read of it}: source, filesystem type, device and state."""
    return {(r['hostname'], r['mount_point']): r for r in conn.dicts(
        """SELECT h.hostname, m.mount_point, m.source, m.filesystem_type AS fstype, m.dev_majmin AS majmin, m.fs_root, m.scan_state AS state
           FROM mounts m JOIN hosts h ON h.host_id = m.host_id""")}


def scanned_hosts(conn) -> set[str]:
    return {r[0] for r in conn.all('SELECT hostname FROM hosts WHERE last_scanned_at IS NOT NULL')}


def remote_of(row: dict | None, peers: dict[str, str], scanned: set[str]) -> dict | None:
    """For a network mount: {'server': as the source names it, 'host': the scanned host it is, or None}. None for anything else."""
    from .graph import _remote_host, server_host
    from .remote import NETWORK_FS
    if not row or (row.get('fstype') or '').lower() not in NETWORK_FS:
        return None
    server = _remote_host(_base(row.get('source'))) or '?'
    known = server_host(server, peers)
    return {'server': server, 'host': known if known in scanned else None}


def _sum_points(series: list[list]) -> list[list]:
    """Used space of several datasets of one pool, added up at each reading. Only from when all of them have one: a dataset that
    appears later is no growth of the pool."""
    start = max(pts[0][0] for pts in series)
    times = sorted({t for pts in series for t, _ in pts if t >= start})
    out = []
    for t in times:
        out.append([t, sum(next(u for at, u in reversed(pts) if at <= t) for pts in series)])
    return out


def usage(conn, days: int = 30) -> dict:
    """Capacity as the fleet holds it, each filesystem once.

    filesystems: one entry per real filesystem, with its usage over the last days and when it fills up. Mounted in several places
      (btrfs subvolumes, the same device twice), it is one entry at one of them, the others in 'also'. The datasets of a ZFS pool share
      its free space: one entry for the pool, used added up and the free space once. A network mount whose server is a host we scan is
      left out, since that host's own mounts count those bytes; one from a server we do not scan counts once, fleet-wide, however many
      exports, binds and clients show it ('server' names it; 'host' is a client it is mounted on).
    elsewhere: what is mounted on a host but is not its own storage: network mounts ('server', and 'counted_on' the scanned host
      holding it, or None), and union views such as mergerfs over the host's own disks ('view': True).
    Mounts a scan no longer finds, and bind aliases, are left out."""
    import time
    from .graph import peer_names
    since = int(time.time()) - days * 86400
    rows = conn.all("""SELECT h.hostname, u.mount_point, u.at, u.used_bytes, u.total_bytes FROM mount_usage u JOIN hosts h ON h.host_id = u.host_id
                         WHERE u.at >= :s ORDER BY h.hostname, u.mount_point, u.at""", {'s': since})
    series: dict[tuple, list] = {}
    for name, mp, at, used, total in rows:
        series.setdefault((name, mp), []).append((at, used or 0, total or 0))
    info, peers, scanned = mount_rows(conn), peer_names(conn), scanned_hosts(conn)
    groups: dict[tuple, list] = {}
    remote_groups: list[tuple[dict, list]] = []
    elsewhere = []
    for (name, mp), pts in series.items():
        row = info.get((name, mp)) or {}
        if row.get('state') in ('gone', 'bind-alias'):
            continue
        m = {'host': name, 'mount': mp, 'used': pts[-1][1], 'total': pts[-1][2], 'at': pts[-1][0], 'points': [[t, u] for t, u, _ in pts],
             'fstype': row.get('fstype'), 'state': row.get('state'), 'part': '[' in (row.get('source') or '')}
        fstype = (row.get('fstype') or '').lower()
        rem = remote_of(row, peers, scanned)
        if rem:
            elsewhere.append({**m, 'server': rem['server'], 'counted_on': rem['host']})
            if rem['host']:
                continue
            slack = max(SAME_DISK_SLACK, m['total'] // 1000)
            g = next((g for k, g in remote_groups if k['server'] == rem['server'].lower() and k['total'] == m['total']
                      and abs(g[0]['used'] - m['used']) <= slack), None)
            if g is None:
                remote_groups.append(({'server': rem['server'].lower(), 'total': m['total']}, g := []))
            g.append({**m, 'server': rem['server']})
            continue
        if fstype in UNION_FS:
            elsewhere.append({**m, 'server': None, 'counted_on': name, 'view': True})
            continue
        src = _base(row.get('source'))
        if fstype == 'zfs' and src:
            key = (name, 'zfs', src.split('/')[0])
        elif row.get('majmin'):
            key = (name, 'dev', row['majmin'])
        elif src.startswith('/dev/'):
            key = (name, 'src', src)
        else:
            key = (name, 'mnt', mp)
        groups.setdefault(key, []).append(m)

    def first(ms):           # the place to show it at: scanned before skipped, the whole before a folder of it, the newest reading, the shortest path
        return sorted(ms, key=lambda m: (m['state'] == 'skipped', m['part'], -m['at'], len(m['mount']), m['host'], m['mount']))

    out = []
    for key, ms in groups.items():
        ms = first(ms)
        top = ms[0]
        e = {'host': top['host'], 'mount': top['mount'], 'used': top['used'], 'total': top['total'], 'points': top['points'], 'fstype': top['fstype']}
        if key[1] == 'zfs' and len(ms) > 1:
            used = sum(m['used'] for m in ms)
            e.update(used=used, total=used + max(m['total'] - m['used'] for m in ms), points=_sum_points([m['points'] for m in ms]))
        e['also'] = [{'host': m['host'], 'mount': m['mount']} for m in ms[1:]]
        out.append(e)
    for _, ms in remote_groups:
        ms = first(ms)
        top = ms[0]
        out.append({'host': top['host'], 'mount': top['mount'], 'used': top['used'], 'total': top['total'], 'points': top['points'],
                    'fstype': top['fstype'], 'server': top['server'], 'also': [{'host': m['host'], 'mount': m['mount']} for m in ms[1:]]})
    for e in out:
        e.setdefault('server', None)
        e['days_left'] = forecast([tuple(p) for p in e['points']], e['total'])
    out.sort(key=lambda e: (e['host'], e['mount']))
    for e in elsewhere:
        for k in ('at', 'points', 'state', 'part'):
            e.pop(k, None)
        e.setdefault('view', False)
    elsewhere.sort(key=lambda e: (e['host'], e['mount']))
    return {'filesystems': out, 'elsewhere': elsewhere}


def trends(conn, host: str | None = None, days: int = 30) -> list[dict]:
    """Per real filesystem: its usage over the last days and when it fills up at this rate. A filesystem counts once (usage()):
    with host, those mounted on that host, its own and any from a server that is not scanned."""
    fs = usage(conn, days)['filesystems']
    if host:
        fs = [e for e in fs if e['host'] == host or any(a['host'] == host for a in e['also'])]
    return fs


# key: (label, idle W, active W, spin-up W per drive). Typical datasheet figures for the class, not measurements.
POWER_CLASSES = {
    'nvme-gen5': ('NVMe SSD · PCIe Gen5', 5.0, 11.0, 0.0),
    'nvme-gen4': ('NVMe SSD · PCIe Gen4', 3.5, 8.0, 0.0),
    'nvme-gen3': ('NVMe SSD · PCIe Gen3', 2.5, 6.0, 0.0),
    'ssd': ('SATA/SAS SSD', 0.6, 3.5, 0.0),
    'hdd-enterprise': ('3.5" HDD · enterprise helium', 5.5, 9.5, 24.0),
    'hdd-nas': ('3.5" HDD · NAS / desktop', 4.0, 6.5, 22.0),
    'hdd-25': ('2.5" HDD', 1.0, 2.2, 5.0),
    'network': ('Network LUN (powered at its target)', 0.0, 0.0, 0.0),
}


def classify_drive(d: dict) -> str:
    bus, media, model = (d.get('bus') or '').lower(), (d.get('media') or '').lower(), (d.get('model') or '').lower()
    size = d.get('size') or 0
    if 'iscsi' in bus or media == 'net' or 'nbd' in bus:
        return 'network'
    if 'nvme' in bus or 'nvme' in media:
        if 'gen5' in bus or '5.0' in bus:
            return 'nvme-gen5'
        if 'gen3' in bus or '3.0' in bus:
            return 'nvme-gen3'
        return 'nvme-gen4'
    if media == 'ssd':
        return 'ssd'
    if media == 'hdd':
        if any(k in model for k in ('exos', 'ultrastar', 'ironwolf pro', 'wd gold', 'mg0', 'he1', 'he2')) or size >= 12e12:
            return 'hdd-enterprise'
        if '2.5' in model:
            return 'hdd-25'
        return 'hdd-nas'
    return 'ssd' if 'ssd' in model else 'hdd-nas'


def power_budget(disks: list[dict], idle_share: float = 0.75, kwh_price: float | None = None) -> dict:
    groups: dict[str, list[str]] = {}
    for d in disks:
        groups.setdefault(classify_drive(d), []).append(d['dev'])
    rows, idle, active, spin = [], 0.0, 0.0, 0.0
    for key in POWER_CLASSES:
        devs = groups.get(key)
        if not devs:
            continue
        label, i, a, s = POWER_CLASSES[key]
        n = len(devs)
        rows.append({'key': key, 'label': label, 'count': n, 'devices': devs, 'idle_each': i, 'active_each': a,
                     'idle_total': i * n, 'active_total': a * n, 'spinup_total': s * n})
        idle, active, spin = idle + i * n, active + a * n, spin + s * n
    blended = idle * idle_share + active * (1 - idle_share)
    kwh = blended * 8760 / 1000
    return {'rows': rows, 'idle': idle, 'active': active, 'spinup': spin, 'blended': blended,
            'idle_share': idle_share, 'kwh_year': kwh, 'cost_year': kwh * kwh_price if kwh_price else None,
            'kwh_price': kwh_price, 'btu_idle': idle * 3.412, 'btu_active': active * 3.412}
