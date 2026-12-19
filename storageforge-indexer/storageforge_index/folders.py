"""Duplicate folders by name and structure, from the index alone (no checksums, no extra scan).

Two folders match when they hold the same file names with the same sizes, in the same subfolder layout, at any
depth. The folder's own name does not count, so "Photos" and "Photos (copy)" match. Each folder gets a
fingerprint built bottom-up: an order-independent sum of (name, size) hashes for its files plus (name, fingerprint)
for its subfolders. Rows stream from the database, so memory grows with the number of folders, not files.

Only the outermost copy is reported: when two parents already match, their matching children are not listed again.
Matching structure is strong evidence of a copy, not proof; a --checksum scan confirms identical content.
"""
from __future__ import annotations

import functools
import posixpath
import re
import threading
from array import array
from bisect import bisect_left, bisect_right

from .db import Conn, epoch
from .remote import is_under

M64 = (1 << 64) - 1


# A folder's fingerprint (same names and sizes in the same layout), from three terms. dir_index (per mount) and
# copies.tree_prints (per subtree) both build it, and the two must agree for a subtree to match its mount's folder.
def file_term(name: str, size) -> int:
    """One file's part of its folder's sum: added up, masked to M64."""
    return hash((name, size))


def folder_print(own_sum: int, files: int) -> int:
    """A folder's fingerprint from the sum of its terms and the files under it."""
    return hash(('dir', own_sum, files)) & M64


def child_term(name: str, fp: int) -> int:
    """A subfolder's part of its parent's sum: its name and fingerprint."""
    return hash((name, fp))

NOISE_DIRS = ('/usr', '/lib', '/lib32', '/lib64', '/libx32', '/bin', '/sbin', '/boot', '/etc', '/opt/containerd', '/opt/vc', '/snap',
              '/var/lib', '/var/cache', '/var/log', '/var/tmp', '/tmp')
NOISE_NAMES = frozenset({'node_modules', '__pycache__', '.cache', 'site-packages', '.venv', 'venv', '.git',
                         '.npm', '.cargo', '.rustup', '.local', '.storageforge-trash',
                         'overlay2', 'io.containerd.snapshotter.v1.overlayfs'})
# rsnapshot's daily.0, weekly.1: copies by design, and the links in them point into the host they came from
BACKUP_ROTATION = re.compile(r'(hourly|daily|weekly|monthly|yearly)\.\d+')


@functools.lru_cache(maxsize=4)
def _noise_re(dirs: tuple, names: frozenset):
    """The three rules of _noise_by_parts as one search: a system folder or anything under it, a folder name anywhere, or a backup rotation
    anywhere. Made from the lists as they are when asked, and kept for those lists: a test that changes NOISE_DIRS gets its own."""
    return re.compile('^(?:' + '|'.join(map(re.escape, dirs)) + ')(?:/|$)'
                      + '|(?:^|/)(?:' + '|'.join(map(re.escape, sorted(names))) + ')(?:/|$)'
                      + '|(?:^|/)' + BACKUP_ROTATION.pattern + '(?:/|$)')


def _noise(path: str) -> bool:
    """System and tool folders, which the file map and folder views leave out. One search per path: the file map asks this of every copy
    of every file, and the rules one by one cost 3 s of a host's 7 s at two million files (found by tests/stress/hammer.py).
    test_props_folders.NoisePaths holds it to _noise_by_parts."""
    return _noise_re(NOISE_DIRS, NOISE_NAMES).search(path) is not None


def _noise_by_parts(path: str) -> bool:
    """The rules as they read: what _noise must agree with."""
    parts = path.split('/')
    return (any(path == d or path.startswith(d + '/') for d in NOISE_DIRS) or bool(NOISE_NAMES & set(parts))
            or any(BACKUP_ROTATION.fullmatch(p) for p in parts))


def ignore_lists(conn: Conn) -> dict[str, list[str]]:
    from .alerts import get_setting
    return get_setting(conn, 'files.ignore') or {}


def save_ignore(conn: Conn, host: str, paths: list[str], actor: str):
    from .alerts import set_setting
    cur = ignore_lists(conn)
    clean = sorted({x.strip() for x in paths if x.strip() and x.strip() != '!'})
    key = host or '*'
    if clean:
        cur[key] = clean
    else:
        cur.pop(key, None)
    set_setting(conn, 'files.ignore', cur, actor)


def _matches(entry: str, path: str) -> bool:
    if entry.startswith('/'):              # a path: that path and everything under it
        return is_under(path, entry.rstrip('/') or '/')
    return entry in path + '/'             # a fragment: 'Thumbs.db', '.cache/'


def is_ignored(host: str | None, path: str, lists: dict | None = None, system: bool = True, extra: tuple = ()) -> bool:
    """The user's list for this host and all hosts, then the built-in system paths. An entry starting with ! shows
    what matches it, whatever else says."""
    entries = (lists or {}).get('*', []) + (lists or {}).get(host or '', [])
    if any(x.startswith('!') and _matches(x[1:], path) for x in entries):
        return False
    return (any(not x.startswith('!') and _matches(x, path) for x in entries) or (system and _noise(path))
            or any(is_under(path, d) for d in extra))


class MountDirs:
    """One mount's folders, compact enough to keep: 360,000 folders take about 70 MB. Sizes under a folder are a
    difference of running totals, so a listing costs a few binary searches however much is below it."""
    __slots__ = ('paths', 'bytes', 'entries', 'prints', 'fp', 'files', 'size')

    def __init__(self, own: dict[str, list[int]], prints: dict[str, tuple[int, int, int]]):
        self.paths = sorted(own)
        self.bytes, self.entries = array('q', [0]), array('q', [0])     # running totals, by position in paths
        for path in self.paths:
            self.bytes.append(self.bytes[-1] + own[path][0])
            self.entries.append(self.entries[-1] + own[path][1])
        same = {p: p for p in self.paths}      # both lists hold nearly the same paths: one copy of each string
        self.prints = [same.get(p, p) for p in sorted(prints)]
        self.fp = array('Q', (prints[p][0] for p in self.prints))
        self.files = array('q', (prints[p][1] for p in self.prints))
        self.size = array('q', (prints[p][2] for p in self.prints))

    @classmethod
    def made(cls, paths: list[str], running_bytes: array, running_entries: array, prints: list[str], fp: array, files: array,
             size: array) -> 'MountDirs':
        """One made by mount_dirs, already sorted and in arrays: the lists themselves, not copies of them."""
        md = cls.__new__(cls)
        md.paths, md.bytes, md.entries, md.prints, md.fp, md.files, md.size = paths, running_bytes, running_entries, prints, fp, files, size
        return md

    def _span(self, lo: int, hi: int) -> tuple[int, int]:
        return self.bytes[hi] - self.bytes[lo], self.entries[hi] - self.entries[lo]

    def children(self, path: str) -> dict[str, dict]:
        """First-level folders under path that hold anything, totalled over everything below each."""
        base, out = path.rstrip('/') + '/', {}
        at, end = bisect_right(self.paths, base), bisect_left(self.paths, base[:-1] + '0')   # '0' sorts right after '/'
        while at < end:
            rel = self.paths[at][len(base):]
            first, slash, _ = rel.partition('/')
            c = out.setdefault(first, {'name': first, 'bytes': 0, 'entries': 0})
            if not slash:                      # the folder's own row: "a-b" can sort between "a" and "a/x", so go on one by one
                size, n = self._span(at, at + 1)
                at += 1
            else:
                lo, at = bisect_left(self.paths, f'{base}{first}/'), bisect_left(self.paths, f'{base}{first}0')
                size, n = self._span(lo, at)
            c['bytes'] += size
            c['entries'] += n
        return out


def mount_marks(conn: Conn, host: str | None = None) -> dict[int, int]:
    """Each indexed mount's last scan: a scan rewrites a mount's rows and this mark in one transaction, so a mount whose
    mark has not moved still has the rows it had."""
    hsql = 'AND (h.hostname = :host OR h.ip_address = :host)' if host else ''
    return {mid: mark for mid, mark in conn.all(
        f"""SELECT m.mount_id, coalesce(m.last_scan_id, 0) FROM mounts m JOIN hosts h ON h.host_id = m.host_id
            WHERE m.scan_state = 'indexed' {hsql}""", {'host': host})}


def scanning_mounts(conn: Conn) -> set[int]:
    """The mounts of hosts with a scan running: one scan can apply a mount more than once under the same mark."""
    return {r[0] for r in conn.all("""SELECT m.mount_id FROM mounts m WHERE m.host_id IN
                                      (SELECT host_id FROM scans WHERE status = 'running')""")}


def indexed_mounts(conn: Conn, host: str | None = None, mounts: list[int] | None = None) -> list[int]:
    """The indexed mounts, of one host or all, and of those only `mounts` when it is given."""
    hsql = 'AND (h.hostname = :host OR h.ip_address = :host)' if host else ''
    if mounts is not None:
        if not mounts:
            return []
        hsql += f" AND m.mount_id IN ({', '.join(str(int(m)) for m in mounts)})"
    return [r[0] for r in conn.all(f"""SELECT m.mount_id FROM mounts m JOIN hosts h ON h.host_id = m.host_id
                                       WHERE m.scan_state = 'indexed' {hsql} ORDER BY m.mount_id""", {'host': host})]


def dir_index(conn: Conn, host: str | None = None, mounts: list[int] | None = None) -> dict[int, MountDirs]:
    """The one pass over every file that folder listings and folder comparison both need, by mount. `mounts` limits it
    to those mounts, so a cache can rebuild only what a scan changed. One mount at a time (mount_dirs): what is held while
    one is built is that mount's, not the fleet's."""
    out = {}
    for mid in indexed_mounts(conn, host, mounts):
        md = mount_dirs(conn, mid)
        if md is not None:
            out[mid] = md
    return out


def _depth(path: str) -> int:
    return 0 if path == '/' else path.count('/')


def mount_folders(conn: Conn, mid: int) -> tuple[array, array, list[str]]:
    """A mount's folders as (dir ids in order, each one's place in paths, the paths sorted): a dir_id is found with one binary search in
    the ids, and its path is paths[rank[i]]. Reading file_records without a join to directories is one plain pass over the table; a join
    on a server-side cursor got no parallel workers and took twice as long."""
    ids, paths = array('q'), []
    for rows in conn.stream('SELECT dir_id, path FROM directories WHERE mount_id = :m ORDER BY dir_id', {'m': mid}):
        for did, path in rows:
            ids.append(did)
            paths.append(path)
    n = len(paths)
    order = sorted(range(n), key=paths.__getitem__)
    rank = array('q', bytes(8 * n))
    for k, i in enumerate(order):
        rank[i] = k
    return ids, rank, [paths[i] for i in order]


def mount_dirs(conn: Conn, mid: int) -> MountDirs | None:
    """One mount's folders (MountDirs), from one streamed pass over its files, or None when it has none.

    Everything held while it is built is in arrays by a folder's place in the sorted list of its paths, about 200 bytes a folder with
    the path itself, where dicts of tuples and lists keyed by (mount, path) took about a kilobyte (issue #19: a 13 M-file index on
    PostgreSQL, about a million folders, did not fit in 2 GB). The files themselves are never held: Conn.stream reads them in batches,
    on PostgreSQL too."""
    ids, rank, paths = mount_folders(conn, mid)
    n = len(paths)

    def at(path: str) -> int:
        k = bisect_left(paths, path)
        return k if k < n and paths[k] == path else -1

    # per folder, as a listing counts it: every row, links and subfolders too
    raw_bytes, raw_entries = array('q', bytes(8 * n)), array('q', bytes(8 * n))
    # per folder that holds a file or a subfolder, or is one: [own-file hash sum, file count, bytes]; children are folded in afterwards
    own_sum, own_files, own_bytes, has = array('Q', bytes(8 * n)), array('q', bytes(8 * n)), array('q', bytes(8 * n)), bytearray(n)
    extra: dict[str, list[int]] = {}       # the same for a folder with no row of its own in directories (an empty one): [sum, files, bytes, fp]
    last, k = None, -1                     # a folder's files mostly arrive together: one search per run of them
    for rows in conn.stream('SELECT dir_id, filename, file_size_bytes, is_directory, is_symlink FROM file_records WHERE mount_id = :m',
                            {'m': mid}):
        for dir_id, name, size, is_dir, is_link in rows:
            if dir_id != last:
                last, i = dir_id, bisect_left(ids, dir_id)
                k = rank[i] if i < n and ids[i] == dir_id else -1
            if k < 0:            # a scan committed a folder after the folders were read: the next build has it
                continue
            raw_bytes[k] += size or 0
            raw_entries[k] += 1
            if is_link:
                continue
            parent = paths[k]
            if is_dir:
                path = (f'/{name}' if parent == '/' else f'{parent}/{name}') if parent else '/'
                c = at(path)
                if c >= 0:
                    has[c] = 1
                else:
                    extra.setdefault(path, [0, 0, 0, 0])
                if parent:
                    has[k] = 1
                continue
            has[k] = 1
            own_sum[k] = (own_sum[k] + hash((name, size))) & M64     # file_term, written out: this loop runs once per file
            own_files[k] += 1
            own_bytes[k] += size or 0
    # fold children into parents, deepest first: fp = mix(own files + subfolder (name, fp))
    fp = array('Q', bytes(8 * n))
    by_depth: dict[int, list] = {}
    for k in range(n):
        if has[k]:
            by_depth.setdefault(_depth(paths[k]), []).append(k)
    for path in extra:
        by_depth.setdefault(_depth(path), []).append(path)
    for depth in sorted(by_depth, reverse=True):
        for key in by_depth.pop(depth):
            if isinstance(key, int):
                path, files, size = paths[key], own_files[key], own_bytes[key]
                fp[key] = mine = folder_print(own_sum[key], files)
            else:
                e = extra[key]
                path, files, size = key, e[1], e[2]
                e[3] = mine = folder_print(e[0], files)
            if path == '/':
                continue
            up, _, name = path.rpartition('/')
            up = up or '/'
            c = at(up)
            if c >= 0 and has[c]:
                own_sum[c] = (own_sum[c] + child_term(name, mine)) & M64
                own_files[c] += files
                own_bytes[c] += size
            elif up in extra:
                e = extra[up]
                e[0] = (e[0] + child_term(name, mine)) & M64
                e[1] += files
                e[2] += size
    del by_depth
    first = 1 if n and paths[0] == '' else 0       # '' only parents a filesystem's root entry: not a folder to list
    listed, run_bytes, run_entries = paths[first:], array('q', [0]), array('q', [0])
    for k in range(first, n):
        run_bytes.append(run_bytes[-1] + raw_bytes[k])
        run_entries.append(run_entries[-1] + raw_entries[k])
    del raw_bytes, raw_entries
    prints, p_fp, p_files, p_size = [], array('Q'), array('q'), array('q')

    def take(path: str, print_: int, files: int, size: int):
        prints.append(path)
        p_fp.append(print_)
        p_files.append(files)
        p_size.append(size)
    loose, j = sorted(extra), 0
    for k in range(n):                      # the folders with a print, in path order: those of directories and the others, merged
        if not has[k]:
            continue
        while j < len(loose) and loose[j] < paths[k]:
            e = extra[loose[j]]
            take(loose[j], e[3], e[1], e[2])
            j += 1
        take(paths[k], fp[k], own_files[k], own_bytes[k])
    for path in loose[j:]:
        e = extra[path]
        take(path, e[3], e[1], e[2])
    if not listed and not prints:
        return None
    return MountDirs.made(listed, run_bytes, run_entries, prints, p_fp, p_files, p_size)


_FLEET: list = []                 # [(key, the mount indexes it was made from, result)]: the last few fleet-wide comparisons
_FLEET_LOCK = threading.Lock()


def _fleet_groups(index: dict, mounts: dict, min_files: int, min_bytes: int, include_system: bool, ignore: dict | None = None) -> tuple[dict, int]:
    """Every folder that has a copy, across the fleet: what each host's view of duplicate folders filters. It was made again for each host,
    the same fleet-wide work each time (3.5 s per host at two million files, found by tests/stress/hammer.py). Kept for the same mount indexes,
    held by reference and compared by identity, so an index rebuilt after a scan is never mistaken for the old one."""
    ig_key = tuple(sorted((k, tuple(v)) for k, v in (ignore or {}).items()))
    key = (tuple(sorted(mounts.items())), min_files, min_bytes, include_system, ig_key)
    used = tuple(sorted(((mid, md) for mid, md in index.items() if mid in mounts), key=lambda x: x[0])) if index else ()
    with _FLEET_LOCK:
        for k, held, result in _FLEET:
            if k == key and len(held) == len(used) and all(a[0] == b[0] and a[1] is b[1] for a, b in zip(held, used)):
                return result
    groups: dict[int, list] = {}
    checked = 0
    for mid, md in used:
        checked += len(md.prints)
        files, size, fps = md.files, md.size, md.fp
        hn, mp = mounts[mid]
        for i, path in enumerate(md.prints):
            if (files[i] >= min_files and size[i] >= min_bytes and is_under(path, mp)
                    and not is_ignored(hn, path, ignore, system=not include_system)):
                groups.setdefault(fps[i], []).append((mid, path, files[i], size[i]))
    result = ({fp: ks for fp, ks in groups.items() if len(ks) > 1}, checked)
    with _FLEET_LOCK:
        _FLEET.append((key, used, result))
        del _FLEET[:-3]
    return result


def duplicate_folders(conn: Conn, host: str | None = None, min_files: int = 3, min_bytes: int = 1 << 20,
                      limit: int = 100, include_system: bool = False, index: dict[int, MountDirs] | None = None,
                      syncs: list[dict] | None = None) -> dict:
    """Folders with the same files (names and sizes) and subfolders, on any host. With a host, the groups with a copy on it,
    and every copy of those: a folder on one host matches its copy on another only when both are compared. `limit` is per
    scope, so a fleet with many same-host copies still shows the ones across hosts (bug report 2026-11-10).

    `syncs` (copies.syncs): the deployed mirror jobs. The destination of one is that sync's copy of its source and not a duplicate
    of it, so it is taken out of its group, and a group left with one folder is not listed. `kept_in_sync` counts those groups."""
    from .copies import split_kept
    mounts = {mid: (hn, mp) for mid, hn, mp in conn.all(
        "SELECT m.mount_id, h.hostname, m.mount_point FROM mounts m JOIN hosts h ON h.host_id = m.host_id WHERE m.scan_state = 'indexed'")}
    mine = None
    if host:
        mine = {r[0] for r in conn.all("""SELECT m.mount_id FROM mounts m JOIN hosts h ON h.host_id = m.host_id
                                          WHERE m.scan_state = 'indexed' AND (h.hostname = :host OR h.ip_address = :host)""", {'host': host})}
    if index is None:
        index = dir_index(conn)
    try:
        ignore = ignore_lists(conn)
    except Exception:
        ignore = {}
    groups, checked = _fleet_groups(index, mounts, min_files, min_bytes, include_system, ignore)
    dup_keys = {(k[0], k[1]) for ks in groups.values() for k in ks}

    def nested(key, among):
        """Its parent is itself part of a reported copy, which already says it. Unless another copy of it sits in that same parent: two
        folders alike inside one folder are copies of each other there, whatever the folder above is a copy of. Found in the KVM lab, where
        every host holds the same seed: album-2024 and album-2024-copy, side by side on each host, were hidden because the folder above
        them has a copy on the next host, and no same-host copy was reported at all."""
        mid, path = key[:2]
        above = posixpath.dirname(path)
        if path == '/' or (mid, above) not in dup_keys:
            return False
        return sum(1 for k in among if k[0] == mid and posixpath.dirname(k[1]) == above) < 2

    out, kept_in_sync = [], 0
    for keys in groups.values():
        keys = [k for k in keys if not nested(k, keys)]
        if len(keys) < 2 or (mine is not None and not any(k[0] in mine for k in keys)):
            continue
        files, size = keys[0][2:]
        copies = [{'host': mounts[k[0]][0], 'mount': mounts[k[0]][1], 'path': k[1]} for k in sorted(keys, key=lambda k: (mounts[k[0]], k[1]))]
        copies, synced = split_kept(copies, syncs or [])
        if len(copies) < 2:
            kept_in_sync += 1
            continue
        hosts = {c['host'] for c in copies}
        # one copy is kept on each host: a copy on another host is a possible backup, never space to free (`elsewhere` counts those)
        out.append({'files': files, 'bytes': size, 'copies': copies, 'count': len(copies), 'hosts': len(hosts),
                    'reclaimable': size * (len(copies) - len(hosts)), 'elsewhere': size * (len(hosts) - 1),
                    'same_name': len({posixpath.basename(c['path']) for c in copies}) == 1,
                    'scope': 'same host' if len(hosts) == 1 else 'across hosts', **({'synced': synced} if synced else {})})
    out.sort(key=lambda g: (g['scope'] != 'same host', -g['reclaimable'], -g['elsewhere'], -g['bytes']))
    same = [g for g in out if g['scope'] == 'same host']
    across = [g for g in out if g['scope'] != 'same host']
    return {'groups': same[:limit] + across[:limit], 'total_groups': len(out), 'folders_checked': checked,
            'same_host_groups': len(same), 'across_hosts_groups': len(across), 'kept_in_sync': kept_in_sync,
            'reclaimable_same_host': sum(g['reclaimable'] for g in out), 'elsewhere_across_hosts': sum(g['elsewhere'] for g in across)}


def cold_folders(conn: Conn, host: str | None = None, years: float = 2.0, min_bytes: int = 1 << 30,
                 limit: int = 100, include_system: bool = False, now: float | None = None) -> dict:
    """Folders whose newest file is older than the cutoff: candidates for cold storage. Like duplicate_folders,
    one streaming pass with per-folder totals folded bottom-up; only the outermost cold folder is listed."""
    import time
    cutoff = (now or time.time()) - years * 365.25 * 86400
    hsql = 'AND (h.hostname = :host OR h.ip_address = :host)' if host else ''
    mounts = {mid: (hn, mp) for mid, hn, mp in conn.all(
        f'SELECT m.mount_id, h.hostname, m.mount_point FROM mounts m JOIN hosts h ON h.host_id = m.host_id '
        f"WHERE m.scan_state = 'indexed' {hsql}", {'host': host})}
    tree: dict[tuple, list] = {}            # (mount, path) → [newest mtime, files, bytes]
    for mid in sorted(mounts):              # a mount at a time, its folders by id (mount_folders): no join for the server to make
        ids, rank, paths = mount_folders(conn, mid)
        last, parent = None, None
        for rows in conn.stream('SELECT dir_id, filename, file_size_bytes, is_directory, modified_at FROM file_records '
                                'WHERE mount_id = :m AND NOT is_symlink', {'m': mid}):
            for dir_id, name, size, is_dir, mtime in rows:
                if dir_id != last:
                    last, i = dir_id, bisect_left(ids, dir_id)
                    parent = paths[rank[i]] if i < len(ids) and ids[i] == dir_id else None
                if parent is None:          # a folder a scan committed after its mount's folders were read
                    continue
                if is_dir:
                    tree.setdefault((mid, posixpath.join(parent, name) if parent else '/'), [0, 0, 0])
                    continue
                acc = tree.setdefault((mid, parent), [0, 0, 0])
                acc[0] = max(acc[0], epoch(mtime) or 0)
                acc[1] += 1
                acc[2] += size or 0
        del ids, rank, paths
    for key in sorted(tree, key=lambda k: 0 if k[1] == '/' else k[1].count('/'), reverse=True):
        mid, path = key
        if path != '/':
            parent = tree.get((mid, posixpath.dirname(path)))
            if parent is not None:
                acc = tree[key]
                parent[0] = max(parent[0], acc[0])
                parent[1] += acc[1]
                parent[2] += acc[2]

    try:
        ignore = ignore_lists(conn)
    except Exception:
        ignore = {}

    def cold(key):
        newest, files, size = tree[key]
        return files and newest and newest < cutoff and is_under(key[1], mounts[key[0]][1])
    out = []
    for key, (newest, files, size) in tree.items():
        if size < min_bytes or not cold(key) or is_ignored(mounts[key[0]][0], key[1], ignore, system=not include_system):
            continue
        mid, path = key
        parent = (mid, posixpath.dirname(path))
        if path != '/' and parent in tree and cold(parent):
            continue                        # its parent is cold too: list the outermost only
        out.append({'host': mounts[mid][0], 'mount': mounts[mid][1], 'path': path, 'files': files, 'bytes': size,
                    'newest': newest})
    out.sort(key=lambda g: (-g['bytes'], g['host'], g['path']))      # ties in one order, whatever order the rows came in
    return {'folders': out[:limit], 'total': len(out), 'bytes': sum(g['bytes'] for g in out), 'cutoff': int(cutoff)}
