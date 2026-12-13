"""The index, read by SF Files (docs/superpowers/specs/2026-12-12-sf-files-design.md, *The index client*; a security checkpoint).

SF Files browses and searches StorageForge's file index through the read-only routes in routes_filesindex.py, with a token made here.
A token is shown once and kept as its SHA-256, with a name, an expiry and a **scope**: the hosts (names or shell-style patterns) and
path prefixes it may read. Everything outside the scope is filtered out here, before an answer leaves the controller, so a stolen
SF Files token reads at most what that SF Files serves. SF Files filters again for each person by its own rules. A token issued with write_back may also post a folder SF Files just checked
on its host (refresh(), owner's answer 12), which corrects that one folder of the index and nothing else.

    issue(conn, name, hosts, paths, days, actor) -> (token, row)     the token once, and what is kept
    check(conn, token) -> row | None                                 a live token's row
    listing(conn, scope, host, path, limit)                          one folder from the index
    in_scope / host_in_scope / filter_search / filter_duplicates     the scope, applied
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import posixpath
import re
import secrets
import time

from .db import Conn, epoch

PREFIX = 'sffi_'
MAX_TOKENS = 50
MAX_DAYS = 3650
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}')
HOST_PATTERN = re.compile(r'[A-Za-z0-9*?._\[\]-]{1,253}')
LIMIT = 10_000


COLUMNS = 'id, name, sha256, hosts_json, paths_json, write_back, created_at, created_by, expires_at, revoked_at, used_at'


def _row(r) -> dict:
    import json
    return {'id': r[0], 'name': r[1], 'sha256': r[2], 'hosts': json.loads(r[3]), 'paths': json.loads(r[4]), 'write_back': bool(r[5]),
            'created_at': r[6], 'created_by': r[7], 'expires_at': r[8], 'revoked': r[9], 'used_at': r[10]}


def _clean_path(p) -> str:
    if not isinstance(p, str) or not p.startswith('/') or '\0' in p or len(p) > 4096 or any(x in ('.', '..') for x in p.split('/')):
        raise ValueError(f'{p!r} is not an absolute path')
    return posixpath.normpath(p) if p != '/' else '/'


def issue(conn: Conn, name, hosts, paths, days, actor: str, write_back: bool = False) -> tuple[str, dict]:
    import json
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError('a token has a name: letters, digits, spaces, dots, dashes')
    hosts = [hosts] if isinstance(hosts, str) else hosts
    paths = [paths] if isinstance(paths, str) else paths
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and HOST_PATTERN.fullmatch(h) for h in hosts):
        raise ValueError('hosts: the host names or patterns it may read (* for every host)')
    if not isinstance(paths, list) or not paths:
        raise ValueError('paths: the path prefixes it may read (/ for everything)')
    paths = [_clean_path(p) for p in paths]
    days = 365 if days in (None, '') else days
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_DAYS:
        raise ValueError(f'days: 1 to {MAX_DAYS}')
    now = int(time.time())
    live = conn.all('SELECT name FROM files_index_tokens WHERE revoked_at IS NULL AND expires_at > :n', {'n': now})
    if len(live) >= MAX_TOKENS:
        raise ValueError(f'at most {MAX_TOKENS} live tokens')
    if any(n == name for (n,) in live):
        raise ValueError('a live token has that name: revoke it first')
    token = PREFIX + secrets.token_urlsafe(32)
    row = {'id': secrets.token_hex(8), 'name': name, 'sha256': hashlib.sha256(token.encode()).hexdigest(), 'hosts': hosts, 'paths': paths,
           'created_at': now, 'created_by': actor, 'expires_at': now + days * 86400, 'revoked': None, 'used_at': None,
           'write_back': write_back is True}
    conn.execute(f"""INSERT INTO files_index_tokens ({COLUMNS}) VALUES (:id, :name, :sha, :hosts, :paths, :wb, :at, :by, :until, NULL, NULL)""",
                 {'id': row['id'], 'name': name, 'sha': row['sha256'], 'hosts': json.dumps(hosts), 'paths': json.dumps(paths),
                  'wb': int(row['write_back']), 'at': now, 'by': actor, 'until': row['expires_at']})
    return token, public(row)


def public(row: dict) -> dict:
    return {k: v for k, v in row.items() if k != 'sha256'}


def listing_tokens(conn: Conn) -> list[dict]:
    return [public(_row(r)) for r in conn.all(f'SELECT {COLUMNS} FROM files_index_tokens ORDER BY created_at, id')]


def revoke(conn: Conn, token_id: str, actor: str) -> dict | None:
    if not isinstance(token_id, str) or not re.fullmatch(r'[0-9a-f]{16}', token_id):
        return None
    changed = conn.execute('UPDATE files_index_tokens SET revoked_at = :t WHERE id = :i AND revoked_at IS NULL',
                           {'t': int(time.time()), 'i': token_id})
    if not getattr(changed, 'rowcount', 1):
        return None
    rows = conn.all(f'SELECT {COLUMNS} FROM files_index_tokens WHERE id = :i', {'i': token_id})
    return public(_row(rows[0])) if rows and rows[0][9] else None


def check(conn: Conn, token: str) -> dict | None:
    if not isinstance(token, str) or not token.startswith(PREFIX) or len(token) > 200:
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    rows = conn.all(f'SELECT {COLUMNS} FROM files_index_tokens WHERE sha256 = :s', {'s': digest})
    if not rows or not hmac.compare_digest(rows[0][2], digest):
        return None
    r = _row(rows[0])
    if r['revoked'] or r['expires_at'] <= int(time.time()):
        return None
    return r


def touch(conn: Conn, row: dict) -> None:
    """When a token was last used, at most once a minute. One row's used_at only: it never touches revoked_at."""
    now = int(time.time())
    if now - (row.get('used_at') or 0) < 60:
        return
    conn.execute('UPDATE files_index_tokens SET used_at = :t WHERE id = :i', {'t': now, 'i': row['id']})


# ── the scope ───────────────────────────────────────────────────────
def host_in_scope(scope: dict, host: str) -> bool:
    return any(fnmatch.fnmatchcase((host or '').lower(), h.lower()) for h in scope['hosts'])


def _under(path: str, prefix: str) -> bool:
    return prefix == '/' or path == prefix or path.startswith(prefix + '/')


def in_scope(scope: dict, host: str, path: str) -> bool:
    return host_in_scope(scope, host) and any(_under(path, p) for p in scope['paths'])


def way_down(scope: dict, host: str, path: str) -> set[str]:
    """For a folder above every prefix of the scope: the names of its children that lead to one."""
    if not host_in_scope(scope, host):
        return set()
    out = set()
    for p in scope['paths']:
        if p != path and _under(p, path):
            out.add(p[len(path.rstrip('/')) + 1:].split('/', 1)[0])
    return out


# ── one folder ──────────────────────────────────────────────────────
def listing(conn: Conn, scope: dict, host_name: str, path: str, limit: int = LIMIT) -> dict:
    """{host, path, indexed, exists, mount, scanned_at, entries: [{name, type, size, mtime, target}], more}. LookupError when the host
    is not in the index or the folder is outside the scope (the same answer, so the scope cannot be probed)."""
    from .fsmap import _dir_exists
    from .moves import find_host, hosts, mount_of
    h = find_host(hosts(conn), host_name)
    if not h or not host_in_scope(scope, h['name']):
        raise LookupError(f'{host_name} is not in the index')
    whole = any(_under(path, p) for p in scope['paths'])
    ways = set() if whole else way_down(scope, h['name'], path)
    if not whole and not ways:
        raise LookupError(f'{host_name} is not in the index')
    m = mount_of(h, path)
    indexed = bool(m and m['state'] == 'indexed')
    scanned_at = None
    if m:
        scanned_at = epoch(conn.scalar('SELECT s.started_at FROM mounts mt LEFT JOIN scans s ON s.scan_id = mt.last_scan_id WHERE mt.mount_id = :m',
                                       {'m': m['id']}))
    entries, more, exists = [], 0, None
    if indexed:
        exists = _dir_exists(conn, m, path)
        rows = conn.all("""SELECT f.filename, f.file_size_bytes, f.modified_at, f.is_directory, f.is_symlink, f.symlink_target
                           FROM file_records f JOIN directories d ON d.dir_id = f.dir_id
                           WHERE d.mount_id = :m AND d.path = :p ORDER BY f.filename LIMIT :n""",
                        {'m': m['id'], 'p': path, 'n': limit + 1})
        for name, size, mtime, is_dir, is_link, target in rows[:limit]:
            kind = 'dir' if is_dir else 'symlink' if is_link else 'file'
            entries.append({'name': name, 'type': kind, 'size': None if is_dir else (size or 0), 'mtime': epoch(mtime),
                            'target': target if is_link else None})
        if len(rows) > limit:
            more = conn.scalar('SELECT count(*) FROM file_records f JOIN directories d ON d.dir_id = f.dir_id WHERE d.mount_id = :m AND d.path = :p',
                               {'m': m['id'], 'p': path}) - limit
    names = {e['name'] for e in entries}
    for mm in h['mounts']:                 # a mount below: its first folder on the way down, which the walk of this mount does not list
        if mm['target'] != path and _under(mm['target'], path) and mm['state'] in ('indexed', 'skipped'):
            first = mm['target'][len(path.rstrip('/')) + 1:].split('/', 1)[0]
            if first not in names:
                names.add(first)
                entries.append({'name': first, 'type': 'dir', 'size': None, 'mtime': None, 'target': None})
    if not whole:
        entries = [{'name': e['name'], 'type': 'dir', 'size': None, 'mtime': None, 'target': None} for e in entries if e['name'] in ways]
        more = 0
    return {'host': h['name'], 'path': path, 'indexed': indexed, 'exists': exists, 'mount': m['target'] if m else None,
            'scanned_at': scanned_at, 'entries': entries, 'more': more, 'partial': not whole}


def filter_search(scope: dict, results: list[dict]) -> list[dict]:
    return [r for r in results if in_scope(scope, r.get('host') or '', r.get('path') or '')]


def filter_duplicates(scope: dict, answer: dict) -> dict:
    groups = []
    for grp in answer.get('groups') or []:
        copies = [c for c in grp.get('copies') or [] if in_scope(scope, c.get('host') or '', c.get('path') or '')]
        if len(copies) >= 2:
            groups.append({k: grp[k] for k in ('files', 'bytes', 'scope', 'same_name') if k in grp} | {'copies': copies, 'count': len(copies)})
    return {'groups': groups}


# ── write-back: a folder SF Files just checked on its host (owner's answer 12) ─────────────────────────────────────────────────────
# A security checkpoint of the design (*What a verify does with the index*). Only a token issued with write_back may post, only for a
# folder wholly inside its scope, only that folder's direct entries (each a single name), and the index changes only in that folder:
#     new file, symlink or folder      added (a folder as its own row: what is inside it waits for a scan)
#     changed file or symlink          its size, mtime and target updated (the checksum dropped when the size changed)
#     gone file or symlink             removed, only when the listing was complete
#     gone folder, or a folder that became a file or the other way    never applied: recorded as needing a scan of that folder,
#                                      since applying it would leave or remove what is below it
# Nothing is applied while a scan of the host runs, or to an entry that is another mount's mount point. Every change, and the check
# itself, is a row in agent_file_events (process 'sf-files', the person as user_name, actions sf-*), as agentfiles.py records the
# agent's claims; the sf-* actions are outside every burst and hand-edit check there.
REFRESH_MOST = 10_000
KINDS = ('file', 'dir', 'symlink', 'other')
USER = re.compile(r'authelia:[A-Za-z0-9][A-Za-z0-9._@-]{0,127}')
PROCESS = 'sf-files'
CHECKED = 'checked on the host by SF Files'


class RefreshError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _entries(raw) -> dict[str, dict]:
    import base64
    import binascii
    if not isinstance(raw, list) or len(raw) > REFRESH_MOST:
        raise RefreshError(400, f'entries: a list of at most {REFRESH_MOST}')
    out = {}
    for e in raw:
        if not isinstance(e, dict) or e.get('type') not in KINDS:
            raise RefreshError(400, 'each entry has n (its name, URL-safe base64) and a type: file, dir, symlink or other')
        try:
            name_b = base64.urlsafe_b64decode(str(e.get('n') or '') + '=' * (-len(str(e.get('n') or '')) % 4))
        except (binascii.Error, ValueError):
            raise RefreshError(400, 'n is not URL-safe base64') from None
        if not name_b or b'/' in name_b or b'\0' in name_b or name_b in (b'.', b'..') or len(name_b) > 255:
            raise RefreshError(400, 'an entry is one name in the folder, never a path')
        size, mtime = e.get('size'), e.get('mtime')
        if not all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**63 for v in (size, mtime)):
            raise RefreshError(400, 'size and mtime are whole numbers')
        target = e.get('target')
        if target is not None and (not isinstance(target, str) or len(target) > 4096 or '\0' in target):
            raise RefreshError(400, 'a target is text')
        name = name_b.decode('utf-8', 'backslashreplace')          # as a scan writes names (stream.decode)
        out[name] = {'type': 'file' if e['type'] == 'other' else e['type'], 'size': size, 'mtime': mtime, 'target': target}
    return out


def refresh(conn: Conn, scope: dict, body: dict, now: int | None = None) -> dict:
    """Apply one folder's verified listing to the index (see above). Returns the counts of what was done and what waits for a scan."""
    from .agentfiles import _apply_index
    from .folders import scanning_mounts
    from .moves import find_host, hosts, mount_of
    if not scope.get('write_back'):
        raise RefreshError(403, 'this token may read the index, not correct it: issue one with write_back')
    if not isinstance(body, dict):
        raise RefreshError(400, 'send a JSON object')
    user = body.get('user')
    if not isinstance(user, str) or not USER.fullmatch(user):
        raise RefreshError(400, 'user: authelia:<name>, the person whose check this was')
    import base64
    import binascii
    try:
        p = str(body.get('p') or '')
        path = _clean_path(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)).decode('utf-8', 'backslashreplace'))
    except (binascii.Error, ValueError):
        raise RefreshError(400, 'p: the folder, an absolute path as URL-safe base64') from None
    complete = body.get('complete') is True
    at = body.get('at')
    now = int(now or time.time())
    if not isinstance(at, int) or isinstance(at, bool) or not now - 600 <= at <= now + 60:
        raise RefreshError(400, 'at: when the folder was listed, within the last ten minutes')
    live = _entries(body.get('entries'))
    h = find_host(hosts(conn), str(body.get('host') or ''))
    if not h or not in_scope(scope, h['name'], path):
        raise RefreshError(404, f'{body.get("host")} is not in the index')
    m = mount_of(h, path)
    if not m or m['state'] != 'indexed':
        raise RefreshError(409, 'that folder is on no indexed mount: a scan adds it')
    if m['id'] in scanning_mounts(conn):
        raise RefreshError(409, 'a scan of this host is running: it will see the folder itself')
    from .fsmap import _dir_exists
    if not _dir_exists(conn, m, path):
        raise RefreshError(409, 'the index does not know this folder: a scan adds it')
    other_mounts = {x['target'] for x in h['mounts'] if x['id'] != m['id']}
    rows = conn.all("""SELECT f.file_id, f.filename, f.file_size_bytes, f.modified_at, f.is_directory, f.is_symlink, f.symlink_target
                       FROM file_records f JOIN directories d ON d.dir_id = f.dir_id WHERE d.mount_id = :m AND d.path = :p""",
                    {'m': m['id'], 'p': path})
    index = {r[1]: {'id': r[0], 'type': 'dir' if r[4] else 'symlink' if r[5] else 'file', 'size': r[2] or 0, 'mtime': epoch(r[3]),
                    'target': r[6]} for r in rows}
    done = {'added': 0, 'updated': 0, 'removed': 0, 'needs_scan': 0, 'same': 0}
    events = []

    def child(name):
        return path.rstrip('/') + '/' + name

    for name, e in live.items():
        cp = child(name)
        if cp in other_mounts:
            continue
        ie = index.get(name)
        if ie is None:
            st = {'size': 0 if e['type'] == 'dir' else e['size'], 'mtime': e['mtime'],
                  'kind': {'dir': 'dir', 'symlink': 'link'}.get(e['type'], 'file')}
            what = _apply_index(conn, h['name'], cp, 'create', st)
            if what == 'added' and e['type'] == 'symlink' and e['target'] is not None:
                conn.execute('UPDATE file_records SET symlink_target = :t WHERE file_id = (SELECT f.file_id FROM file_records f JOIN directories d '
                             'ON d.dir_id = f.dir_id WHERE d.mount_id = :m AND d.path = :p AND f.filename = :n)',
                             {'t': e['target'], 'm': m['id'], 'p': path, 'n': name})
            done['added' if what == 'added' else 'same'] += 1
            events.append((cp, 'sf-new', what))
        elif ie['type'] != e['type']:
            if 'dir' in (ie['type'], e['type']):
                done['needs_scan'] += 1
                events.append((cp, 'sf-type', f'was {ie["type"]}, is {e["type"]}: waits for a scan of this folder'))
            else:
                conn.execute('UPDATE file_records SET is_symlink = :l, symlink_target = :t, file_size_bytes = :s, '
                             f'modified_at = {conn.ts(":mt")}, checksum_hash = NULL WHERE file_id = :i',
                             {'l': (e['type'] == 'symlink') if conn.dialect != 'sqlite' else int(e['type'] == 'symlink'),
                              't': e['target'], 's': e['size'], 'mt': e['mtime'], 'i': ie['id']})
                done['updated'] += 1
                events.append((cp, 'sf-changed', 'updated'))
        elif e['type'] != 'dir' and (ie['size'] != e['size'] or ie['mtime'] != e['mtime'] or (e['type'] == 'symlink' and ie['target'] != e['target'])):
            conn.execute(f"""UPDATE file_records SET modified_at = {conn.ts(':mt')}, symlink_target = :t,
                                 checksum_hash = CASE WHEN file_size_bytes <> :s THEN NULL ELSE checksum_hash END, file_size_bytes = :s
                             WHERE file_id = :i""", {'s': e['size'], 'mt': e['mtime'], 't': e['target'] if e['type'] == 'symlink' else None,
                                                     'i': ie['id']})
            done['updated'] += 1
            events.append((cp, 'sf-changed', 'updated'))
        else:
            done['same'] += 1
    if complete:
        for name, ie in index.items():
            if name in live or child(name) in other_mounts:
                continue
            if ie['type'] == 'dir':
                done['needs_scan'] += 1
                events.append((child(name), 'sf-gone', 'a folder gone: what was in it waits for a scan of this folder'))
            else:
                what = _apply_index(conn, h['name'], child(name), 'delete', None)
                done['removed' if what == 'removed' else 'same'] += 1
                events.append((child(name), 'sf-gone', what))
    events.append((path, 'sf-verified', ', '.join(f'{k} {v}' for k, v in done.items() if v) or 'as the index had it'))
    for p_, action, what in events[:REFRESH_MOST + 1]:
        conn.execute("""INSERT INTO agent_file_events (host, at, received_at, path, action, process, user_name, managed, indexed, checked)
                        VALUES (:h, :t, :r, :p, :a, :pr, :u, 0, :i, :c)""",
                     {'h': h['name'], 't': at, 'r': now, 'p': p_, 'a': action, 'pr': PROCESS, 'u': user, 'i': what, 'c': CHECKED})
    return {'host': h['name'], 'path': path, 'complete': complete, **done}
