"""The index, read by SF Files (docs/superpowers/specs/2026-12-12-sf-files-design.md, *The index client*; a security checkpoint).

SF Files browses and searches StorageForge's file index through the read-only routes in routes_filesindex.py, with a token made here.
A token is shown once and kept as its SHA-256, with a name, an expiry and a **scope**: the hosts (names or shell-style patterns) and
path prefixes it may read. Everything outside the scope is filtered out here, before an answer leaves the controller, so a stolen
SF Files token reads at most what that SF Files serves. SF Files filters again for each person by its own rules.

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

SETTING = 'files_index.tokens'
PREFIX = 'sffi_'
MAX_TOKENS = 50
MAX_DAYS = 3650
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}')
HOST_PATTERN = re.compile(r'[A-Za-z0-9*?._\[\]-]{1,253}')
LIMIT = 10_000


def _tokens(conn: Conn) -> list[dict]:
    from .alerts import get_setting
    return list(get_setting(conn, SETTING) or [])


def _save(conn: Conn, rows: list[dict], actor: str) -> None:
    from .alerts import set_setting
    set_setting(conn, SETTING, rows, actor)


def _clean_path(p) -> str:
    if not isinstance(p, str) or not p.startswith('/') or '\0' in p or len(p) > 4096 or any(x in ('.', '..') for x in p.split('/')):
        raise ValueError(f'{p!r} is not an absolute path')
    return posixpath.normpath(p) if p != '/' else '/'


def issue(conn: Conn, name, hosts, paths, days, actor: str) -> tuple[str, dict]:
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
    rows = [r for r in _tokens(conn) if not r.get('revoked')]
    if len(rows) >= MAX_TOKENS:
        raise ValueError(f'at most {MAX_TOKENS} live tokens')
    if any(r['name'] == name for r in rows):
        raise ValueError('a live token has that name: revoke it first')
    token = PREFIX + secrets.token_urlsafe(32)
    now = int(time.time())
    row = {'id': secrets.token_hex(8), 'name': name, 'sha256': hashlib.sha256(token.encode()).hexdigest(), 'hosts': hosts, 'paths': paths,
           'created_at': now, 'created_by': actor, 'expires_at': now + days * 86400, 'revoked': None, 'used_at': None}
    _save(conn, _tokens(conn) + [row], actor)
    return token, public(row)


def public(row: dict) -> dict:
    return {k: v for k, v in row.items() if k != 'sha256'}


def listing_tokens(conn: Conn) -> list[dict]:
    return [public(r) for r in _tokens(conn)]


def revoke(conn: Conn, token_id: str, actor: str) -> dict | None:
    rows = _tokens(conn)
    for r in rows:
        if r['id'] == token_id and not r.get('revoked'):
            r['revoked'] = int(time.time())
            _save(conn, rows, actor)
            return public(r)
    return None


def check(conn: Conn, token: str) -> dict | None:
    if not isinstance(token, str) or not token.startswith(PREFIX) or len(token) > 200:
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    now = int(time.time())
    for r in _tokens(conn):
        if hmac.compare_digest(r['sha256'], digest):
            if r.get('revoked') or r['expires_at'] <= now:
                return None
            return r
    return None


def touch(conn: Conn, row: dict) -> None:
    """When a token was last used, at most once a minute."""
    now = int(time.time())
    if now - (row.get('used_at') or 0) < 60:
        return
    rows = _tokens(conn)
    for r in rows:
        if r['id'] == row['id']:
            r['used_at'] = now
    _save(conn, rows, f'files-index:{row["name"]}')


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
