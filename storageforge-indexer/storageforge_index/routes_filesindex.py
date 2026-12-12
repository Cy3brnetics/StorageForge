"""Web routes: the index, read by SF Files (filesindex.py). Read-only, and limited to the calling token's scope.

    GET  /api/files-index/v1/hosts                       the indexed hosts in scope, with when each was last scanned
    GET  /api/files-index/v1/listing?host=&p=|path=&limit=   one folder from the index (p: the path's URL-safe base64)
    GET  /api/files-index/v1/search?...                  the search /api/search runs, its fields, filtered to the scope
    GET  /api/files-index/v1/duplicates?host=&min_files=&min_size=   folders.duplicate_folders, filtered to the scope
    GET  /api/files-index/v1/managed?host=&p=            whether StorageForge manages that file (agentfiles: a deploy wrote it, drift watches it)
    POST /api/files-index/v1/refresh {host, p, complete, at, user, entries}   one folder SF Files just checked on its host, applied
         to that folder of the index only (filesindex.refresh; a token issued with write_back; 30 a minute per token and host)
         Authorization: Bearer <token>; no session. X-SF-Files-User names the person SF Files asks for (logged, not trusted).

    GET    /api/files-index/tokens                       the tokens (settings.manage; never a token or its hash)
    POST   /api/files-index/tokens {name, hosts, paths, days, write_back}   a new token, shown once (settings.manage, password confirmed, audited)
    DELETE /api/files-index/tokens/<id>                  revoke one (settings.manage, password confirmed, audited)
"""
from __future__ import annotations

import base64
import binascii
import re

from flask import g, jsonify, request
from flask_login import login_required

from . import errlog, filesindex

PER_TOKEN = '600 per minute'
WRONG_TOKEN = '20 per minute'     # failed token checks, per client address
REFRESH_LIMIT = '30 per minute'


def search_query(q, hosts: list[str], arg_num):
    """The SearchQuery /api/search builds from the same fields (server.api_search), for these hosts. ValueError for a bad field."""
    import argparse

    from .capacity import parse_size
    from .cli import parse_age
    from .search import SearchQuery

    def age(key):
        raw = q.get(key)
        if not raw:
            return None
        try:
            return parse_age(raw)
        except argparse.ArgumentTypeError as exc:
            raise ValueError(str(exc)) from None
    exts = [e.strip().lstrip('.').lower() for e in (q.get('exts') or '').split(',') if e.strip()]
    sort = q.get('sort') if q.get('sort') in ('path', 'name', 'size', 'mtime', 'host') else 'path'
    sq = SearchQuery(pattern=q.get('q') or None, hosts=hosts,
                     size_gt=parse_size(q['size_gt']) if q.get('size_gt') else None,
                     size_lt=parse_size(q['size_lt']) if q.get('size_lt') else None,
                     ftype=q.get('type') if q.get('type') in ('f', 'd', 'l') else None, exts=exts,
                     under=q.get('under') or None, path_contains=q.get('path_contains') or None,
                     newer_than=age('newer_than'), older_than=age('older_than'),
                     limit=arg_num('limit', 100, 1, 500), sort=sort, desc=str(q.get('desc') or '').lower() in ('1', 'true', 'yes', 'on'))
    if not (sq.pattern or sq.size_gt or sq.size_lt or sq.under or sq.exts or sq.path_contains or sq.newer_than or sq.older_than):
        raise ValueError('give q, size_gt, size_lt, exts, under, path_contains, newer_than or older_than')
    return sq


def register(web, ctx):
    core, conn, actor, json_body, limiter, password_confirmed = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.limiter, ctx.password_confirmed

    def bearer() -> str:
        auth = request.headers.get('Authorization', '')
        return auth[7:].strip() if auth.startswith('Bearer ') else ''

    def token_key() -> str:
        """A live token's own id; anything else (no token, a wrong one) the client's address, so trying many tokens is one budget."""
        row = filesindex.check(conn(), bearer())
        return f'files-index:{row["id"]}' if row else f'files-index-addr:{request.remote_addr}'

    def wrong_token(resp) -> bool:
        return resp.status_code == 401

    def scope():
        row = filesindex.check(conn(), bearer())
        if not row:
            return None
        g.files_index_token = row
        filesindex.touch(conn(), row)
        who = re.sub(r'[^A-Za-z0-9._@:-]', '', request.headers.get('X-SF-Files-User') or '')[:128] or '-'
        errlog.say(f'files-index {row["name"]} for {who}: {request.method} {request.path}')   # on whose behalf; logged, not trusted
        return row

    def refused():
        return jsonify(error='unknown, expired or revoked files-index token'), 401

    def path_arg() -> str:
        raw = request.args.get('p')
        if raw:
            try:
                text = base64.urlsafe_b64decode(raw + '=' * (-len(raw) % 4)).decode('utf-8', 'backslashreplace')   # as a scan writes names
            except (binascii.Error, ValueError):
                raise ValueError('p is not URL-safe base64') from None
        else:
            text = request.args.get('path') or '/'
        return filesindex._clean_path(text)

    @web.get('/api/files-index/v1/hosts')
    @limiter.limit(WRONG_TOKEN, key_func=lambda: f'files-index-wrong:{request.remote_addr}', deduct_when=wrong_token)
    @limiter.limit(PER_TOKEN, key_func=token_key)
    def api_files_index_hosts():
        s = scope()
        if not s:
            return refused()
        rows = conn().all('SELECT hostname, last_scanned_at FROM hosts ORDER BY lower(hostname)')
        from .db import epoch
        return jsonify(hosts=[{'name': n, 'scanned_at': epoch(t)} for n, t in rows if filesindex.host_in_scope(s, n)])

    @web.get('/api/files-index/v1/listing')
    @limiter.limit(WRONG_TOKEN, key_func=lambda: f'files-index-wrong:{request.remote_addr}', deduct_when=wrong_token)
    @limiter.limit(PER_TOKEN, key_func=token_key)
    def api_files_index_listing():
        s = scope()
        if not s:
            return refused()
        limit = max(1, min(request.args.get('limit', filesindex.LIMIT, type=int) or filesindex.LIMIT, filesindex.LIMIT))
        try:
            return jsonify(filesindex.listing(conn(), s, request.args.get('host') or '', path_arg(), limit))
        except LookupError as exc:
            return jsonify(error=str(exc)), 404

    @web.get('/api/files-index/v1/search')
    @limiter.limit(WRONG_TOKEN, key_func=lambda: f'files-index-wrong:{request.remote_addr}', deduct_when=wrong_token)
    @limiter.limit(PER_TOKEN, key_func=token_key)
    def api_files_index_search():
        s = scope()
        if not s:
            return refused()
        from .search import run_search
        names = [n for (n,) in conn().all('SELECT hostname FROM hosts') if filesindex.host_in_scope(s, n)]
        asked = [h for h in request.args.getlist('host') if h.strip()]
        hosts = [n for n in names if not asked or n in asked]
        if not hosts:
            return jsonify(results=[])
        sq = search_query(request.args, hosts, ctx.arg_num)
        return jsonify(results=filesindex.filter_search(s, run_search(ctx.db, conn(), sq)))

    @web.get('/api/files-index/v1/managed')
    @limiter.limit(WRONG_TOKEN, key_func=lambda: f'files-index-wrong:{request.remote_addr}', deduct_when=wrong_token)
    @limiter.limit(PER_TOKEN, key_func=token_key)
    def api_files_index_managed():
        s = scope()
        if not s:
            return refused()
        from .agentfiles import is_managed, managed_paths
        host, path = request.args.get('host') or '', path_arg()
        if not filesindex.in_scope(s, host, path):
            return jsonify(error=f'{host} is not in the index'), 404
        return jsonify(managed=is_managed(path, managed_paths(conn(), host)))

    @web.get('/api/files-index/v1/duplicates')
    @limiter.limit(WRONG_TOKEN, key_func=lambda: f'files-index-wrong:{request.remote_addr}', deduct_when=wrong_token)
    @limiter.limit(PER_TOKEN, key_func=token_key)
    def api_files_index_duplicates():
        s = scope()
        if not s:
            return refused()
        from .folders import duplicate_folders
        host = request.args.get('host') or None
        if host and not filesindex.host_in_scope(s, host):
            return jsonify(groups=[])
        got = duplicate_folders(conn(), host, max(1, request.args.get('min_files', 3, type=int) or 3),
                                max(0, request.args.get('min_size', 1 << 20, type=int) or 0), limit=200)
        return jsonify(filesindex.filter_duplicates(s, got))

    def token_host_key() -> str:
        body = request.get_json(silent=True)
        return token_key() + ':' + str((body or {}).get('host') if isinstance(body, dict) else '')[:253]

    @web.post('/api/files-index/v1/refresh')
    @limiter.limit(WRONG_TOKEN, key_func=lambda: f'files-index-wrong:{request.remote_addr}', deduct_when=wrong_token)
    @limiter.limit(REFRESH_LIMIT, key_func=token_host_key)
    def api_files_index_refresh():
        s = scope()
        if not s:
            return refused()
        body = request.get_json(silent=True)
        try:
            done = filesindex.refresh(conn(), s, body)
        except filesindex.RefreshError as exc:
            return jsonify(error=str(exc)), exc.status
        changed = {k: done[k] for k in ('added', 'updated', 'removed', 'needs_scan') if done[k]}
        if changed:
            core.audit(conn(), f'files-index:{s["name"]}', 'files_index.refresh', 'ok', done['host'],
                       {'path': done['path'], 'user': body.get('user'), 'complete': done['complete'], **changed})
        return jsonify(done)

    # ── the tokens, for an admin ─────────────────────────────────────
    @web.get('/api/files-index/tokens')
    @login_required
    def api_files_index_tokens():
        return jsonify(tokens=filesindex.listing_tokens(conn()))

    @web.post('/api/files-index/tokens')
    @login_required
    @password_confirmed
    def api_files_index_token_new():
        b = json_body()
        token, row = filesindex.issue(conn(), b.get('name'), b.get('hosts'), b.get('paths'), b.get('days'), actor(), b.get('write_back') is True)
        core.audit(conn(), actor(), 'files_index.token', 'ok', None, {'name': row['name'], 'id': row['id'], 'hosts': row['hosts'],
                                                                      'paths': row['paths'], 'expires_at': row['expires_at'],
                                                                      'write_back': row['write_back']})
        return jsonify(token=token, **row), 201

    @web.delete('/api/files-index/tokens/<token_id>')
    @login_required
    @password_confirmed
    def api_files_index_token_revoke(token_id):
        row = filesindex.revoke(conn(), token_id, actor())
        if not row:
            return jsonify(error='no such live token'), 404
        core.audit(conn(), actor(), 'files_index.revoke', 'ok', None, {'name': row['name'], 'id': row['id']})
        return jsonify(row)
