"""SF Files' page and API. Who is asking is Authelia's answer through the trusted proxy (authn.py, until main's own Authelia support).

**Default deny.** Every route is registered with what it needs (app.extensions['sffiles_needs']): public (the page's own files and
the brand), view, edit, audit or settings (a permission of the role). A route with nothing registered is refused, and so is every
request, to any route, carrying identity headers from an address that is not the trusted proxy. Then the rules decide per host and
path (library.py), deny by default.

    GET /api/whoami                     who you are, your role
    GET /api/hosts                      the sidebar: hosts you may read in, from SF Files' inventory and the index
    GET /api/folder?host=&p=            one folder from StorageForge's index, at once
    GET /api/verify?host=&p=&gen=&tab=&fresh=   that folder listed live on its host and set against the index
    GET /api/search?q=&host=&...        StorageForge's search, filtered by your rules
    GET /api/stat?host=&p=              one path, live, with the viewer it opens in
    GET /api/bytes?host=&p=&offset=&length=   bytes of one file for the text and hex viewers (at most 8 MiB a request)
    GET /api/inline?host=&p=            an image, audio or video, typed by its bytes, sandboxed; Range for seeking
    GET /api/download?host=&p=          the file as an attachment, streamed
    GET /api/audit, /api/disagreements  admins: the audit log, and what verifies found
    GET /api/settings                   admins: the inventory, the rules, the index client's state

Phase 1 has no route that changes anything, on a host or here. Every read of a file's bytes is in the audit log (who, host, path,
size, offset and length; never content).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from flask import Flask, Response, g, jsonify, request, stream_with_context
from werkzeug.exceptions import HTTPException

from storageforge_common import brand

from . import authn, index as index_mod, paths, store, viewers
from .library import Library, Refused
from .transport import TransportError

STATIC = Path(__file__).resolve().parent / 'static'
SECURITY_HEADERS = {
    'Content-Security-Policy': "default-src 'self'; img-src 'self' blob: data:; media-src 'self'; frame-src 'self'; style-src 'self'; "
                               "script-src 'self'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                               "form-action 'none'; object-src 'none'",
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin', 'Cache-Control': 'no-store',
}
# a host's bytes, shown inline: typed by its bytes, sandboxed (no script as this origin), framed only by this page. Images, audio and
# video only: a PDF is a download in phase 1 (viewers.VIEW).
INLINE_CSP = "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'self'"
PAGE = {'/': ('files.html', 'text/html'), '/files.js': ('files.js', 'text/javascript'), '/files.css': ('files.css', 'text/css'),
        '/editor/buffer.js': ('editor/buffer.js', 'text/javascript'), '/editor/view.js': ('editor/view.js', 'text/javascript'),
        '/editor/highlight.js': ('editor/highlight.js', 'text/javascript'), '/editor/hex.js': ('editor/hex.js', 'text/javascript')}
CHANGING = ('POST', 'PUT', 'PATCH', 'DELETE')
SIGN_OUT = '/authelia/logout'
MAX_BYTES = viewers.TEXT_MAX
RANGE = re.compile(r'bytes=(\d{0,15})-(\d{0,15})')
DOWNLOAD_MOST = int(__import__('os').environ.get('STORAGEFORGE_FILES_DOWNLOAD_MOST') or 16 << 30)   # 16 GiB; the helper caps it again


def create_app(data: store.Data, library: Library, trusted=None) -> Flask:
    app = Flask('storageforge_files', static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=64 * 1024)
    trusted = trusted or authn.trusted()
    needs: dict[str, str] = app.extensions.setdefault('sffiles_needs', {})
    audit_key = data.audit_key()

    def route(rule: str, need: str, methods=('GET',)):
        def wrap(view):
            needs[view.__name__] = need
            return app.route(rule, methods=list(methods), endpoint=view.__name__)(view)
        return wrap

    def conn():
        if 'conn' not in g:
            g.conn = data.connect()
        return g.conn

    @app.teardown_appcontext
    def close(_exc):
        c = g.pop('conn', None)
        if c is not None:
            c.close()

    def actor() -> str:
        return f'authelia:{g.user["username"]}'

    @app.before_request
    def gate():
        try:
            g.user = authn.identity(request.remote_addr, request.headers, trusted, authn.mapping(conn()))
        except authn.AccessError as exc:
            return jsonify(error=f'refused: {exc}'), 403
        if request.endpoint is None:
            return None
        need = needs.get(request.endpoint)
        if need is None:
            return jsonify(error='refused: nothing is allowed here unless a rule says so'), 403
        if need == 'public':
            return None
        if request.method in CHANGING:
            return jsonify(error='nothing here changes anything yet'), 405
        if not g.user:
            return jsonify(error='sign in required', signin=True), 401
        if not g.user['role']:
            return jsonify(error='your account is in no group that is given a role here'), 403
        if need not in g.user['permissions']:
            return jsonify(error=f'your account ({g.user["role"]}) may not do this'), 403
        return None

    @app.after_request
    def headers(resp):
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @app.errorhandler(Refused)
    def refused(exc: Refused):
        return jsonify(error=exc.message, **exc.extra), exc.status

    @app.errorhandler(paths.PathError)
    def bad_path(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(TransportError)
    def transport_error(exc: TransportError):
        status = {'denied': 403, 'symlink': 403, 'notfound': 404, 'notdir': 409, 'notfile': 409, 'bad': 502, 'unreachable': 502,
                  'cancelled': 409}.get(exc.kind, 502)
        return jsonify(error=str(exc), kind=exc.kind), status

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return jsonify(error=exc.description), exc.code

    # ── the page ─────────────────────────────────────────────────────
    def page_file():
        name, mimetype = PAGE[request.url_rule.rule]
        return app.response_class((STATIC / name).read_bytes(), mimetype=mimetype)

    for rule in PAGE:
        endpoint = 'page_' + (re.sub(r'\W', '_', rule.strip('/')) or 'index')
        needs[endpoint] = 'public'
        app.add_url_rule(rule, endpoint, page_file)

    @route('/brand.json', 'public')
    def brand_json():
        return jsonify(display_name=store.get_setting(conn(), 'brand_name') or '')

    @route('/favicon.ico', 'public')
    def favicon():
        return app.response_class(brand.ico_of_png(brand.transparent_png(16)), mimetype='image/x-icon')

    # ── who, where ───────────────────────────────────────────────────
    def host_arg() -> str:
        h = request.args.get('host') or ''
        if not store.HOST_NAME.fullmatch(h):
            raise Refused(400, 'give host, a host name')
        return h

    def path_arg() -> bytes:
        return paths.unb64(request.args.get('p') or paths.b64(b'/'))

    @route('/api/whoami', 'view')
    def api_whoami():
        u = g.user
        return jsonify(username=u['username'], name=u['name'], groups=u['groups'], role=u['role'], permissions=u['permissions'],
                       sign_out=SIGN_OUT)

    @route('/api/hosts', 'view')
    def api_hosts():
        return jsonify(library.hosts(conn(), g.user))

    @route('/api/folder', 'view')
    def api_folder():
        return jsonify(library.folder(conn(), g.user, host_arg(), path_arg()))

    @route('/api/verify', 'view')
    def api_verify():
        gen = request.args.get('gen', type=int)
        fresh = request.args.get('fresh') in ('1', 'true')
        tab = request.args.get('tab') or ''
        if not re.fullmatch(r'[A-Za-z0-9_-]{0,32}', tab):
            raise Refused(400, 'tab is a short id of the page')
        return jsonify(library.verify(conn(), g.user, host_arg(), path_arg(), gen, fresh, tab))

    @route('/api/search', 'view')
    def api_search():
        params = {k: request.args.get(k) for k in request.args if k != 'host'}
        params['host'] = request.args.getlist('host')
        return jsonify(library.search(conn(), g.user, params))

    # ── one file ─────────────────────────────────────────────────────
    def opened(host: str, path: bytes):
        library.may_read(conn(), g.user, host, path)
        return library.transport.stat(host, path, actor=g.user['username'])

    def audit_read(action: str, host: str, path: bytes, size: int, offset: int, length: int):
        store.audit(conn(), audit_key, actor(), action, 'ok', f'{host}:{paths.display(path)}',
                    {'host': host, 'path': paths.display(path), 'size': size, 'offset': offset, 'length': length})

    @route('/api/stat', 'view')
    def api_stat():
        host, path = host_arg(), path_arg()
        e = opened(host, path)
        out = {'host': host, **paths.wire(path), **e.wire(), 'name': paths.display(paths.basename(path) or b'/')}
        if e.type == 'file':
            size, chunks = library.transport.read(host, path, 0, viewers.SNIFF, actor=g.user['username'])
            head = b''.join(chunks)
            out['viewer'] = viewers.describe(viewers.detect(head, paths.display(path)))
            out['text_max'] = MAX_BYTES
        return jsonify(out)

    @route('/api/bytes', 'view')
    def api_bytes():
        host, path = host_arg(), path_arg()
        offset = max(0, request.args.get('offset', 0, type=int) or 0)
        length = max(0, min(request.args.get('length', MAX_BYTES, type=int) or 0, MAX_BYTES))
        library.may_read(conn(), g.user, host, path)
        size, chunks = library.transport.read(host, path, offset, length, actor=g.user['username'])
        body = b''.join(chunks)
        audit_read('file.view', host, path, size, offset, len(body))
        return Response(body, mimetype='application/octet-stream',
                        headers={'X-File-Size': str(size), 'Content-Disposition': 'attachment', 'Content-Security-Policy': "sandbox; default-src 'none'"})

    def byte_range(size: int):
        m = RANGE.fullmatch(request.headers.get('Range') or '')
        if not m or (not m.group(1) and not m.group(2)):
            return None
        if m.group(1):
            start = int(m.group(1))
            end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
        else:
            start, end = max(0, size - int(m.group(2))), size - 1
        if start >= size or end < start:
            raise Refused(416, 'that range is not in the file')
        return start, end

    @route('/api/inline', 'view')
    def api_inline():
        host, path = host_arg(), path_arg()
        e = opened(host, path)
        if e.type != 'file':
            raise Refused(409, 'not a regular file')
        _, head_chunks = library.transport.read(host, path, 0, viewers.SNIFF, actor=g.user['username'])
        kind = viewers.detect(b''.join(head_chunks), paths.display(path))
        if kind not in viewers.INLINE:
            raise Refused(415, 'this file is not shown inline: download it')
        rng = byte_range(e.size)
        start, end = rng if rng else (0, e.size - 1)
        length = max(0, end - start + 1)
        size, chunks = library.transport.read(host, path, start, length, actor=g.user['username'])
        audit_read('file.view', host, path, size, start, length)       # every range: a read from byte 1 on is the file too
        resp = Response(stream_with_context(chunks), status=206 if rng else 200, mimetype=viewers.INLINE[kind], direct_passthrough=True)
        resp.headers['Content-Length'] = str(length)
        resp.headers['Accept-Ranges'] = 'bytes'
        if rng:
            resp.headers['Content-Range'] = f'bytes {start}-{end}/{size}'
        resp.headers['Content-Security-Policy'] = INLINE_CSP
        resp.headers['X-Frame-Options'] = 'SAMEORIGIN'
        resp.headers['Content-Disposition'] = 'inline'
        return resp

    @route('/api/download', 'view')
    def api_download():
        host, path = host_arg(), path_arg()
        e = opened(host, path)
        if e.type != 'file':
            raise Refused(409, 'not a regular file')
        rng = byte_range(e.size) if e.size else None
        start, end = rng if rng else (0, max(0, e.size - 1))
        if (end - start + 1 if e.size else 0) > DOWNLOAD_MOST:
            raise Refused(413, f'a download here is at most {DOWNLOAD_MOST} bytes (STORAGEFORGE_FILES_DOWNLOAD_MOST)')
        length = min(max(0, end - start + 1) if e.size else 0, DOWNLOAD_MOST)
        size, chunks = library.transport.read(host, path, start, length, actor=g.user['username'])
        audit_read('file.download', host, path, size, start, length)
        name = paths.basename(path)
        ascii_name = re.sub(r'[^A-Za-z0-9._-]', '_', paths.display(name))[:150] or 'file'
        from urllib.parse import quote
        resp = Response(stream_with_context(chunks), status=206 if rng else 200, mimetype='application/octet-stream', direct_passthrough=True)
        resp.headers['Content-Length'] = str(length)
        resp.headers['Accept-Ranges'] = 'bytes'
        if rng:
            resp.headers['Content-Range'] = f'bytes {start}-{end}/{size}'
        resp.headers['Content-Disposition'] = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, safe='')}"
        resp.headers['Content-Security-Policy'] = "sandbox; default-src 'none'"
        return resp

    # ── admins ───────────────────────────────────────────────────────
    @route('/api/audit', 'audit')
    def api_audit():
        limit = min(max(request.args.get('limit', 100, type=int) or 100, 1), 500)
        ok, n, bad = store.verify_audit(conn(), audit_key)
        return jsonify(chain={'ok': ok, 'entries': n, 'first_bad': bad}, entries=store.audit_tail(conn(), limit))

    @route('/api/disagreements', 'audit')
    def api_disagreements():
        host = request.args.get('host') or None
        rows = store.disagreements(conn(), host, min(max(request.args.get('limit', 100, type=int) or 100, 1), 500))
        for r in rows:
            try:
                r['path'] = paths.display(paths.unb64(r['p']))
            except paths.PathError:
                r['path'] = '?'
        return jsonify(disagreements=rows)

    @route('/api/settings', 'settings')
    def api_settings():
        c = conn()
        idx = library.index
        return jsonify(hosts=[{k: v for k, v in h.items()} for h in store.hosts(c)], rules=store.rules(c), role_groups=authn.mapping(c),
                       index={'configured': idx is not None, 'kind': type(idx).__name__ if idx else None,
                              'url': store.get_setting(c, 'index_url')},
                       ca=store.get_setting(c, 'ca_public'))

    return app


def needs_of(app) -> dict:
    return dict(app.extensions.get('sffiles_needs', {}))


def index_from_settings(data: store.Data):
    """The HttpIndex the settings describe (storageforge-files index set), or None."""
    import os
    with data.connect() as c:
        url, pin, cafile = (store.get_setting(c, k) for k in ('index_url', 'index_pin', 'index_cafile'))
    pin = os.environ.get('STORAGEFORGE_FILES_INDEX_PIN') or pin
    if not url or not data.index_token_path.exists():
        return None
    from storageforge_common import keyfiles
    token = keyfiles.read_private(data.index_token_path, 512).decode().strip()
    try:
        return index_mod.HttpIndex(url, token, pin=pin, cafile=cafile)
    except ValueError:
        return None


def dumps(obj) -> str:
    return json.dumps(obj, sort_keys=True)
