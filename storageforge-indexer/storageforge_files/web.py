"""SF Files' page and API. Who is asking is Authelia's answer through the trusted proxy (authn.py).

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
    POST /api/write {host, p, sha256, content, managed_ok}   editors and admins: one file written through the guarded write path
                                        (content base64; sha256 the hash at load, null for a new file; refused on a conflict)
    POST /api/upload?host=&p=&name=[&sha256=]   editors and admins: the request's body, staged here, scanned by the container's own
                                        ClamAV, and copied to host:p/name through the guarded write path only when clean; otherwise
                                        kept in quarantine (fail closed). Not JSON, so it needs the X-SF-Files-Upload header (CSRF).
    GET /api/quarantine                 your quarantined uploads (an admin's: everyone's), with each verdict
    POST /api/quarantine/<id>/dismiss   delete one of yours (an admin: anyone's); releasing one waits for the second factor
    GET /api/audit, /api/disagreements  admins: the audit log, and what verifies found
    GET /api/settings                   admins: the inventory, the rules, the index client's state

**Changes** (phase 2): a POST is refused when the browser says it came from another site (Sec-Fetch-Site, else Origin) and when it is
not JSON, which a page on another site cannot send without the browser asking first (CSRF), as the edge controller and the main
controller do. Every read of a file's bytes and every write is in the audit log (who, host, path, sizes, digests; never content).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from urllib.parse import urlsplit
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
        '/editor/highlight.js': ('editor/highlight.js', 'text/javascript'), '/editor/hex.js': ('editor/hex.js', 'text/javascript'),
        '/editor/editor.js': ('editor/editor.js', 'text/javascript'), '/editor/input.js': ('editor/input.js', 'text/javascript'),
        '/editor/workspace.js': ('editor/workspace.js', 'text/javascript'),
        '/editor/editview.js': ('editor/editview.js', 'text/javascript'), '/editor/find.js': ('editor/find.js', 'text/javascript')}
CHANGING = ('POST', 'PUT', 'PATCH', 'DELETE')
WRITE_MOST = 8 << 20            # bytes a write through the page carries (the editor's files); uploads stream (the upload route)
RAW_BODY = {'api_upload'}        # routes whose body is a file, not JSON: they need UPLOAD_HEADER instead (a header no other site can send
UPLOAD_HEADER = 'X-SF-Files-Upload'   # without the browser asking first)
SIGN_OUT = '/authelia/logout'
MAX_BYTES = viewers.TEXT_MAX
RANGE = re.compile(r'bytes=(\d{0,15})-(\d{0,15})')
DOWNLOAD_MOST = int(__import__('os').environ.get('STORAGEFORGE_FILES_DOWNLOAD_MOST') or 16 << 30)   # 16 GiB; the helper caps it again


def create_app(data: store.Data, library: Library, trusted=None, staging=None, scanner=None) -> Flask:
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
            g.user = authn.identity(request.environ, request.headers, trusted, authn.mapping(conn()))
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
            if not same_site():
                return jsonify(error='this request came from another site'), 403
            if request.endpoint in RAW_BODY:
                if request.headers.get(UPLOAD_HEADER) != '1':
                    return jsonify(error=f'an upload carries the {UPLOAD_HEADER}: 1 header'), 403
            elif not request.is_json:
                return jsonify(error='send JSON (Content-Type: application/json)'), 415
        if not g.user:
            return jsonify(error='sign in required', signin=True), 401
        if not g.user['role']:
            return jsonify(error='your account is in no group that is given a role here'), 403
        if need not in g.user['permissions']:
            return jsonify(error=f'your account ({g.user["role"]}) may not do this'), 403
        return None

    def same_site() -> bool:
        fetch, origin = request.headers.get('Sec-Fetch-Site'), request.headers.get('Origin')
        if fetch:
            return fetch in ('same-origin', 'none')
        if not origin:
            return True
        o, h = urlsplit(origin), urlsplit(f'//{request.host}')
        return o.scheme == 'https' and o.hostname == h.hostname and (o.port or 443) == (h.port or 443)

    @app.before_request
    def body_limit():
        if request.endpoint == 'api_write':
            request.max_content_length = WRITE_MOST * 4 // 3 + 64 * 1024
        elif request.endpoint == 'api_upload' and staging is not None:
            request.max_content_length = staging.file_most

    @app.after_request
    def headers(resp):
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @app.errorhandler(Refused)
    def refused(exc: Refused):
        return jsonify(error=exc.message, **exc.extra), exc.status

    @app.errorhandler(authn.SecondFactorPending)
    def second_factor_pending(exc):
        return jsonify(error=str(exc), second_factor=True), 403

    @app.errorhandler(paths.PathError)
    def bad_path(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(TransportError)
    def transport_error(exc: TransportError):
        status = {'denied': 403, 'symlink': 403, 'notfound': 404, 'notdir': 409, 'notfile': 409, 'bad': 502, 'unreachable': 502,
                  'cancelled': 409, 'nospace': 507, 'busy': 409, 'toolarge': 413, 'short': 400}.get(exc.kind, 502)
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
        extra = {'X-File-SHA256': hashlib.sha256(body).hexdigest()} if offset == 0 and len(body) == size else {}
        return Response(body, mimetype='application/octet-stream',
                        headers={'X-File-Size': str(size), 'Content-Disposition': 'attachment', 'Content-Security-Policy': "sandbox; default-src 'none'",
                                 **extra})

    # ── one file, written (phase 2) ──────────────────────────────────
    def audited(action: str):
        """Every refusal of a change is in the audit log, the ones before the host is reached too (the security review of phase 2, L4):
        what is not audited where it happens (marked .audited) is audited here, with the host and path it was for."""
        import functools

        def wrap(view):
            @functools.wraps(view)
            def inner(*a, **k):
                try:
                    return view(*a, **k)
                except (Refused, authn.SecondFactorPending, paths.PathError) as exc:
                    if not getattr(exc, 'audited', False):
                        status = exc.status if isinstance(exc, Refused) else 403 if isinstance(exc, authn.SecondFactorPending) else 400
                        b = request.get_json(silent=True) if request.is_json else None
                        where = {'host': str((b or {}).get('host') or request.args.get('host') or '')[:253],
                                 'p': str((b or {}).get('p') or request.args.get('p') or '')[:200], 'why': str(exc)[:200]}
                        store.audit(conn(), audit_key, actor(), action, f'refused: {status}', where['host'] or None, where)
                    raise
            return inner
        return wrap

    def refusal(status: int, message: str, **extra) -> Refused:
        """A refusal that is already in the audit log."""
        r = Refused(status, message, **extra)
        r.audited = True
        return r

    def confirm_managed(host: str, path: bytes, confirmed: bool):
        """A change to a file StorageForge manages is drift, so it is confirmed first; and so is one where the controller could not be
        asked (the security review of phase 2, M5: not knowing is not 'no'). Returns True, False or 'unknown' for the audit."""
        managed = library.managed(g.user, host, path)
        if confirmed:
            return 'unknown' if managed is None else managed
        if managed:
            raise Refused(409, 'StorageForge manages this file: a change here is drift, and its next deploy may put the file back. '
                               'Save again to change it anyway.', managed=True)
        if managed is None:
            raise Refused(409, 'the controller could not be asked whether StorageForge manages this file, so it may: a change there would '
                               'be drift. Save again to change it anyway.', managed='unknown')
        return False

    def needs_scan(content: bytes) -> bool:
        """A save is content entering a host from outside (the owner's answers 10 and 12 (c)): anything that is not text is scanned,
        and every save when an admin sets scan_saves to all."""
        if store.get_setting(conn(), 'scan_saves') == 'all':
            return True
        if b'\0' in content:
            return True
        try:
            content.decode('utf-8')
            return False
        except UnicodeDecodeError:
            return True

    def scan_save(host: str, path: bytes, content: bytes):
        """None for a save that needs no scan; the clean verdict otherwise. Refused (422, quarantined) when not clean, and 503 when
        this SF Files has no scanner: a save that must be scanned is never written unscanned."""
        if not needs_scan(content):
            return None
        if staging is None or scanner is None:
            raise Refused(503, 'this content must be virus-scanned before it is saved, and this SF Files has no scanner')
        from . import staging as staging_mod
        import io
        try:
            part = staging.receive(g.user['username'], io.BytesIO(content), len(content))
        except staging_mod.StagingError as exc:
            raise Refused(exc.status, str(exc)) from None
        verdict = scanner.scan(part['path'])
        if verdict.clean:
            staging.drop(part['id'])
            return verdict
        about = {'host': host, 'path': paths.display(path), 'name': paths.display(paths.basename(path)), 'via': 'save'}
        qid = staging.quarantine_part(part, g.user['username'], verdict.wire(), about)
        store.audit(conn(), audit_key, actor(), 'file.write', f'quarantined: {verdict.state}', f'{host}:{about["path"]}',
                    about | {'size': len(content), 'sha256': part['sha256'], 'verdict': verdict.state, 'why': verdict.why, 'quarantine': qid})
        raise refusal(422, f'not saved: {verdict.why}', quarantined=qid, verdict=verdict.wire())

    @route('/api/write', 'edit', ('POST',))
    @audited('file.write')
    def api_write():
        b = request.get_json(silent=True)
        if not isinstance(b, dict):
            raise Refused(400, 'send a JSON object')
        host = b.get('host') if isinstance(b.get('host'), str) and store.HOST_NAME.fullmatch(b.get('host')) else None
        if not host:
            raise Refused(400, 'give host, a host name')
        path = paths.unb64(b.get('p'))
        loaded = b.get('sha256')
        if loaded is not None and (not isinstance(loaded, str) or not re.fullmatch(r'[0-9a-f]{64}', loaded)):
            raise Refused(400, 'sha256: the hash the file had when it was loaded, or null for a new file')
        try:
            content = base64.b64decode(b.get('content') or '', validate=True)
        except (ValueError, TypeError):
            raise Refused(400, 'content is base64') from None
        if len(content) > WRITE_MOST:
            raise Refused(413, f'a save is at most {WRITE_MOST} bytes')
        if b.get('force'):
            authn.require_fresh_second_factor(g.user, 'writing over a file someone else changed', b.get('proof'))
        library.may_write(conn(), g.user, host, path)
        verdict = scan_save(host, path, content)
        managed = confirm_managed(host, path, b.get('managed_ok') is True)
        detail = {'host': host, 'path': paths.display(path), 'size': len(content), 'old_sha256': loaded, 'managed': managed,
                  **({'verdict': verdict.state, 'signatures': verdict.signatures} if verdict else {})}
        try:
            done = library.transport.write(host, path, content, len(content), loaded, actor=g.user['username'])
        except TransportError as exc:
            store.audit(conn(), audit_key, actor(), 'file.write', f'refused: {exc.kind}', f'{host}:{paths.display(path)}', detail)
            if exc.kind == 'conflict':
                # not the hash the file has now: with it, a save over someone else's change would need no second factor
                raise refusal(409, str(exc), conflict=True) from None
            raise
        # The host may have changed the file even if its receipt does not match the submitted bytes.
        library.verifier.forget(host, paths.parent(path))
        digest = hashlib.sha256(content).hexdigest()
        if done.get('size') != len(content) or done.get('sha256') != digest:
            store.audit(conn(), audit_key, actor(), 'file.write', 'mismatch', f'{host}:{paths.display(path)}',
                        detail | {'new_sha256': digest, 'host_sha256': done.get('sha256'), 'host_size': done.get('size')})
            raise refusal(502, f'{host} reports other content than what was submitted: check the file there')
        backup = paths.display(done['backup']) if done['backup'] else None
        store.audit(conn(), audit_key, actor(), 'file.write', 'ok', f'{host}:{paths.display(path)}',
                    detail | {'new_sha256': done['sha256'], 'backup': backup})
        return jsonify(host=host, **paths.wire(path), size=done['size'], sha256=done['sha256'], backup=backup, managed=managed)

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

    # ── uploads: staged, scanned, then written (phase 2, the owner's answers 10 and 11) ──────
    @route('/api/upload', 'edit', ('POST',))
    @audited('file.upload')
    def api_upload():
        from . import staging as staging_mod
        if staging is None or scanner is None:
            raise Refused(503, 'uploads need the staging area and the scanner, which this SF Files has not got')
        host, folder = host_arg(), path_arg()
        try:
            name = paths.unb64_name(request.args.get('name') or '')
        except paths.PathError:
            raise Refused(400, 'name: the new file\'s name, URL-safe base64') from None
        path = paths.join(folder, name)
        loaded = request.args.get('sha256') or None
        if loaded is not None and not re.fullmatch(r'[0-9a-f]{64}', loaded):
            raise Refused(400, 'sha256: the hash of the file it replaces, when it replaces one')
        library.may_write(conn(), g.user, host, path)
        managed = confirm_managed(host, path, request.args.get('managed_ok') == '1')
        about = {'host': host, 'path': paths.display(path), 'name': paths.display(name), 'managed': managed, 'old_sha256': loaded}
        try:
            part = staging.receive(g.user['username'], request.stream, request.content_length)
        except staging_mod.StagingError as exc:
            store.audit(conn(), audit_key, actor(), 'file.upload', f'refused: {exc}', f'{host}:{about["path"]}', about)
            raise refusal(exc.status, str(exc)) from None
        verdict = scanner.scan(part['path'])
        detail = about | {'size': part['size'], 'sha256': part['sha256'], 'verdict': verdict.state, 'why': verdict.why,
                          'signatures': verdict.signatures}
        if not verdict.clean:
            qid = staging.quarantine_part(part, g.user['username'], verdict.wire(), about)
            store.audit(conn(), audit_key, actor(), 'file.upload', f'quarantined: {verdict.state}', f'{host}:{about["path"]}',
                        detail | {'quarantine': qid})
            raise refusal(422, f'not copied to {host}: {verdict.why}' if verdict.state == 'flagged'
                          else f'not copied to {host}: it could not be scanned ({verdict.why})', quarantined=qid, verdict=verdict.wire())
        try:
            with open(part['path'], 'rb') as f:
                done = library.transport.write(host, path, f, part['size'], loaded, actor=g.user['username'])
        except TransportError as exc:
            store.audit(conn(), audit_key, actor(), 'file.upload', f'refused: {exc.kind}', f'{host}:{about["path"]}', detail)
            if exc.kind == 'conflict':
                raise refusal(409, str(exc), conflict=True) from None
            raise
        finally:
            staging.drop(part['id'])
        if done['sha256'] != part['sha256']:
            # what the host wrote is not what was scanned: said, audited, and not called a success
            store.audit(conn(), audit_key, actor(), 'file.upload', 'mismatch', f'{host}:{about["path"]}', detail | {'host_sha256': done['sha256']})
            raise refusal(502, f'{host} reports other content than what was scanned: check the file there')
        backup = paths.display(done['backup']) if done['backup'] else None
        store.audit(conn(), audit_key, actor(), 'file.upload', 'ok', f'{host}:{about["path"]}', detail | {'backup': backup})
        library.verifier.forget(host, folder)
        return jsonify(host=host, **paths.wire(path), size=done['size'], sha256=done['sha256'], backup=backup, verdict=verdict.wire())

    @route('/api/quarantine', 'edit')
    def api_quarantine():
        if staging is None:
            return jsonify(quarantined=[])
        mine = None if 'audit' in g.user['permissions'] else g.user['username']
        return jsonify(quarantined=staging.quarantined(mine))

    @route('/api/quarantine/<qid>/dismiss', 'edit', ('POST',))
    def api_quarantine_dismiss(qid: str):
        if staging is None:
            raise Refused(404, 'nothing is in quarantine')
        meta = next((m for m in staging.quarantined() if m.get('id') == qid), None)
        if not meta or ('audit' not in g.user['permissions'] and meta.get('user') != g.user['username']):
            raise Refused(404, 'no such file in quarantine')
        try:
            removed = staging.remove_quarantined(qid)
        except OSError:
            store.audit(conn(), audit_key, actor(), 'quarantine.dismiss', 'failed', qid, {'owner': meta.get('user')})
            raise Refused(500, 'could not remove the quarantined file') from None
        if removed is None:
            raise Refused(404, 'no such file in quarantine')
        store.audit(conn(), audit_key, actor(), 'quarantine.dismiss', 'ok', qid, {'sha256': meta.get('sha256'), 'owner': meta.get('user')})
        return jsonify(dismissed=qid)

    @route('/api/quarantine/<qid>/release', 'settings', ('POST',))
    def api_quarantine_release(qid: str):
        authn.require_fresh_second_factor(g.user, 'releasing a quarantined file')
        raise Refused(500, 'unreachable')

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

    app.wsgi_app = authn.upstream.ProxyProof(app.wsgi_app, trusted)    # X-SF-Proxy-Auth out of the request before anything sees it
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
