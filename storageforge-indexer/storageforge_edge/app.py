"""The edge controller's Flask app: the nodes' API here, the page and its API in web.py. Nothing here is the main controller's
app or touches its database. It is served over TLS only (tls.py; storageforge-edge serve).

    GET  /api/v1/health    up, this controller's key fingerprint and its TLS certificate's
    GET  /api/v1/tls       the certificate's SHA-256, signed with the controller's hybrid key: what a node pins it by
    POST /api/v1/enrol     a node joins with its token and public keys (controller.Controller.enrol)
    POST /api/v1/bundle    a node fetches its newest bundle, by a signed request
    POST /api/v1/report    a node says how applying a bundle went, by a signed request
    POST /api/v1/logs      a node sends a batch of its log lines and its status, by a signed request (logship.py)
    POST /api/v1/admin/adopt   a main controller redeems a one-time admin token and has its key pinned (admin.py)
    POST /api/v1/admin     a main controller's signed request: status, a backup, or a plan of the few kinds a deploy needs (admin.py)

A node proves itself by its signature on every request; no cookie is read for these routes, and the proxy in front strips the
identity headers from them (a request that carries any from elsewhere is refused, as on every route: web.py).
"""
from __future__ import annotations

from flask import Flask, jsonify, request
from flask_limiter import Limiter
from werkzeug.exceptions import HTTPException

from storageforge_index import __version__

from . import access, admin, bundles, tls, web
from .controller import Controller, Refused

MAX_BODY = 1024 * 1024


def create_app(controller: Controller, trusted: access.Trusted | None = None) -> Flask:
    app = Flask('storageforge_edge', static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=MAX_BODY)
    trusted = trusted or access.Trusted()
    limiter = Limiter(lambda: access.client_address(request.remote_addr, request.headers, trusted), app=app, storage_uri='memory://',
                      headers_enabled=True)
    needs = app.extensions.setdefault('sfedge_needs', {})
    try:
        cert_fp = controller.tls_fingerprint
        tls_answer = tls.statement(controller.key, cert_fp)
    except (OSError, tls.TlsError):
        cert_fp, tls_answer = None, None

    def body():
        data = request.get_json(silent=True)
        if data is None:
            raise Refused(400, 'send JSON')
        return data

    @app.errorhandler(Refused)
    def refused(exc: Refused):
        return jsonify(error=exc.message, **getattr(exc, 'extra', {})), exc.status

    @app.errorhandler(admin.AdminError)
    def admin_refused(exc: admin.AdminError):
        return jsonify(error=exc.message), exc.status

    @app.errorhandler(bundles.BundleError)
    def bad_bundle(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(413)
    def too_big(_exc):
        return jsonify(error=f'a request is at most {MAX_BODY} bytes'), 413

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return jsonify(error=exc.description), exc.code

    def node_route(rule, methods=('GET',)):
        def wrap(view):
            needs[view.__name__] = 'node'
            return app.route(rule, methods=list(methods), endpoint=view.__name__)(limiter.exempt(view))
        return wrap

    @node_route('/api/v1/health')
    def health():
        return jsonify(ok=True, service='storageforge-edge', version=__version__, fingerprint=controller.fingerprint, tls_sha256=cert_fp)

    @node_route('/api/v1/tls')
    def tls_statement():
        if not tls_answer:
            raise Refused(503, 'this controller has no TLS certificate: run storageforge-edge init')
        return jsonify(tls_answer)

    @node_route('/api/v1/enrol', ('POST',))
    def enrol():
        with controller.connect() as conn:
            return jsonify(controller.enrol(conn, body()))

    @node_route('/api/v1/bundle', ('POST',))
    def bundle():
        with controller.connect() as conn:
            return jsonify(bundle=controller.fetch_bundle(conn, body()))

    @node_route('/api/v1/report', ('POST',))
    def report():
        with controller.connect() as conn:
            controller.take_report(conn, body())
        return jsonify(ok=True)

    @node_route('/api/v1/logs', ('POST',))
    def logs():
        with controller.connect() as conn:
            return jsonify(controller.take_logs(conn, body()))

    @node_route('/api/v1/admin/adopt', ('POST',))
    def admin_adopt():
        with controller.connect() as conn:
            return jsonify(admin.adopt(controller, conn, body()))

    @node_route('/api/v1/admin', ('POST',))
    def admin_request():
        with controller.connect() as conn:
            return jsonify(admin.handle(controller, conn, body()))

    web.install(app, controller, limiter, trusted)
    return app
