"""The edge controller's Flask app: the nodes' API here, the page and its API in web.py. Nothing here is the main controller's
app or touches its database. It is served over TLS only (tls.py; storageforge-edge serve).

    GET  /api/v1/health    up, this controller's key fingerprint and its TLS certificate's
    GET  /api/v1/tls       the certificate's SHA-256, signed with the controller's hybrid key: what a node pins it by
    POST /api/v1/enrol     a node joins with its token and public keys (controller.Controller.enrol)
    POST /api/v1/bundle    a node fetches its newest bundle, by a signed request
    POST /api/v1/release   the release this controller runs, signed for the node that asks by a signed request (its updater's ceiling)
    POST /api/v1/report    a node says how applying a bundle went, by a signed request
    POST /api/v1/logs      a node sends a batch of its log lines and its status, by a signed request (logship.py)
    POST /api/v1/acme-dns  an exit's DNS-01 proof for a certificate it gets over DNS-01, by a signed request (edgedns.acme_txt)
    POST /api/v1/worker-state    a home exit's snapshot of a resource's Durable Objects, one part, by a signed request (edgeworkers.py)
    POST /api/v1/worker-restore  a new home exit fetches that snapshot, one part, by a signed request
    /api/v1/servers/...    the PowerDNS-compatible API, with a scoped key, from private networks only (pdnsapi.py)
    POST /api/v1/admin/adopt   a main controller redeems a one-time admin token and has its key pinned (admin.py)
    POST /api/v1/admin     a main controller's signed request: status, a backup, or a plan of the few kinds a deploy needs (admin.py)

The nodes' own listener (create_app(..., nodes_only=True), `serve --nodes-listen`) has the first seven and the two worker routes, and
nothing else: it is what the controller's link forwards to from the controller's edge network address (link.py), so it is where every
node calls once it has enrolled, and where they enrol over the edge network (tokens.py, sfe2). A pull that comes to the controller's own address instead is
noted (the node-public-url alert), and once a node has called over the edge network, the controller's own address refuses it.

A node proves itself by its signature on every request; no cookie is read for these routes, and the proxy in front strips the
identity headers from them (a request that carries any from elsewhere is refused, as on every route: web.py).
"""
from __future__ import annotations

from flask import Flask, jsonify, request
from flask_limiter import Limiter
from werkzeug.exceptions import HTTPException

from storageforge_index import __version__

from . import access, admin, bundles, edgedns, pdnsapi, store, tls, web
from .controller import Controller, Refused

MAX_BODY = 1024 * 1024


def create_app(controller: Controller, trusted: access.Trusted | None = None, nodes_only: bool = False) -> Flask:
    """The app. nodes_only: the nodes' own listener, which the controller's link forwards to from its edge network address: the
    nodes' routes and nothing else (no page, no people's API, no main controller's admin API)."""
    app = Flask('storageforge_edge', static_folder=None)
    via = 'tunnel' if nodes_only else 'url'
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
            return jsonify(bundle=controller.fetch_bundle(conn, body(), via=via))

    @node_route('/api/v1/release', ('POST',))
    def release():
        # the release this controller runs, signed for the node that asks: its updater takes nothing newer (Controller.release_statement)
        with controller.connect() as conn:
            return jsonify(controller.release_statement(conn, body(), via=via))

    @node_route('/api/v1/report', ('POST',))
    def report():
        with controller.connect() as conn:
            controller.take_report(conn, body(), via=via)
        return jsonify(ok=True)

    @node_route('/api/v1/logs', ('POST',))
    def logs():
        with controller.connect() as conn:
            return jsonify(controller.take_logs(conn, body(), via=via))

    @node_route('/api/v1/acme-dns', ('POST',))
    def acme_dns():
        with controller.connect() as conn:
            req, node = controller.check_request(conn, body(), 'acme-dns', via=via)
            a = req['acme-dns']
            if node['kind'] != 'exit' or not isinstance(a, dict) or set(a) != {'op', 'name', 'value'}:
                raise Refused(400, 'an ACME proof is from an exit, with exactly op, name and value')
            try:
                return jsonify(edgedns.acme_txt(controller, conn, node['name'], a['op'], a['name'], a['value']))
            except edgedns.DnsError as exc:
                raise Refused(exc.status, str(exc)) from None

    @node_route('/api/v1/worker-state', ('POST',))
    def worker_state():
        from . import edgeworkers
        with controller.connect() as conn:
            req, node = controller.check_request(conn, body(), 'worker-state', via=via)
            if node['kind'] != 'exit':
                raise Refused(403, 'a snapshot of Durable Objects comes from an exit')
            try:
                with store.tx(conn):
                    return jsonify(edgeworkers.take_state(controller, conn, node['name'], req['worker-state']))
            except edgeworkers.WorkerPlanError as exc:
                raise Refused(exc.status, str(exc)) from None

    @node_route('/api/v1/worker-restore', ('POST',))
    def worker_restore():
        from . import edgeworkers
        with controller.connect() as conn:
            req, node = controller.check_request(conn, body(), 'worker-restore', via=via)
            if node['kind'] != 'exit':
                raise Refused(403, 'a restore is for an exit')
            try:
                return jsonify(edgeworkers.give_state(conn, node['name'], req['worker-restore']))
            except edgeworkers.WorkerPlanError as exc:
                raise Refused(exc.status, str(exc)) from None

    pdnsapi.install(app, controller, limiter, trusted)

    if nodes_only:
        @app.before_request
        def nodes_routes_only():
            # what is not a node's route is not here at all: not the page, not the people's API, not the admin API
            if request.endpoint not in needs:
                return jsonify(error='not found'), 404
        return app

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
