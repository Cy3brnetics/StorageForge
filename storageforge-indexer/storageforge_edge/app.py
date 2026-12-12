"""The edge controller's API, a Flask app of its own. Nothing here is the main controller's app or touches its database.

    GET  /api/v1/health    up, and this controller's key fingerprint
    POST /api/v1/enrol     a node joins with its token and public keys (controller.Controller.enrol)
    POST /api/v1/bundle    a node fetches its newest bundle, by a signed request
    POST /api/v1/report    a node says how applying a bundle went, by a signed request
    GET  /                 a placeholder until the Edge page comes

There are no sessions or cookies yet: a node proves itself by its signature, and a person uses the CLI on the controller's host.
"""
from __future__ import annotations

from flask import Flask, jsonify, request

from storageforge_index import __version__

from . import bundles
from .controller import Controller, Refused

MAX_BODY = 1024 * 1024
PLACEHOLDER = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>SF Edge</title></head>
<body><h1>SF Edge</h1><p>The edge controller is running. Its web page comes in a later release; until then use
<code>storageforge-edge</code> on this host.</p></body></html>"""


def create_app(controller: Controller) -> Flask:
    app = Flask('storageforge_edge')
    app.config['MAX_CONTENT_LENGTH'] = MAX_BODY

    def body():
        data = request.get_json(silent=True)
        if data is None:
            raise Refused(400, 'send JSON')
        return data

    @app.errorhandler(Refused)
    def refused(exc: Refused):
        return jsonify(error=exc.message), exc.status

    @app.errorhandler(bundles.BundleError)
    def bad_bundle(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(413)
    def too_big(_exc):
        return jsonify(error=f'a request is at most {MAX_BODY} bytes'), 413

    @app.after_request
    def headers(resp):
        resp.headers['Cache-Control'] = 'no-store'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['Content-Security-Policy'] = "default-src 'none'"
        return resp

    @app.get('/')
    def index():
        return PLACEHOLDER, 200, {'Content-Type': 'text/html; charset=utf-8'}

    @app.get('/api/v1/health')
    def health():
        return jsonify(ok=True, service='storageforge-edge', version=__version__, fingerprint=controller.fingerprint)

    @app.post('/api/v1/enrol')
    def enrol():
        with controller.connect() as conn:
            return jsonify(controller.enrol(conn, body()))

    @app.post('/api/v1/bundle')
    def bundle():
        with controller.connect() as conn:
            return jsonify(bundle=controller.fetch_bundle(conn, body()))

    @app.post('/api/v1/report')
    def report():
        with controller.connect() as conn:
            controller.take_report(conn, body())
        return jsonify(ok=True)

    return app
