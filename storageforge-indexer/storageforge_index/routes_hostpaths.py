"""Web routes for a host's paths (hostpaths.py): the addresses it is reached at, in the order they are tried. Reading takes hosts.view
and connects to nothing. Adding, removing, reordering and testing a path take access.manage, as confirming a host key does, each with
a fresh second factor, and each is in the audit log (a test by hostpaths.test itself, with the key that logged in)."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import hostpaths


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    def answer(fn):
        try:
            return fn()
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @web.get('/api/hosts/<name>/paths')
    @login_required
    def api_host_paths(name):
        return answer(lambda: jsonify(hostpaths.listing(conn(), core.canonical(conn(), name))))

    @web.post('/api/hosts/<name>/paths')
    @login_required
    @password_confirmed
    def api_host_path_add(name):
        def go():
            body = json_body()
            res = hostpaths.add(conn(), core.canonical(conn(), name), body.get('address'), body.get('port'), actor())
            core.audit(conn(), actor(), 'host.path.add', 'ok', res['host'], {'address': res['address'], 'port': res['port'], 'kind': res['kind']})
            return jsonify(res)
        return answer(go)

    @web.delete('/api/hosts/<name>/paths/<int:path_id>')
    @login_required
    @password_confirmed
    def api_host_path_remove(name, path_id):
        def go():
            res = hostpaths.remove(conn(), core.canonical(conn(), name), path_id)
            core.audit(conn(), actor(), 'host.path.remove', 'ok', res['host'], {'address': res['address'], 'port': res['port']})
            return jsonify(res)
        return answer(go)

    @web.put('/api/hosts/<name>/paths/order')
    @login_required
    @password_confirmed
    def api_host_path_order(name):
        def go():
            order = json_body().get('order')
            if not isinstance(order, list):
                raise ValueError('order is a list of path ids, first first')
            res = hostpaths.reorder(conn(), core.canonical(conn(), name), order)
            core.audit(conn(), actor(), 'host.path.order', 'ok', res['host'], {'order': res['order']})
            return jsonify(res)
        return answer(go)

    @web.post('/api/hosts/<name>/paths/<int:path_id>/test')
    @login_required
    @password_confirmed
    def api_host_path_test(name, path_id):
        def go():
            res = hostpaths.test(core.db, conn(), core.canonical(conn(), name), path_id, actor())
            return jsonify(res), 200 if res['ok'] else 409
        return answer(go)
