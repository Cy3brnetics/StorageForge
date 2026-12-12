"""Web routes for the Datacenter page (datacenter.py): the estate at a glance, and where each machine stands. Reading takes hosts.view.
Setting or clearing a machine's location and note takes map.edit, as the map's annotations do, and each is in the audit log."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import datacenter


def register(web, ctx):
    core, conn, actor, json_body = ctx.core, ctx.conn, ctx.actor, ctx.json_body

    @web.get('/api/datacenter')
    @login_required
    def api_datacenter():
        return jsonify(datacenter.overview(conn()))

    @web.get('/api/datacenter/locations')
    @login_required
    def api_datacenter_locations():
        return jsonify(locations=datacenter.locations(conn()))

    @web.put('/api/datacenter/locations/<name>')
    @login_required
    def api_datacenter_location_save(name):
        host = core.canonical(conn(), name)
        try:
            got = datacenter.save_location(conn(), host, json_body(), actor())
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        loc = got['location'] or {}
        core.audit(conn(), actor(), 'datacenter.location', 'ok', host,
                   {'site': loc.get('site', ''), 'room': loc.get('room', ''), 'rack': loc.get('rack', ''), 'rack_u': loc.get('rack_u'),
                    'note_chars': len(loc.get('note') or ''), 'cleared': got['location'] is None})
        return jsonify(got)

    @web.delete('/api/datacenter/locations/<name>')
    @login_required
    def api_datacenter_location_clear(name):
        host = core.canonical(conn(), name)
        if not datacenter.clear_location(conn(), host):
            return jsonify(error=f'{host} has no location'), 404
        core.audit(conn(), actor(), 'datacenter.location.clear', 'ok', host, {})
        return jsonify(host=host, location=None)
