"""Web routes: the operator's own name, logo and favicon (branding.py). Reading them takes nothing, because the sign-in page shows them; it
gives the name and two image URLs and nothing else. Changing them takes settings.manage and goes in the audit log. None of it touches a
host, so none asks for the password again. Also the open-source licences the About dialog shows, to anyone signed in."""
from __future__ import annotations

from flask import Response, abort, jsonify, request
from flask_login import login_required

from . import authelia, branding, errlog, identity

SAVE = '/api/settings/branding'


def register(web, ctx):
    core, conn, actor, json_body = ctx.core, ctx.conn, ctx.actor, ctx.json_body

    @web.before_request
    def branding_body_limit():
        if request.method == 'PUT' and request.path == SAVE:       # two images in base64: more than the 4 KiB every other body gets
            request.max_content_length = branding.MAX_BODY

    @web.get('/api/branding')
    def api_branding():
        return jsonify(branding.public(conn()))

    @web.get('/branding/<any("logo", "favicon"):kind>')
    def branding_asset(kind):
        got = branding.asset(conn(), kind)
        if not got:
            abort(404, description=f'no {kind} is set')
        data, ctype = got
        resp = Response(data, mimetype=ctype)
        resp.headers.update(branding.ASSET_HEADERS)
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    @web.put(SAVE)
    @login_required
    def api_branding_save():
        body = json_body()
        try:
            got = branding.save(conn(), body, actor())
        except ValueError as exc:
            core.audit(conn(), actor(), 'settings.branding', 'denied', None, {'why': str(exc)})
            return jsonify(error=str(exc)), 400
        portal(conn())
        core.audit(conn(), actor(), 'settings.branding', 'ok', None,
                   {'name': got['name'], 'logo': bool(got['logo']), 'favicon': bool(got['favicon']), 'changed': sorted(body)})
        return jsonify(got)

    def portal(c):
        """The sign-in service's portal shows the same logo and icon, and its authenticator apps the same name (white label): written into
        its folder when init has made one. The logo shows at once; the name from the service's next start."""
        where = authelia.folder()
        if not authelia.site(where):
            return
        try:
            authelia.write_assets(where, c)
            authelia.rewrite(where, identity.mapping(c), branding.name(c) or '')
        except (OSError, ValueError) as exc:
            errlog.say(f'branding: the sign-in portal kept its old logo and name: {exc}')

    @web.get('/api/licences')
    @login_required
    def api_licences():
        return jsonify(branding.licences())
