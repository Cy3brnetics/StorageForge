"""Web routes: the feature switches (features.py). Reading them takes settings.manage, as the Features section of Admin is theirs; anyone
signed in learns which are off from /api/me, which the pages need to hide them. Changing them takes settings.manage and a fresh second
factor at the sign-in service (password_confirmed, the re-confirmation), as switching network scanning or traffic recording does, and goes
in the audit log, refused or not."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import features

PATH = '/api/settings/features'


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    @web.get(PATH)
    @login_required
    def api_features():
        return jsonify(features.state(conn()))

    @web.put(PATH)
    @login_required
    @password_confirmed
    def api_features_save():
        body = json_body()
        wanted = body.get('off')
        try:
            if not isinstance(wanted, list):
                raise ValueError('off is a list of feature names')
            got = features.save(conn(), wanted, actor())
        except ValueError as exc:
            core.audit(conn(), actor(), 'settings.features', 'denied', None, {'off': wanted if isinstance(wanted, list) else None, 'why': str(exc)})
            return jsonify(error=str(exc)), 409
        core.audit(conn(), actor(), 'settings.features', 'ok', None,
                   {'off': got['off'], 'turned_off': got['turned_off'], 'turned_on': got['turned_on']})
        return jsonify(got)
