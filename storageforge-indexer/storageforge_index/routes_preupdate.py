"""Web routes for a host's pre-update snapshots (preupdate.py, issue #22). Reading takes hosts.view and connects to nothing: the plan,
the Health line and the records come from the last scan. Saving the policy takes plans.edit; it changes nothing on the host until a
deploy of kind preupdate (dry run, then apply, through /api/deploy/start) puts it there. Marking a restore as tested takes
deploy.destructive, with a fresh second factor, and is audited: it is what tells everyone the way back works."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import preupdate


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    def answer(fn):
        try:
            return fn()
        except LookupError as exc:
            return jsonify(error=str(exc)), 404
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @web.get('/api/hosts/<name>/preupdate')
    @login_required
    def api_host_preupdate(name):
        return answer(lambda: jsonify(preupdate.host_report(conn(), name)))

    @web.put('/api/hosts/<name>/preupdate')
    @login_required
    def api_host_preupdate_policy(name):
        def go():
            c = conn()
            host = preupdate.host_report(c, name)['host']        # a host that was scanned, by its own name
            pol = preupdate.save_policy(c, host, json_body(), actor())
            core.audit(c, actor(), 'preupdate.policy', 'ok', host, {k: pol[k] for k in ('enabled', 'backend', 'keep_last', 'max_age_days', 'min_free_pct', 'block', 'hooks', 'deadline_min', 'replace_hooks')})
            return jsonify(preupdate.host_report(c, host))
        return answer(go)

    @web.get('/api/hosts/<name>/preupdate/<sid>/restore')
    @login_required
    def api_host_preupdate_restore(name, sid):
        return answer(lambda: jsonify(preupdate.restore_steps(conn(), preupdate.host_report(conn(), name)['host'], sid)))

    @web.post('/api/hosts/<name>/preupdate/<sid>/tested')
    @login_required
    @password_confirmed
    def api_host_preupdate_tested(name, sid):
        def go():
            c = conn()
            host = preupdate.host_report(c, name)['host']
            rec = preupdate.mark_tested(c, host, sid, str(json_body().get('note') or ''), actor())
            core.audit(c, actor(), 'preupdate.restore_tested', 'ok', host, {'snapshot': rec['id'], 'note': rec['restore_note']})
            return jsonify(rec)
        return answer(go)
