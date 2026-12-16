"""Web routes: the edge (SF Edge phase 7), under Infrastructure. Reading what the edge controller last reported and the wizard's
candidates take hosts.view; saving the wizard's plan takes plans.edit and runs nothing; adopting an edge controller or accepting its
new certificate take security.manage and a fresh password; reading its status again now takes scans.run. Each write is audited.
The Finish setup checklist (edgesetup.py) reads what this controller knows with hosts.view, as the rest of the Edge tab does; marking
one of its items done takes plans.edit, and checking the first resource now scans.run. Checking the answers without saving them
(check) takes hosts.view: it reads the index and changes nothing.

The first admin's password comes in once, in the answers (controller.first_admin.password), and goes to the vault only: no saved
answer, plan, audit row or error message holds it.

No answer names a product: the edge controller is "the edge controller". An adoption's one-time token comes in once and goes to the
edge controller only; no answer, audit row or error message holds it."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import edgeconnection, edgedeploy, edgesetup


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    def failed(exc):
        return jsonify(error=str(exc)), getattr(exc, 'status', 400) if isinstance(exc, edgeconnection.EdgeConnError) else 400

    @web.get('/api/edge')
    @login_required
    def api_edge():
        c = conn()
        return jsonify(**edgeconnection.view(c), state=edgedeploy.current(c))

    @web.get('/api/edge/candidates')
    @login_required
    def api_edge_candidates():
        return jsonify(edgedeploy.candidates(conn()))

    @web.post('/api/edge/plan')
    @login_required
    def api_edge_plan():
        """{answers} or {remove: true}: the plan(s) saved, nothing run. The key this controller signs its requests with is made first."""
        body = json_body()
        c = conn()
        try:
            if not body.get('remove'):
                edgeconnection.ensure_key(db, c)
            made = edgedeploy.stage(c, body.get('answers') or {}, actor(), remove=bool(body.get('remove')), db=db)
        except (edgedeploy.DeployError, edgeconnection.EdgeConnError) as exc:
            return failed(exc)
        core.audit(c, actor(), 'edge.plan', 'ok', str(made['plan_id']), {k: made[k] for k in ('stage', 'tasks', 'followup_id', 'plans')})
        return jsonify(made)

    @web.post('/api/edge/check')
    @login_required
    def api_edge_check():
        """{answers}: whether Save the plan would take them, and how this controller would reach the edge controller. Saves nothing."""
        try:
            a = edgedeploy.check(conn(), json_body().get('answers') or {})
        except (edgedeploy.DeployError, edgeconnection.EdgeConnError) as exc:
            return jsonify(ok=False, error=str(exc))
        ctl = a['controller']
        return jsonify(ok=True, error=None, controller={k: ctl.get(k) for k in ('host', 'bind', 'admin', 'admin_url', 'admin_via', 'main_host', 'guard',
                                                                                  'adopted', 'first_admin')},
                       exits=[{k: e.get(k) for k in ('host', 'name', 'address', 'pve', 'public', 'guest')} for e in a['exits'] if 'new' not in e])

    @web.get('/api/edge/setup-status')
    @login_required
    def api_edge_setup_status():
        """The Finish setup checklist, from what this controller knows now: cheap enough to ask every few seconds."""
        return jsonify(edgesetup.status(conn()))

    @web.post('/api/edge/setup-status/mark')
    @login_required
    def api_edge_setup_mark():
        """{item, done}: an item this controller cannot see (the registrar, DNS kept by hand, the page, the resource) marked done or not."""
        body = json_body()
        c = conn()
        try:
            got = edgesetup.mark(c, str(body.get('item') or ''), bool(body.get('done', True)), actor())
        except edgedeploy.DeployError as exc:
            return failed(exc)
        core.audit(c, actor(), 'edge.setup-mark', 'ok', str(body.get('item')), {'done': bool(body.get('done', True))})
        return jsonify(got)

    @web.post('/api/edge/setup-status/check')
    @login_required
    def api_edge_setup_check():
        """Ask the first resource once from this controller (one HTTPS request to its domain), and keep the answer."""
        c = conn()
        try:
            got = edgesetup.check_resource(c, actor())
        except edgedeploy.DeployError as exc:
            return failed(exc)
        core.audit(c, actor(), 'edge.setup-check', 'ok', None, {})
        return jsonify(got)

    @web.post('/api/edge/adopt')
    @login_required
    @password_confirmed
    def api_edge_adopt():
        """{url, token, tls_sha256}: adopt an edge controller installed without this one."""
        body = json_body()
        c = conn()
        try:
            row = edgeconnection.adopt(db, c, body.get('url'), body.get('token') or '', body.get('tls_sha256') or '', actor())
        except edgeconnection.EdgeConnError as exc:
            core.audit(c, actor(), 'edge.adopt', 'failed', str(body.get('url') or '')[:200], {'error': str(exc)[:300]})
            return failed(exc)
        core.audit(c, actor(), 'edge.adopt', 'ok', row['url'], {'controller': row['controller'], 'tls_sha256': row['tls_sha256']})
        return jsonify(connection=edgeconnection.public_row(row))

    @web.post('/api/edge/offered')
    @login_required
    def api_edge_offered():
        """{url}: the SHA-256 of the certificate an address presents now, to compare with the edge controller's own. Sends nothing else."""
        try:
            return jsonify(tls_sha256=edgeconnection.offered(edgeconnection.check_url(json_body().get('url'))))
        except edgeconnection.EdgeConnError as exc:
            return failed(exc)

    @web.post('/api/edge/certificate')
    @login_required
    @password_confirmed
    def api_edge_certificate():
        """{tls_sha256}: accept the edge controller's new certificate, after comparing it with `tls show` there."""
        c = conn()
        try:
            row = edgeconnection.accept_certificate(c, json_body().get('tls_sha256') or '', actor())
        except edgeconnection.EdgeConnError as exc:
            return failed(exc)
        core.audit(c, actor(), 'edge.certificate', 'ok', row['url'], {'tls_sha256': row['tls_sha256']})
        return jsonify(connection=edgeconnection.public_row(row))

    @web.post('/api/edge/refresh')
    @login_required
    def api_edge_refresh():
        """Read the edge controller's status now (one signed request), and match its nodes to the index's hosts."""
        c = conn()
        try:
            edgeconnection.refresh(db, c)
            edgeconnection.match_hosts(c, actor())
        except edgeconnection.EdgeConnError as exc:
            core.audit(c, actor(), 'edge.refresh', 'failed', None, {'error': str(exc)[:300]})
            return failed(exc)
        core.audit(c, actor(), 'edge.refresh', 'ok', None, {})
        return jsonify(**edgeconnection.view(c), state=edgedeploy.current(c))
