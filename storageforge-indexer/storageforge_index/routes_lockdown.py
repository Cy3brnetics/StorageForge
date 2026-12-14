"""Web routes for the lockdown (lockdown.py): administration only over the storage network, observe first. Reading it, and a host's
preflight (which tries the admin ports over the storage network and changes nothing), take security.view. Every change takes
security.manage, the password and a fresh second factor again (ctx.step_up), and is in the audit log: a host's ports, exemptions,
break-glass record and lifeline, a typed acknowledgement, a reviewed fix, and the plans: observe, enforce (canary first) and off,
one host, a few, or every locked host in reverse canary order ("unlock all"). A plan is saved for Changes, where it is reviewed and
deployed; nothing here reaches a host. The controller's own UI (stage D) is the link's, not a plan's: ui-start writes the window for
the link, ui-confirm keeps it, only from an operator device's address over the private network as the server saw it (never a header a
client set) and as the link's own table saw it, and ui-off takes it away.

What another page guards keeps its own permission here too: a plan (and a move step pointed at the storage network) takes plans.edit,
an API connection pointed at another address keys.manage. The preflight's probes of the ports are each made at most once a minute
(steps_lockdown._cached_probe), whoever asks. A body out of shape is a 400, a host that was never scanned a 404."""
from __future__ import annotations

from flask import current_app, jsonify, request
from flask_login import current_user, login_required

from . import lockdown


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed, step_up = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.step_up

    def refused(exc: Exception):
        if isinstance(exc, LookupError):
            return jsonify(error=str(exc)), 404
        return jsonify(error=str(exc), refusals=getattr(exc, 'refusals', [])), 400

    def lacks(perm: str):
        return None if perm in current_user.permissions else (jsonify(error=f'this takes {perm} too'), 403)

    def shaped(body: dict, **kinds):
        """A 400 for the first field that is there and not of its kind, else None."""
        for k, kind in kinds.items():
            if body.get(k) is not None and not isinstance(body[k], kind):
                return jsonify(error=f'{k} is not a {getattr(kind, "__name__", "value")}'), 400
        return None

    @web.get('/api/lockdown')
    @login_required
    def api_lockdown():
        """{hosts, settings, controller_machine, enforce}: each member's lockdown, what its reading shows and who it would cut."""
        return jsonify(lockdown.state(conn()))

    @web.get('/api/lockdown/<host>/preflight')
    @login_required
    def api_lockdown_preflight(host):
        """{ok, checks, refusals, warnings, ports, address, dependents}: every precondition of observe (?mode=enforce: of enforce),
        and what depends on the ports."""
        from .steps_lockdown import _cached_probe
        mode = 'enforce' if request.args.get('mode') == 'enforce' else 'observe'
        try:
            return jsonify(lockdown.preflight(conn(), host, probe=_cached_probe, mode=mode))
        except LookupError as exc:
            return refused(exc)

    @web.post('/api/lockdown/<host>')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_host(host):
        """{ports?, exempt?, breakglass?, lifeline?}: the operator's part of a host's lockdown, kept for its next plan."""
        body = json_body()
        if (bad := shaped(body, ports=(list, str), exempt=list, breakglass=list)):
            return bad
        try:
            row = lockdown.set_host(conn(), host, actor(), ports=body.get('ports'), exempt=body.get('exempt'), breakglass=body.get('breakglass'),
                                    lifeline=body['lifeline'] if isinstance(body.get('lifeline'), bool) else None)
        except (lockdown.LockdownError, LookupError) as exc:
            return refused(exc)
        core.audit(conn(), actor(), 'lockdown.host', 'ok', row['host'], {'ports': row['ports'], 'exempt': row['exempt'], 'breakglass': row['breakglass'],
                                                                         'lifeline': row['lifeline']})
        return jsonify(row)

    @web.post('/api/lockdown/<host>/ack')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_ack(host):
        """{what: single_path | skip_observe, typed}: a typed acknowledgement, exactly as asked for."""
        body = json_body()
        what = str(body.get('what') or '')
        try:
            row = lockdown.acknowledge(conn(), host, what, body.get('typed'), actor())
        except LookupError as exc:
            return refused(exc)
        except lockdown.LockdownError as exc:
            core.audit(conn(), actor(), 'lockdown.ack', 'denied', str(host), {'what': what, 'why': str(exc)})
            return refused(exc)
        core.audit(conn(), actor(), 'lockdown.ack', 'ok', row['host'], {'what': what, 'typed': row['acks'][what]['typed']})
        return jsonify(row)

    @web.post('/api/lockdown/<host>/fix')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_fix(host):
        """{fix}: one fix dependents() proposed, after review: an exemption, a move step or an API connection pointed at the storage network."""
        fix = json_body().get('fix') or {}
        if not isinstance(fix, dict):
            return jsonify(error='fix is one of the fixes the preflight proposed'), 400
        if (no := lacks({'moves': 'plans.edit', 'apiconn': 'keys.manage'}.get(fix.get('type')) or 'security.manage')):
            core.audit(conn(), actor(), 'lockdown.fix', 'denied', str(host), {'fix': fix, 'why': 'permission'})
            return no
        try:
            got = lockdown.apply_fix(conn(), host, fix, actor())
        except LookupError as exc:
            return refused(exc)
        except (lockdown.LockdownError, ValueError) as exc:
            core.audit(conn(), actor(), 'lockdown.fix', 'denied', str(host), {'fix': fix, 'why': str(exc)})
            return refused(exc)
        core.audit(conn(), actor(), 'lockdown.fix', 'ok', str(host), {'fix': fix})
        return jsonify(got)

    @web.post('/api/lockdown/plan')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_plan():
        """{hosts, mode: observe | enforce | absent | off, rollback, include_controller?, over?}: a plan for Changes, refused with each failing
        precondition. off takes the lockdown off over the private network, in reverse canary order; hosts ['*'] is every host with one.
        over 'lan': for a locked host the private network does not reach, over its LAN address when SSH answers there now (after
        lock-off at its console, or with its lifeline open); audited as such."""
        if (no := lacks('plans.edit')):
            return no
        body = json_body()
        if (bad := shaped(body, hosts=list)):
            return bad
        mode = str(body.get('mode') or 'observe')
        hosts = [str(h) for h in body.get('hosts') or []][:64]
        try:
            if mode in ('off', 'absent'):
                made = lockdown.off_plan(conn(), '*' if hosts == ['*'] else hosts, body.get('rollback'), actor=actor(), lan=body.get('over') == 'lan')
            else:
                made = lockdown.plan(conn(), hosts, mode, body.get('rollback'), actor=actor(), include_controller=body.get('include_controller') is True)
        except LookupError as exc:
            return refused(exc)
        except lockdown.LockdownError as exc:
            core.audit(conn(), actor(), 'lockdown.plan', 'denied', mode, {'hosts': hosts, 'over': body.get('over'), 'refusals': exc.refusals[:50]})
            return refused(exc)
        core.audit(conn(), actor(), 'lockdown.plan', 'ok', str(made['plan_id']), {'mode': mode, 'hosts': made['hosts'], 'over': body.get('over'),
                                                                             'over_lan': made.get('over_lan', [])})
        return jsonify(made)

    @web.post('/api/lockdown/settings')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_settings():
        """{controller_machine}: the scanned host the controller runs on, when it is no member through its own link."""
        want = json_body().get('controller_machine')
        if want is not None and not isinstance(want, str):
            return jsonify(error='controller_machine is a host name, or null'), 400
        try:
            got = lockdown.set_controller_machine(conn(), want or None, actor())
        except lockdown.LockdownError as exc:
            return refused(exc)
        core.audit(conn(), actor(), 'lockdown.settings', 'ok', str(got['controller_machine'] or ''), {})
        return jsonify(got)

    # ── the controller's own UI (stage D) ──
    @web.post('/api/lockdown/ui-start')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_ui_start():
        """{minutes?, breakglass?: [address]}: the UI lock's window. The link loads the table at once and takes it away at the deadline
        unless ui-confirm comes from an operator device over the private network first. Refused unless it is offered (ui.refusals)."""
        body = json_body()
        if (bad := shaped(body, breakglass=(list, str))):
            return bad
        try:
            got = lockdown.ui_start(conn(), actor(), body.get('minutes'), body.get('breakglass'))
        except lockdown.LockdownError as exc:
            core.audit(conn(), actor(), 'lockdown.ui', 'denied', 'start', {'why': str(exc)[:300]})
            return refused(exc)
        core.audit(conn(), actor(), 'lockdown.ui', 'ok', 'start', {'seq': got['seq'], 'deadline': got['deadline'], 'breakglass': got['breakglass']})
        return jsonify(got)

    @web.post('/api/lockdown/ui-confirm')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_ui_confirm():
        """Keep the UI lock. Only from an operator device's address over the private network: the address the server saw (its own
        socket's peer, or the one its trusted proxy met), which the link's table must have seen arrive on sf0."""
        source = lockdown.request_source(request.environ, current_app.extensions.get('storageforge.trusted'))
        try:
            got = lockdown.ui_confirm(conn(), actor(), source)
        except lockdown.LockdownError as exc:
            core.audit(conn(), actor(), 'lockdown.ui', 'denied', 'confirm', {'source': source, 'why': str(exc)[:300]})
            return refused(exc)
        core.audit(conn(), actor(), 'lockdown.ui', 'ok', 'confirm', {'seq': got['seq'], 'source': source})
        return jsonify(got)

    @web.post('/api/lockdown/ui-off')
    @login_required
    @password_confirmed
    @step_up
    def api_lockdown_ui_off():
        """Take the UI lock away: the link removes its table at its next pass."""
        got = lockdown.ui_off(conn(), actor())
        core.audit(conn(), actor(), 'lockdown.ui', 'ok', 'off', {'seq': got['seq']})
        return jsonify(got)
