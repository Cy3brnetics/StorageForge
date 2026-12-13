"""Web routes: operator devices on the storage network (sfnetdevices.py). Listing takes security.view; every change and every profile
takes sfnet.devices (owner and admin), a fresh second factor and, for an account with a hardware key, a touch on it. Nothing here
reaches a host: the plan does."""
from __future__ import annotations

from flask import jsonify
from flask_login import current_user, login_required

from . import sfnetdevices
from .vault import Vault


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed, step_up = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.step_up

    def open_vault():
        return Vault(db, conn()).unlock()

    @web.get('/api/sfnet/devices')
    @login_required
    def api_sfnet_devices():
        return jsonify(sfnetdevices.listing(conn()))

    @web.post('/api/sfnet/devices')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_device_enrol():
        """{name, public_key | make_key: true, hub_a?, hub_b, username?}: a device for the person signed in, or another account."""
        body = json_body()
        d = sfnetdevices.enrol(conn(), actor(), body.get('name'), body.get('username') or current_user.username, body.get('public_key'),
                               body.get('hub_a') or None, body.get('hub_b'), body.get('make_key') is True, open_vault)
        core.audit(conn(), actor(), 'sfnet.device.enrol', 'ok', d['name'], {'id': d['id'], 'for': d['username'], 'hub_a': d['hub_a'], 'hub_b': d['hub_b'],
                                                                           'addresses': [d['address_a'], d['address_b']], 'key_made_here': bool(d['key_made_here'])})
        return jsonify(d)

    @web.post('/api/sfnet/devices/<int:device_id>/revoke')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_device_revoke(device_id):
        d = sfnetdevices.revoke(conn(), device_id, actor())
        core.audit(conn(), actor(), 'sfnet.device.revoke', 'ok', d['name'], {'id': d['id'], 'for': d['username']})
        return jsonify(d)

    @web.post('/api/sfnet/devices/<int:device_id>/profile')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_device_profile(device_id):
        """{side: 'a' | 'b'}: the profile of that path, with the pair's preshared key, for the person the device is theirs. It is given
        in this answer and kept nowhere else; the page shows it once."""
        side = str(json_body().get('side') or '')
        try:
            out = sfnetdevices.profile(conn(), device_id, side, current_user.username, open_vault)
        except PermissionError as exc:
            core.audit(conn(), actor(), 'sfnet.device.profile', 'denied', str(device_id), {'side': side, 'why': str(exc)})
            return jsonify(error=str(exc)), 403
        core.audit(conn(), actor(), 'sfnet.device.profile', 'ok', str(device_id), {'side': side, 'hub': out['hub']})
        return jsonify(out)

    @web.post('/api/sfnet/devices/plan')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_devices_plan():
        """{rollback}: the operator device plan, saved for Changes; the hubs' rules are undone by themselves unless confirmed."""
        made = sfnetdevices.plan(conn(), actor(), json_body().get('rollback'), open_vault)
        core.audit(conn(), actor(), 'sfnet.device.plan', 'ok', str(made['plan_id'] or ''), {'tasks': made['tasks']})
        return jsonify(made)
