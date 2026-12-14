"""Web routes: management gateways (mgmtgw.py) and ros-service-from (netdevice.service_from). Listing takes security.view; every
change to a gateway or a BMC takes security.manage, a fresh second factor and, for an account with a hardware key, a touch on it, and
is audited. Nothing here reaches a host: the gateway plan does. ros-service-from takes devices.apply and the same second factor: it
saves a report, which is applied as any device change is, under the device's own rollback timer."""
from __future__ import annotations

from flask import jsonify

from flask_login import login_required

from . import mgmtgw, netdevice
from .vault import Vault


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed, step_up = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.step_up

    def open_vault():
        return Vault(db, conn()).unlock()

    @web.get('/api/sfnet/gateways')
    @login_required
    def api_sfnet_gateways():
        return jsonify(mgmtgw.listing(conn()))

    @web.post('/api/sfnet/gateways')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_gateway_add():
        """{subnet, gateway, name?, tcp?, udp?}: a management subnet with its first gateway, or its second."""
        body = json_body()
        out = mgmtgw.add(conn(), actor(), body.get('subnet'), body.get('gateway'), body.get('name'), body.get('tcp'), body.get('udp'))
        core.audit(conn(), actor(), 'sfnet.gateway.add', 'ok', out['subnet'], {'gateway': body.get('gateway'), 'gateways': [g['host'] for g in out['gateways']]})
        return jsonify(out)

    @web.post('/api/sfnet/gateways/remove')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_gateway_remove():
        """{subnet, gateway?}: a gateway off the subnet, or with none the whole subnet."""
        body = json_body()
        out = mgmtgw.remove(conn(), actor(), body.get('subnet'), body.get('gateway') or None)
        core.audit(conn(), actor(), 'sfnet.gateway.remove', 'ok', out['subnet'], {'removed': out['removed']})
        return jsonify(out)

    @web.post('/api/sfnet/gateways/failover')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_gateway_failover():
        """{subnet, to?}: the other gateway carries the subnet from the next plan."""
        body = json_body()
        out = mgmtgw.failover(conn(), actor(), body.get('subnet'), body.get('to') or None)
        core.audit(conn(), actor(), 'sfnet.gateway.failover', 'ok', out['subnet'], {'active': out['active']})
        return jsonify(out)

    @web.post('/api/sfnet/gateways/bmc')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_gateway_bmc():
        """{subnet, address, name?, ports?} to record a BMC; {subnet, address, remove: true} to take it off; {subnet, address, item,
        done} to tick a checklist item (or take the tick back); {subnet, address, probe: true} to ask it from the controller, through the
        gateway, what it answers (bmcprobe.py), kept on its record."""
        body = json_body()
        subnet, address = body.get('subnet'), body.get('address')
        if body.get('probe') is True:
            out = mgmtgw.probe_bmc(conn(), actor(), subnet, address)
            pr = out.get('probe') or {}
            core.audit(conn(), actor(), 'sfnet.bmc.probe', 'ok', out['address'], {'subnet': subnet, 'reached': pr.get('reached'),
                                                                                     'findings': [f['code'] for f in pr.get('findings') or []]})
        elif body.get('remove') is True:
            out = mgmtgw.remove_bmc(conn(), actor(), subnet, address)
            core.audit(conn(), actor(), 'sfnet.bmc.remove', 'ok', str(address or '')[:60], {'subnet': out['subnet']})
        elif body.get('item'):
            out = mgmtgw.tick(conn(), actor(), subnet, address, str(body.get('item')), body.get('done') is True)
            core.audit(conn(), actor(), 'sfnet.bmc.check', 'ok', out['address'], {'subnet': subnet, 'item': body.get('item'), 'done': body.get('done') is True})
        else:
            out = mgmtgw.set_bmc(conn(), actor(), subnet, address, body.get('name') or '', body.get('ports'))
            core.audit(conn(), actor(), 'sfnet.bmc.set', 'ok', out['address'], {'subnet': subnet, 'ports': out['ports']})
        return jsonify(out)

    @web.post('/api/sfnet/gateways/plan')
    @login_required
    @password_confirmed
    @step_up
    def api_sfnet_gateways_plan():
        """{rollback}: the gateway plan, saved for Changes; each gateway's rules are undone by themselves unless confirmed."""
        made = mgmtgw.plan(conn(), actor(), json_body().get('rollback'), open_vault)
        core.audit(conn(), actor(), 'sfnet.gateway.plan', 'ok', str(made['plan_id'] or ''), {'tasks': made['tasks']})
        return jsonify(made)

    @web.post('/api/devices/<name>/service-from')
    @login_required
    @password_confirmed
    @step_up
    def api_device_service_from(name):
        """{breakglass?: [addresses], services?: [names]}: the report of ros-service-from on a RouterOS device, to apply as any change
        is (POST /api/devices/changes/<id>/apply, with its rollback timer)."""
        body = json_body()
        res = netdevice.service_from(db, conn(), name, actor(), body.get('breakglass') or (), body.get('services') or None)
        core.audit(conn(), actor(), 'device.service-from', 'ok', res['device'], {'change': res['id'], 'subnet': res['subnet'], 'addresses': res['addresses']})
        return jsonify(res)
