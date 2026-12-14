"""Web routes for relay paths on the storage network (ringpath.py, sfnetwork.paths): what each member's path probe saw, which
relay each pair with the controller takes, and the relay ports the last plan staged. Reading them is security.view, as the network's traffic is: they say
which member reaches which. Turning the probe on or off, and a member's relay role or failure domain, take security.manage, the
password and the second factor again, and are in the audit log. Nothing here reaches a host: the next storage network plan
installs or removes the probe and the relays' ports, and a pair is switched by its caller's probe from the signed paths."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import sfnetwork


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed, step_up = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.step_up

    @web.get('/api/ring')
    @login_required
    def api_ring():
        """{measure, nodes, matrix, pairs, allocations, problems}: the probes' matrix, and per pair whether it would be relayed."""
        return jsonify(sfnetwork.paths(conn()))

    @web.post('/api/ring/measure')
    @login_required
    @password_confirmed
    @step_up
    def api_ring_measure():
        """{on}: whether every member runs the path probe, in observe mode. The next plan of the network installs or removes it."""
        on = json_body().get('on') is True
        got = sfnetwork.set_measure(conn(), on, actor())
        core.audit(conn(), actor(), 'sfnet.ring.measure', 'ok', 'on' if on else 'off', {})
        return jsonify(got)

    @web.post('/api/ring/member')
    @login_required
    @password_confirmed
    @step_up
    def api_ring_member():
        """{host, relay?, domain?}: a member's relay role (opt-in per host) and its failure domain."""
        body = json_body()
        relay = body.get('relay') if isinstance(body.get('relay'), bool) else None
        domain = body.get('domain') if isinstance(body.get('domain'), str) else None
        got = sfnetwork.set_relay(conn(), body.get('host'), actor(), relay, domain)
        core.audit(conn(), actor(), 'sfnet.ring.member', 'ok', got['host'], {'relay': got['relay'], 'domain': got['domain']})
        return jsonify(got)
