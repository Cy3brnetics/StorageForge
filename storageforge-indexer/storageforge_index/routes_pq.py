"""Web routes: post-quantum SSH key exchange (pqpolicy.py). Reading the policy, the exceptions and what each host offers takes security.view;
one host's or device's line takes hosts.view or devices.view, as its page does. Changing the policy and granting or removing an exception
take settings.manage, a fresh password and, for those who enrolled one, a touch on a hardware key, and each is in the audit log with its
reason. Check now opens a TCP connection to the host's SSH port and reads its key exchange offer: it never logs in. The crypto inventory
(cryptoinventory.py) takes security.view, as the policy does: it reads what is recorded and opens no connection to a host."""
from __future__ import annotations

from flask import jsonify, request
from flask_login import login_required

from . import cryptoinventory, pqpolicy, pqtls

MAX_PROBE_ALL = 500


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed, need = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.need
    step_up = ctx.step_up

    def subject_type(value) -> str:
        t = str(value or 'host')
        if t not in pqpolicy.SUBJECT_TYPES:
            raise ValueError('type is host or device, or address for a host not scanned yet')
        return t

    @web.get('/api/crypto/ssh')
    @login_required
    def api_crypto_ssh():
        return jsonify(pqpolicy.overview(conn()))

    @web.get('/api/crypto/inventory')
    @login_required
    def api_crypto_inventory():
        return jsonify(cryptoinventory.inventory(conn(), request_tls=pqtls.of_request(request.environ, request.headers)))

    @web.get('/api/crypto/ssh/host/<name>')
    @login_required
    def api_crypto_ssh_host(name):
        return jsonify(pqpolicy.subject_state(conn(), 'host', pqpolicy.known_subject(conn(), 'host', name)))

    @web.get('/api/crypto/ssh/device/<name>')
    @login_required
    def api_crypto_ssh_device(name):
        return jsonify(pqpolicy.subject_state(conn(), 'device', pqpolicy.known_subject(conn(), 'device', name)))

    @web.put('/api/crypto/ssh/policy')
    @login_required
    @password_confirmed
    @step_up
    def api_crypto_ssh_policy():
        body = json_body()
        before = pqpolicy.policy_mode(conn())
        mode = pqpolicy.set_policy_mode(conn(), str(body.get('mode') or ''), actor())
        core.audit(conn(), actor(), 'crypto.ssh_kex.policy', 'ok', None, {'from': before, 'to': mode})
        return jsonify(policy=mode)

    @web.post('/api/crypto/ssh/exceptions')
    @login_required
    @password_confirmed
    @step_up
    def api_crypto_ssh_grant():
        body = json_body()
        t = subject_type(body.get('type'))
        ex = pqpolicy.grant(conn(), t, body.get('subject'), body.get('reason'), actor(), body.get('days'))
        core.audit(conn(), actor(), 'crypto.ssh_kex.exception', 'ok', ex['subject'] if t == 'host' else None,
                   {'type': t, 'subject': ex['subject'], 'reason': ex['reason'], 'expires_at': ex['expires_at']})
        return jsonify(ex), 201

    @web.delete('/api/crypto/ssh/exceptions/<kind>/<name>')
    @login_required
    @password_confirmed
    @step_up
    def api_crypto_ssh_revoke(kind, name):
        t = subject_type(kind)
        gone = pqpolicy.revoke(conn(), t, name)
        if not gone:
            return jsonify(error=f'{name[:80]} has no key exchange exception'), 404
        core.audit(conn(), actor(), 'crypto.ssh_kex.exception_removed', 'ok', gone['subject'] if t == 'host' else None,
                   {'type': t, 'subject': gone['subject'], 'reason': gone['reason'], 'granted_by': gone['granted_by']})
        return jsonify(removed=gone)

    @web.post('/api/crypto/ssh/probe')
    @login_required
    def api_crypto_ssh_probe():
        """{type, subject}: one host or device. {all: true}: every host and device, one after the other (each within 10 s)."""
        body = json_body()
        if body.get('all'):
            need('devices.view')
            c = conn()
            targets = [('host', r[0]) for r in c.all('SELECT hostname FROM hosts ORDER BY hostname')] + \
                      [('device', r[0]) for r in c.all('SELECT name FROM network_devices ORDER BY name')]
            out = [pqpolicy.probe_subject(c, t, s) for t, s in targets[:MAX_PROBE_ALL]]
            core.audit(c, actor(), 'crypto.ssh_kex.probe', 'ok', None, {'count': len(out)})
            return jsonify(results=out)
        t = subject_type(body.get('type'))
        if t == 'device':
            need('devices.view')
        got = pqpolicy.probe_subject(conn(), t, str(body.get('subject') or ''))
        core.audit(conn(), actor(), 'crypto.ssh_kex.probe', 'ok', got['subject'] if t == 'host' else None,
                   {'type': t, 'subject': got['subject'], 'pq': (got.get('offer') or {}).get('pq') or [], 'error': got['probe'].get('error')})
        return jsonify(got)
