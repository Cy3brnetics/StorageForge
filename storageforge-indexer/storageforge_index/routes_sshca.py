"""Web routes: the SSH certificate authority (sshcerts.py). Reading takes keys.view. Making the CA, saying which hosts are given
certificates, issuing a host certificate and revoking take keys.manage and a fresh password, and each is in the audit log. Nothing
here reaches a host: what changes one is the ssh-ca-trust and ssh-ca-krl plan steps, and /plan saves a plan with them."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import overlaykeys, sshcerts
from .vault import Vault


def _nebula_summary(c) -> list[dict]:
    out = []
    for name, rec in sorted((overlaykeys.cas(c) or {}).items()):
        out.append({
            'name': name,
            'key': rec.get('key'),
            'fingerprint': rec.get('fingerprint'),
            'networks': rec.get('networks') or [],
            'not_after': rec.get('not_after'),
            'made': rec.get('made'),
            'certificate': rec.get('certificate'),
            'blocklist': overlaykeys.blocklist(c, name),
            'issued': rec.get('issued') or [],
        })
    return out


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    @web.get('/api/keys/ssh-ca')
    @login_required
    def api_sshca():
        return jsonify(sshcerts.view(conn()))

    @web.post('/api/keys/ssh-ca')
    @login_required
    @password_confirmed
    def api_sshca_create():
        json_body()
        with Vault(db, conn()).unlock() as v:
            made = sshcerts.ensure_ca(v)
            enclave = bool(v.enclave)
        if made['made']:
            core.audit(conn(), actor(), 'sshca.create', 'ok', None, {'fingerprint': made['fingerprint'], 'enclave': enclave})
        return jsonify(made), 201 if made['made'] else 200

    @web.put('/api/keys/ssh-ca/hosts/<host>')
    @login_required
    @password_confirmed
    def api_sshca_host(host):
        got = sshcerts.set_host(conn(), host, json_body(), actor())
        core.audit(conn(), actor(), 'sshca.host', 'ok', got['host'], {'console': got['console'], 'scan': got['scan']})
        return jsonify(got)

    @web.post('/api/keys/ssh-ca/hosts/<host>/certificate')
    @login_required
    @password_confirmed
    def api_sshca_host_certificate(host):
        json_body()
        with Vault(db, conn()).unlock() as v:
            made = sshcerts.issue_host(v, host, actor())
        core.audit(conn(), actor(), 'sshca.issue', 'ok', made['host'], {'kind': 'host', 'serial': str(made['serial']), 'principals': made['principals'], 'expires_at': made['expires_at']})
        return jsonify(made | {'serial': str(made['serial'])}), 201

    @web.post('/api/keys/ssh-ca/user-certificate')
    @login_required
    @password_confirmed
    def api_sshca_user_certificate():
        """Two forms. {public_key, users, host, seconds}: a key a person holds, for those accounts on that host (the page's form).
        {key_name, user, host}: a vault key, for one account on that host."""
        body = json_body()
        if body.get('public_key'):
            seconds = body.get('seconds', 8 * 3600)
            with Vault(db, conn()).unlock() as v:
                made = sshcerts.issue_for_public_key(v, public_key=str(body['public_key']), users=body.get('users'), host=str(body.get('host') or ''),
                                                     seconds=seconds, actor=actor())
            core.audit(conn(), actor(), 'sshca.issue', 'ok', made['host'], {'kind': 'user', 'serial': str(made['serial']), 'principals': made['principals'],
                                                                            'seconds': made['seconds']})
            return jsonify(made | {'serial': str(made['serial'])}), 201
        user = str(body.get('user') or '').strip()
        host = str(body.get('host') or '').strip()
        key_name = str(body.get('key_name') or '').strip()
        if not user or not host or not key_name:
            raise ValueError('give a host, SSH user and vault key name')
        host = sshcerts._known_host(conn(), host)
        with Vault(db, conn()).unlock() as v:
            made = sshcerts.issue_user(v, host=host, user=user, key_name=key_name, purpose='user', actor=actor())
        core.audit(conn(), actor(), 'sshca.issue', 'ok', host, {'kind': 'user', 'serial': str(made['serial']), 'principal': made['principal']})
        return jsonify(made | {'serial': str(made['serial']), 'principals': [made['principal']]}), 201

    @web.post('/api/keys/ssh-ca/certificates/<int:serial>/revoke')
    @login_required
    @password_confirmed
    def api_sshca_revoke(serial):
        got = sshcerts.revoke(conn(), serial, actor(), str(json_body().get('reason') or ''))
        core.audit(conn(), actor(), 'sshca.revoke', 'ok', got['host'], {'serial': str(serial), 'kind': got['kind'], 'key_id': got['key_id'], 'krl_version': got['krl_version']})
        core.alerts_wake.set()
        return jsonify(got | {'serial': str(serial)})

    @web.post('/api/keys/ssh-ca/plan')
    @login_required
    def api_sshca_plan():
        made = sshcerts.plan(conn(), json_body(), actor())
        core.audit(conn(), actor(), 'sshca.plan', 'ok', None, {'plan_id': made['plan_id'], 'tasks': made['tasks'], 'name': made['name']})
        return jsonify(made)

    # Nebula Certificate Authorities (overlaykeys.py / nebulaca.py)
    @web.get('/api/keys/nebula')
    @login_required
    def api_nebula_cas():
        return jsonify(cas=_nebula_summary(conn()))

    @web.post('/api/keys/nebula')
    @login_required
    @password_confirmed
    def api_nebula_ca_create():
        body = json_body()
        name = str(body.get('name') or '').strip()
        days = int(body.get('days') or 730)
        nets = [n.strip() for n in (body.get('networks') or '').split(',') if n.strip()] if isinstance(body.get('networks'), str) else (body.get('networks') or None)
        with Vault(db, conn()).unlock() as v:
            made = overlaykeys.ca_create(conn(), v, name, actor(), days=days, networks=nets)
        core.audit(conn(), actor(), 'nebula.ca.create', 'ok', name, {'fingerprint': made['fingerprint'], 'not_after': made['not_after']})
        core.alerts_wake.set()
        return jsonify(name=name, fingerprint=made['fingerprint'], networks=made['networks'], not_after=made['not_after'], certificate=made['certificate']), 201

    @web.post('/api/keys/nebula/<ca>/issue')
    @login_required
    @password_confirmed
    def api_nebula_issue(ca):
        body = json_body()
        name = str(body.get('name') or '').strip()
        address = str(body.get('address') or '').strip()
        public_pem = str(body.get('public_key') or '').strip()
        groups = [g.strip() for g in (body.get('groups') or '').split(',') if g.strip()] if isinstance(body.get('groups'), str) else (body.get('groups') or None)
        days = int(body['days']) if body.get('days') else None
        host = str(body.get('host') or '').strip() or None
        with Vault(db, conn()).unlock() as v:
            cert = overlaykeys.issue(conn(), v, ca, actor(), name=name, address=address, public_pem=public_pem, host=host, groups=groups, days=days)
        core.audit(conn(), actor(), 'nebula.cert.issue', 'ok', host or name, {'ca': ca, 'name': name, 'address': address})
        core.alerts_wake.set()
        return jsonify(ca=ca, name=name, address=address, certificate=cert), 201

    @web.post('/api/keys/nebula/<ca>/revoke')
    @login_required
    @password_confirmed
    def api_nebula_revoke(ca):
        body = json_body()
        name = str(body.get('name') or '').strip()
        if not name:
            raise ValueError('name is required')
        fps = overlaykeys.revoke(conn(), ca, name, actor())
        core.audit(conn(), actor(), 'nebula.cert.revoke', 'ok', name, {'ca': ca, 'fingerprints': fps})
        core.alerts_wake.set()
        return jsonify(ca=ca, name=name, revoked=fps)
