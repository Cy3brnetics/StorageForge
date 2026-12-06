"""Web routes: the SSH certificate authority (sshcerts.py). Reading takes keys.view. Making the CA, saying which hosts are given
certificates, issuing a host certificate and revoking take keys.manage and a fresh password, and each is in the audit log. Nothing
here reaches a host: what changes one is the ssh-ca-trust and ssh-ca-krl plan steps, and /plan saves a plan with them."""
from __future__ import annotations

from flask import jsonify, request
from flask_login import current_user, login_required

from . import nebulaca, overlaykeys, routes_pq, sshcerts
from .vault import Vault, VaultError


def _csv_or_list(value) -> list[str] | None:
    if isinstance(value, str):
        items = [x.strip() for x in value.split(',') if x.strip()]
        return items or None
    if isinstance(value, list):
        items = [str(x).strip() for x in value if str(x).strip()]
        return items or None
    return None


def _nebula_summary(c, *, hide_hosts: bool = False) -> list[dict]:
    out = []
    for name, rec in sorted((overlaykeys.cas(c) or {}).items()):
        issued = rec.get('issued') or []
        if hide_hosts:
            issued = [{k: v for k, v in i.items() if k != 'host'} for i in issued]
        nxt = rec.get('next')
        out.append({
            'name': name,
            'key': rec.get('key'),
            'fingerprint': rec.get('fingerprint'),
            'networks': rec.get('networks') or [],
            'groups': rec.get('groups') or [],
            'unsafe_networks': rec.get('unsafe_networks') or [],
            'not_after': rec.get('not_after'),
            'made': rec.get('made'),
            'certificate': rec.get('certificate'),
            'next': {
                'key': nxt.get('key'),
                'fingerprint': nxt.get('fingerprint'),
                'not_after': nxt.get('not_after'),
                'made': nxt.get('made'),
                'certificate': nxt.get('certificate'),
            } if isinstance(nxt, dict) else None,
            'blocklist': overlaykeys.blocklist(c, name),
            'issued': issued,
        })
    return out


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed, need = (
        ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.need,
    )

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
        hide = 'host' in routes_pq.hidden(getattr(current_user, 'permissions', set()))
        return jsonify(cas=_nebula_summary(conn(), hide_hosts=hide))

    @web.post('/api/keys/nebula')
    @login_required
    @password_confirmed
    def api_nebula_ca_create():
        body = json_body()
        name = str(body.get('name') or '').strip()
        days = int(body.get('days') or 730)
        nets = _csv_or_list(body.get('networks'))
        groups = _csv_or_list(body.get('groups'))
        unsafe = _csv_or_list(body.get('unsafe_networks'))
        with Vault(db, conn()).unlock() as v:
            made = overlaykeys.ca_create(conn(), v, name, actor(), days=days, networks=nets, groups=groups, unsafe_networks=unsafe)
        core.audit(conn(), actor(), 'nebula.ca.create', 'ok', name, {'fingerprint': made['fingerprint'], 'not_after': made['not_after']})
        core.alerts_wake.set()
        return jsonify(name=name, fingerprint=made['fingerprint'], networks=made['networks'],
                       groups=made['groups'], unsafe_networks=made['unsafe_networks'],
                       not_after=made['not_after'], certificate=made['certificate']), 201

    @web.post('/api/keys/nebula/<ca>/rotate')
    @login_required
    @password_confirmed
    def api_nebula_ca_rotate(ca):
        body = json_body()
        action = str(body.get('action') or 'stage').strip().lower()
        days = int(body.get('days') or 730)
        force = bool(body.get('force'))
        with Vault(db, conn()).unlock() as v:
            res = overlaykeys.ca_rotate(conn(), v, ca, actor(), days=days, action=action, force=force)
        core.audit(conn(), actor(), 'nebula.ca.rotate', 'ok', ca,
                   {'action': action, 'fingerprint': res.get('fingerprint') or res.get('cancelled_fingerprint')})
        core.alerts_wake.set()
        return jsonify(res)

    @web.delete('/api/keys/nebula/<ca>')
    @login_required
    @password_confirmed
    def api_nebula_ca_delete(ca):
        body = json_body() if request.is_json else {}
        force = bool(body.get('force'))
        with Vault(db, conn()).unlock() as v:
            res = overlaykeys.ca_delete(conn(), v, ca, actor(), force=force)
        core.audit(conn(), actor(), 'nebula.ca.delete', 'ok', ca,
                   {'fingerprint': res.get('fingerprint'), 'removed_keys': res['removed_keys']})
        core.alerts_wake.set()
        return jsonify(res)

    @web.post('/api/keys/nebula/<ca>/issue')
    @login_required
    @password_confirmed
    def api_nebula_issue(ca):
        body = json_body()
        name = str(body.get('name') or '').strip()
        address = str(body.get('address') or '').strip()
        public_pem = str(body.get('public_key') or '').strip()
        groups = _csv_or_list(body.get('groups'))
        behind = _csv_or_list(body.get('behind'))
        days = int(body['days']) if body.get('days') else None
        host = str(body.get('host') or '').strip() or None
        with Vault(db, conn()).unlock() as v:
            cert = overlaykeys.issue(conn(), v, ca, actor(), name=name, address=address, public_pem=public_pem,
                                     host=host, groups=groups, behind=behind, days=days)
        core.audit(conn(), actor(), 'nebula.cert.issue', 'ok', host or name,
                   {'ca': ca, 'name': name, 'address': address, 'behind': behind or []})
        core.alerts_wake.set()
        return jsonify(ca=ca, name=name, address=address, behind=behind or [], certificate=cert), 201

    @web.post('/api/keys/nebula/<ca>/issue-to-host')
    @login_required
    @password_confirmed
    def api_nebula_issue_to_host(ca):
        """Generate the host's Nebula key pair on the host and sign its certificate via signed deploy runs (deploy.run).
        Requires keys.manage (route rule), deploy.apply (signed root run), and hosts.view (view filter)."""
        need('deploy.apply')
        body = json_body()
        host = str(body.get('host') or '').strip()
        if not host:
            raise ValueError('host is required')
        if 'host' in routes_pq.hidden(getattr(current_user, 'permissions', set())):
            return jsonify(error=f'no host named {host!r}'), 404
        name = str(body.get('name') or '').strip() or None
        address = str(body.get('address') or '').strip()
        groups = _csv_or_list(body.get('groups'))
        behind = _csv_or_list(body.get('behind'))
        days = int(body['days']) if body.get('days') else None
        try:
            with Vault(db, conn()).unlock() as v:
                got = overlaykeys.issue_to_host_deploy(db, conn(), v, ca, actor(), host=host, address=address,
                                                       name=name, groups=groups, behind=behind, days=days)
        except LookupError as exc:
            return jsonify(error=exc.args[0]), 404
        except (overlaykeys.KeyError_, nebulaca.CertificateError, VaultError) as exc:
            core.audit(conn(), actor(), 'nebula.cert.issue', 'failed', host[:255], {'ca': ca, 'via': 'deploy', 'error': str(exc)[:200]})
            return jsonify(error=str(exc)), 400
        core.audit(conn(), actor(), 'nebula.cert.issue', 'ok', got['host'],
                   {'ca': ca, 'name': got['name'], 'address': got['networks'][0], 'behind': got['unsafe_networks'],
                    'via': 'deploy', 'run_ids': got['run_ids']})
        core.alerts_wake.set()
        return jsonify(ca=ca, host=got['host'], name=got['name'], address=got['networks'][0],
                       fingerprint=got['fingerprint'], not_after=got['not_after'],
                       groups=got['groups'], behind=got['unsafe_networks'],
                       certificate=got['certificate'], run_ids=got['run_ids']), 201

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
