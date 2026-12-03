"""Web routes: the secret store (secretstore.py), under Keys. Listing and a rotation's dry run take keys.view and give no value.
Making a secret, rotating it, changing its policy, sending it to a host and removing it take keys.manage and a fresh password, and each
is in the audit log; rotating and sending also take deploy.apply, since each is a signed run as root on a host. A value leaves the
server twice only: in the answer to the request that made it, and in the answer to the rotation that replaced it."""
from __future__ import annotations

from flask import jsonify
from flask_login import login_required

from . import enclave, secretstore
from .vault import Vault, VaultError


def _policy(body: dict) -> dict | None:
    def names(key):
        v = body.get(key) or []
        if isinstance(v, str):
            v = [w for w in v.replace(',', ' ').split() if w]
        if not isinstance(v, list) or not all(isinstance(w, str) for w in v):
            raise secretstore.SecretError(f'{key} is a list of names')
        return v
    steps, hosts, platforms = names('steps'), names('hosts'), names('platforms')
    if not (steps or hosts or platforms or body.get('sensitive')):
        return None
    return {'steps': steps, 'hosts': hosts, 'platforms': platforms, 'sensitive': bool(body.get('sensitive'))}


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed, need = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.need

    @web.get('/api/keys/secrets')
    @login_required
    def api_secrets():
        return jsonify(secrets=secretstore.listing(conn()), kinds=secretstore.kinds(), enclave=bool(enclave.configured()))

    @web.post('/api/keys/secrets')
    @login_required
    @password_confirmed
    def api_secret_make():
        """The value is in this answer and in no other: not the list, not the audit log, not a later request."""
        body = json_body()
        given = body.pop('value', None)
        try:
            policy = _policy(body)
            with Vault(db, conn()).unlock() as v:
                if isinstance(given, str) and given.strip():
                    row = secretstore.put_given(v, conn(), str(body.get('name') or ''), given, policy)      # one line, or several: put_given tells
                    value = None
                else:
                    row, value = secretstore.make(v, conn(), str(body.get('name') or ''), str(body.get('kind') or 'password'), body.get('length'), policy)
        except (secretstore.SecretError, VaultError) as exc:
            return jsonify(error=str(exc)), 400
        finally:
            given = None
        core.audit(conn(), actor(), 'secret.generate' if value is not None else 'secret.add', 'ok', None,
                   {'name': row['name'], 'kind': row['kind'], 'length': row['length'], 'policy': row['policy']})
        resp = jsonify(secret=row, **({'value': value} if value is not None else {}))
        value = None
        resp.headers['Cache-Control'] = 'no-store'
        return resp, 201

    @web.get('/api/keys/secrets/<name>/rotate')
    @login_required
    def api_secret_rotate_plan(name):
        try:
            return jsonify(secretstore.rotate_plan(conn(), name))
        except LookupError as exc:
            return jsonify(error=exc.args[0]), 404

    @web.post('/api/keys/secrets/<name>/rotate')
    @login_required
    @password_confirmed
    def api_secret_rotate(name):
        need('deploy.apply')            # a signed run as root on each host it went to
        body = json_body()
        given = body.pop('value', None)
        try:
            with Vault(db, conn()).unlock() as v:
                if isinstance(given, str) and given.strip():
                    # lines: said by the page ("several lines"), or seen in the value. A secret given with lines refuses one line without it
                    lines = body.get('lines') is True or '\n' in given.strip()
                    got = secretstore.rotate(db, conn(), v, name, actor(), value=given, lines=lines)
                else:
                    got = secretstore.rotate(db, conn(), v, name, actor())
        except LookupError as exc:
            return jsonify(error=exc.args[0]), 404
        except (secretstore.SecretError, VaultError) as exc:
            return jsonify(error=str(exc)), 400
        finally:
            given = None
        core.audit(conn(), actor(), 'secret.rotate', 'ok' if got['rotated'] else 'failed', None,
                   {'name': name, 'hosts': [r['host'] for r in got.get('results', [])], 'why': got['why'][:200]})
        resp = jsonify(got if got['rotated'] else {**got, 'error': f'not rotated: {got["why"]}'})
        got.pop('value', None)
        resp.headers['Cache-Control'] = 'no-store'
        return resp, 200 if got['rotated'] else 409

    @web.put('/api/keys/secrets/<name>/policy')
    @login_required
    @password_confirmed
    def api_secret_policy(name):
        """{steps, hosts, platforms, sensitive}, as when it was made, or {none: true} to take the policy off. The value is released
        once, under the policy it had, and sealed again under the new one; it is in no answer."""
        body = json_body()
        if not secretstore.meta(conn(), name):
            return jsonify(error=f'no secret named {name}'), 404
        secretstore.free_for(conn(), name, 'secret')          # an API token whose user is called secret: its own page sets what it is for
        policy = None if body.get('none') is True else _policy(body)
        if policy is None and body.get('none') is not True:
            return jsonify(error='name the steps, hosts or platforms it is for, or give none: true to take the policy off'), 400
        try:
            with Vault(db, conn()).unlock() as v:
                secretstore.set_policy(v, conn(), name, policy)
        except (secretstore.SecretError, VaultError) as exc:
            core.audit(conn(), actor(), 'secret.policy', 'failed', None, {'name': name, 'error': str(exc)[:200]})
            return jsonify(error=f'not changed: {exc}'), 400
        core.audit(conn(), actor(), 'secret.policy', 'ok', None, {'name': name, 'policy': policy})
        return jsonify(secret=secretstore.meta(conn(), name))

    @web.post('/api/keys/secrets/<name>/send')
    @login_required
    @password_confirmed
    def api_secret_send(name):
        """{host, step}: the secret written to /run/storageforge/secrets/NAME on that host, for a script run there on its own, as
        vault send-secret does. A signed run as root, so it takes deploy.apply as rotating does. The value is in no answer."""
        need('deploy.apply')
        body = json_body()
        try:
            with Vault(db, conn()).unlock() as v:
                got = secretstore.send(db, conn(), v, name, str(body.get('host') or ''), actor(), str(body.get('step') or '') or None)
        except LookupError as exc:
            return jsonify(error=exc.args[0]), 404
        except (secretstore.SecretError, VaultError) as exc:
            core.audit(conn(), actor(), 'secret.send', 'failed', str(body.get('host') or '')[:255] or None, {'name': name, 'error': str(exc)[:200]})
            return jsonify(error=f'not sent: {exc}'), 400
        core.audit(conn(), actor(), 'secret.send', 'ok' if got['sent'] else 'failed', got['host'], {'name': name, 'step': got['step'], 'run_id': got['run_id']})
        if not got['sent']:
            return jsonify({**got, 'error': f'{got["host"]} did not take it: see deploy run {got["run_id"]}'}), 409
        return jsonify(got)

    @web.delete('/api/keys/secrets/<name>')
    @login_required
    @password_confirmed
    def api_secret_remove(name):
        n = secretstore.remove(conn(), name)
        core.audit(conn(), actor(), 'secret.remove', 'ok' if n else 'failed', None, {'name': name})
        return (jsonify(ok=True), 200) if n else (jsonify(error=f'no secret named {name}'), 404)
