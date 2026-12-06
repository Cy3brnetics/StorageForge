"""Web routes for the Toolbox (roadmap section 4.1; toolbox.py, tbadapters.py, docs/toolbox.md).

Reads take workloads.view, and exposure security.view, since it says how to get in. Staging an install, a removal or an adapter action
saves a change plan, as /api/changes does, and takes plans.edit: deploying it asks for the password again. Writing a custom entry,
attaching its signature, adding an operator key and taking a catalog update take hosts.command and a fresh password, since a custom
entry is root on the host by another name. Staging a custom entry takes hosts.command too, and accepting an unsigned one for a host a
fresh password as well. An adapter action that makes a vault secret (a WireGuard peer's preshared key) takes keys.manage and a fresh
password too, as the Keys page does, and its answer is the one place the key is shown. Nothing here signs anything: the operator signs on their own machine, and the controller only verifies.
"""
from __future__ import annotations

from flask import abort, jsonify, request
from flask_login import current_user, login_required

from . import secplus, tbadapters, tbbundles, toolbox
from .vault import Vault


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed, password_stale = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.password_stale

    @web.before_request
    def _toolbox_body_limit():
        # A dual-signed catalog update carries the manifest, ~10 KiB dual signature, and entry YAMLs (> 4 KiB MAX_BODY).
        if request.method == 'POST' and request.path == '/api/toolbox/catalog/update':
            request.max_content_length = 512 << 10

    def bad(exc, code=400):
        return jsonify(error=str(exc)), code

    def stage_gate(tool_ids, accept):
        """The one bar for staging a tool, a bundle or a role profile: a custom entry among tool_ids takes hosts.command (it is root on the
        host by another name), and accepting an unsigned entry takes hosts.command and a fresh password. Ids are read as order_entries
        reads them (' x' is x). Returns the reauth response when the password is stale, else None; a refusal raises a 403."""
        if 'hosts.command' not in current_user.permissions:
            for tid in tool_ids:
                row = toolbox.find(conn(), str(tid).strip())
                if row and row['source'] == 'custom':
                    abort(403, description='a custom entry is root on the host by another name: staging one takes hosts.command')
        if accept:
            if 'hosts.command' not in current_user.permissions:
                abort(403, description='accepting an unsigned entry takes hosts.command')
            return password_stale()
        return None

    @web.get('/api/toolbox/catalog')
    @login_required
    def api_toolbox_catalog():
        off = toolbox.official(conn())
        return jsonify(entries=[toolbox.public(r) for r in toolbox.catalog(conn())], categories=list(toolbox.CATEGORIES), levels=list(toolbox.GUI_LEVELS),
                       official={k: off.get(k) for k in ('state', 'why', 'serial', 'origin')} | {'has_release_key': bool(toolbox.release_signers())},
                       signers=len(toolbox.signers(conn())),
                       may_write=('hosts.command' in current_user.permissions))

    @web.get('/api/toolbox/catalog/<tool>')
    @login_required
    def api_toolbox_entry(tool):
        row = toolbox.find(conn(), tool)
        if not row:
            return bad('no such catalog entry', 404)
        out = toolbox.public(row, full=True)
        if row['source'] == 'custom':
            out['sign'] = toolbox.sign_command(tool)
        return jsonify(out)

    @web.post('/api/toolbox/catalog/validate')
    @login_required
    def api_toolbox_validate():
        """Schema, lint, risk labels and the signature given, for the editor. Saves nothing."""
        b = json_body()
        return jsonify(toolbox.validate(conn(), str(b.get('yaml') or ''), str(b.get('signature') or '') or None))

    @web.post('/api/toolbox/catalog/custom')
    @login_required
    @password_confirmed
    def api_toolbox_custom_save():
        b = json_body()
        try:
            got = toolbox.save_custom(conn(), str(b.get('yaml') or ''), str(b.get('signature') or '') or None, actor())
        except toolbox.CatalogError as exc:
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.custom.save', 'ok', None, {'tool': got['id'], 'sha256': got['sha256'], 'trust': got['state']})
        return jsonify(got), 201

    @web.delete('/api/toolbox/catalog/custom/<tool>')
    @login_required
    @password_confirmed
    def api_toolbox_custom_remove(tool):
        if not toolbox.remove_custom(conn(), tool):
            return bad('no such custom entry', 404)
        core.audit(conn(), actor(), 'toolbox.custom.remove', 'ok', None, {'tool': tool})
        return jsonify(removed=tool)

    @web.post('/api/toolbox/catalog/sign')
    @login_required
    @password_confirmed
    def api_toolbox_sign():
        """The signature the operator made on their own machine (ssh-keygen -Y sign), verified against the operator keys and kept."""
        b = json_body()
        try:
            got = toolbox.sign_custom(conn(), str(b.get('id') or ''), str(b.get('signature') or ''))
        except LookupError as exc:
            return bad(exc, 404)
        except toolbox.CatalogError as exc:
            core.audit(conn(), actor(), 'toolbox.custom.sign', 'failed', None, {'tool': str(b.get('id') or '')[:60], 'why': str(exc)[:200]})
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.custom.sign', 'ok', None, {'tool': got['id'], 'why': got['why']})
        return jsonify(got)

    @web.post('/api/toolbox/catalog/update')
    @login_required
    @password_confirmed
    def api_toolbox_update():
        """An update of the official catalog: its manifest, the release key's signature over it, and its entries."""
        b = json_body()
        try:
            got = toolbox.take_update(conn(), str(b.get('manifest') or ''), str(b.get('signature') or ''), b.get('entries') or {}, actor())
        except toolbox.CatalogError as exc:
            core.audit(conn(), actor(), 'toolbox.catalog.update', 'failed', None, {'why': str(exc)[:200]})
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.catalog.update', 'ok', None, got)
        return jsonify(got)

    @web.get('/api/toolbox/signers')
    @login_required
    def api_toolbox_signers():
        return jsonify(signers=toolbox.signers(conn()), namespace=toolbox.NAMESPACE)

    @web.post('/api/toolbox/signers')
    @login_required
    @password_confirmed
    def api_toolbox_signer_add():
        b = json_body()
        try:
            got = toolbox.add_signer(conn(), str(b.get('name') or ''), str(b.get('public_key') or ''), actor())
        except toolbox.CatalogError as exc:
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.signer.add', 'ok', None, {'name': got['name'], 'fingerprint': got['fingerprint']})
        return jsonify(got), 201

    @web.delete('/api/toolbox/signers/<name>')
    @login_required
    @password_confirmed
    def api_toolbox_signer_remove(name):
        if not toolbox.remove_signer(conn(), name):
            return bad('no such signer', 404)
        core.audit(conn(), actor(), 'toolbox.signer.remove', 'ok', None, {'name': name})
        return jsonify(removed=name)

    @web.get('/api/toolbox/installed')
    @login_required
    def api_toolbox_installed():
        host = request.args.get('host') or None
        names = [r[0] for r in conn().all('SELECT hostname FROM hosts ORDER BY hostname')]
        return jsonify(installs=toolbox.installs(conn(), host), status=tbadapters.status_rows(conn(), host), hosts=names)

    @web.get('/api/toolbox/installed/<host>/<tool>/status')
    @login_required
    def api_toolbox_status(host, tool):
        try:
            return jsonify(tbadapters.read_status(conn(), toolbox.host_name(conn(), host), tool))
        except LookupError as exc:
            return bad(exc, 404)

    @web.post('/api/toolbox/preview')
    @login_required
    def api_toolbox_preview():
        """The plan an install would be and its report, saving nothing. With yaml, of an entry that is not in the catalog yet: the editor's dry run."""
        b = json_body()
        try:
            row = None
            if b.get('yaml'):
                text = toolbox.normal_text(str(b['yaml']))
                e, problems = toolbox.load_entry(text)
                if problems:
                    return jsonify(error='; '.join(problems[:6]), problems=problems), 400
                row = {'id': e['id'], 'entry': e, 'trust': 'unsigned', 'trust_why': 'a dry run of an entry not saved yet', 'sha256': toolbox.sha256(text),
                       'lab': 'not lab-tested', 'name': e['name'], 'revision': e['revision']}
            got = toolbox.preview(conn(), str(b.get('host') or ''), str(b.get('tool') or (row or {}).get('id') or ''), b.get('method') or None, b.get('inputs') or {},
                                  b.get('exposure') or None, b.get('bind') or None, b.get('allow_from') or None, row=row)
        except LookupError as exc:
            return bad(exc, 404)
        except (toolbox.CatalogError, ValueError) as exc:
            return bad(exc)
        if row:
            from . import changes
            try:
                plan = changes.normalize({'name': 'dry run', 'tasks': [t for t in got['tasks'] if t['type'] != 'tool-install']}) if len(got['tasks']) > 1 else None
                got['check'] = changes.check(conn(), plan) if plan else None
            except ValueError as exc:
                got['check'] = {'error': str(exc)}
            got['words'] = 'the install step itself runs only from a saved and trusted entry'
        return jsonify(got)

    @web.post('/api/toolbox/stage')
    @login_required
    def api_toolbox_stage():
        """Saves the plan of an install (action install, the default) or a removal (action remove). Deploying it asks again."""
        b = json_body()
        host, tool, action = str(b.get('host') or ''), str(b.get('tool') or ''), b.get('action') or 'install'
        try:
            if action == 'remove':
                got = toolbox.stage_remove(conn(), host, tool, actor(), bool(b.get('with_data')))
                core.audit(conn(), actor(), 'toolbox.stage.remove', 'ok', got['host'], {'tool': tool, 'plan': got['plan_id'], 'with_data': bool(b.get('with_data'))})
                return jsonify(got), 201
            if action != 'install':
                return bad('action is install or remove')
            accept = bool(b.get('accept_unsigned'))
            stale = stage_gate([tool], accept)
            if stale:
                return stale
            got = toolbox.stage(conn(), host, tool, actor(), method=b.get('method') or None, inputs=b.get('inputs') or {}, exposure=b.get('exposure') or None,
                                bind=b.get('bind') or None, allow_from=b.get('allow_from') or None, accept_unsigned=accept)
        except LookupError as exc:
            return bad(exc, 404)
        except (toolbox.CatalogError, ValueError) as exc:
            core.audit(conn(), actor(), 'toolbox.stage', 'failed', host[:80] or None, {'tool': tool[:60], 'why': str(exc)[:200]})
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.stage', 'ok', got['host'], {'tool': tool, 'method': got['method'], 'plan': got['plan_id'], 'sha256': got['sha256'],
                                                                         'trust': got['trust'], 'unsigned_accepted': accept and got['trust'] == 'unsigned'})
        return jsonify(got), 201

    @web.get('/api/toolbox/<host>/<tool>/actions')
    @login_required
    def api_toolbox_actions(host, tool):
        try:
            st = tbadapters.read_status(conn(), toolbox.host_name(conn(), host), tool)
        except LookupError as exc:
            return bad(exc, 404)
        return jsonify(host=st['host'], tool=tool, level=st['level'], actions=st['actions'])

    @web.post('/api/toolbox/<host>/<tool>/actions/<action>')
    @login_required
    def api_toolbox_action(host, tool, action):
        b = json_body()
        values = b.get('values') or {}
        made = tbadapters.wants_secret(action, values if isinstance(values, dict) else {})
        if made:
            # a preshared key made in the vault, as the Keys page makes a secret: keys.manage and a fresh password
            ctx.need('keys.manage')
            stale = password_stale()
            if stale:
                return stale
        try:
            got = tbadapters.stage_action(conn(), host, tool, action, values, actor(), open_vault=lambda: Vault(ctx.db, conn()).unlock())
        except LookupError as exc:
            return bad(exc, 404)
        except ValueError as exc:
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.action', 'ok', host[:80], {'tool': tool, 'action': action, 'plan': got['plan_id'],
                                                                       **({'secret': got['psk']['name']} if got.get('psk') else {})})
        resp = jsonify(got)
        got = None
        if made:
            resp.headers['Cache-Control'] = 'no-store'     # the key is in this answer and in no other
        return resp, 201

    @web.get('/api/toolbox/overrides/<host>/<tool>')
    @login_required
    def api_toolbox_override(host, tool):
        try:
            return jsonify(override=toolbox.override_row(conn(), toolbox.host_name(conn(), host), tool), keys=list(toolbox.OVERRIDE_KEYS))
        except LookupError as exc:
            return bad(exc, 404)

    @web.put('/api/toolbox/overrides/<host>/<tool>')
    @login_required
    def api_toolbox_override_set(host, tool):
        """Kept apart from the entry, so a catalog update leaves it. An image of another digest takes hosts.command: it runs other code."""
        b = json_body()
        text = str(b.get('yaml') or '')
        try:
            name = toolbox.host_name(conn(), host)
            if not toolbox.find(conn(), tool):
                raise LookupError('no such catalog entry')
            parsed, _ = toolbox.load_override(text)
            if 'image' in parsed and 'hosts.command' not in current_user.permissions:
                abort(403, description='an override of the image runs other code: it takes hosts.command')
            got = toolbox.set_override(conn(), name, tool, text, actor())
        except LookupError as exc:
            return bad(exc, 404)
        except toolbox.CatalogError as exc:
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.override', 'ok', name, {'tool': tool, 'sha256': got['sha256'] if got else None, 'keys': sorted(parsed)})
        return jsonify(override=got)

    @web.get('/api/toolbox/updates')
    @login_required
    def api_toolbox_updates():
        return jsonify(updates=toolbox.updates(conn()), cve=toolbox.cve_summary(conn()))

    @web.get('/api/toolbox/exposure')
    @login_required
    def api_toolbox_exposure():
        return jsonify(exposure=tbadapters.exposure(conn()))

    # ── bundles, role profiles and custom dashboard tiles (0.5.13) ──
    @web.get('/api/toolbox/bundles')
    @login_required
    def api_toolbox_bundles():
        return jsonify(bundles=tbbundles.list_bundles(conn()))

    @web.post('/api/toolbox/bundles')
    @login_required
    def api_toolbox_bundle_save():
        b = json_body()
        try:
            got = tbbundles.save_bundle(conn(), b, actor())
        except toolbox.CatalogError as exc:
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.bundle.save', 'ok', None, {'bundle': got['id'], 'entries': got['entries']})
        return jsonify(got), 201

    @web.delete('/api/toolbox/bundles/<bundle_id>')
    @login_required
    def api_toolbox_bundle_delete(bundle_id):
        try:
            ok = tbbundles.delete_bundle(conn(), bundle_id)
        except toolbox.CatalogError as exc:
            return bad(exc)
        if not ok:
            return bad('no such user bundle', 404)
        core.audit(conn(), actor(), 'toolbox.bundle.delete', 'ok', None, {'bundle': bundle_id})
        return jsonify(removed=bundle_id)

    @web.post('/api/toolbox/bundles/preview')
    @login_required
    def api_toolbox_bundle_preview():
        b = json_body()
        try:
            got = tbbundles.preview_bundle(conn(), str(b.get('host') or ''), b.get('bundle_id') or None,
                                           entries=b.get('entries'), params=b.get('params'), name=b.get('name'),
                                           accept_unsigned=bool(b.get('accept_unsigned')))
        except LookupError as exc:
            return bad(exc, 404)
        except (toolbox.CatalogError, ValueError) as exc:
            return bad(exc)
        return jsonify(got)

    @web.post('/api/toolbox/bundles/stage')
    @login_required
    def api_toolbox_bundle_stage():
        b = json_body()
        host, bid = str(b.get('host') or ''), b.get('bundle_id') or None
        accept = bool(b.get('accept_unsigned'))
        try:
            entries = b.get('entries')
            if entries is None and bid:
                entries_to_check = (tbbundles.get_bundle(conn(), bid) or {}).get('entries') or []
            else:
                entries_to_check = entries or []
            stale = stage_gate(entries_to_check, accept)
            if stale:
                return stale
            got = tbbundles.stage_bundle(conn(), host, bid, actor(), entries=entries, params=b.get('params'),
                                         name=b.get('name'), accept_unsigned=accept)
        except LookupError as exc:
            return bad(exc, 404)
        except (toolbox.CatalogError, ValueError) as exc:
            core.audit(conn(), actor(), 'toolbox.bundle.stage', 'failed', host[:80] or None, {'bundle': str(bid or 'custom')[:60], 'why': str(exc)[:200]})
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.bundle.stage', 'ok', got['host'], {'bundle': got['bundle_id'], 'plan': got['plan_id'], 'order': got['order']})
        return jsonify(got), 201

    @web.post('/api/toolbox/bundles/remove')
    @login_required
    def api_toolbox_bundle_remove():
        b = json_body()
        try:
            got = tbbundles.stage_bundle_remove(conn(), str(b.get('host') or ''), str(b.get('bundle_id') or ''), actor(), bool(b.get('with_data')))
        except LookupError as exc:
            return bad(exc, 404)
        except (toolbox.CatalogError, ValueError) as exc:
            core.audit(conn(), actor(), 'toolbox.bundle.remove', 'failed', str(b.get('host') or '')[:80] or None,
                       {'bundle': str(b.get('bundle_id') or '')[:60], 'why': str(exc)[:200]})
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.bundle.remove', 'ok', got['host'], {'bundle': got['bundle_id'], 'plan': got['plan_id']})
        return jsonify(got), 201

    @web.get('/api/toolbox/profiles')
    @login_required
    def api_toolbox_profiles():
        return jsonify(tbbundles.list_profiles(conn()))

    @web.put('/api/toolbox/profiles/<role>')
    @login_required
    def api_toolbox_profile_set(role):
        b = json_body()
        try:
            got = tbbundles.set_role_profile(conn(), role, b.get('tools'), b.get('params'), actor())
        except toolbox.CatalogError as exc:
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.profile.set', 'ok', None, {'role': got['role'], 'tools': got['tools']})
        return jsonify(got)

    @web.put('/api/toolbox/profiles/host/<host>')
    @login_required
    def api_toolbox_host_profile_set(host):
        b = json_body()
        try:
            got = tbbundles.set_host_role(conn(), host, str(b.get('role') or ''), b.get('excluded'), actor())
        except LookupError as exc:
            return bad(exc, 404)
        except toolbox.CatalogError as exc:
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.profile.host', 'ok', got['host'], {'role': got['role'], 'excluded': got['excluded']})
        return jsonify(got)

    @web.post('/api/toolbox/profiles/host/<host>/stage')
    @login_required
    def api_toolbox_host_profile_stage(host):
        b = json_body()
        accept = bool(b.get('accept_unsigned'))
        if accept:      # before the host is looked up, so an unknown host is refused as a known one is, not told apart by a 404
            stale = stage_gate([], True)
            if stale:
                return stale
        hp = None
        try:
            hp = tbbundles.host_profile(conn(), host)
            stage_gate((hp or {}).get('tools') or [], False)
            got = tbbundles.stage_host_profile(conn(), host, actor(), params=b.get('params'), accept_unsigned=accept)
        except LookupError as exc:
            return bad(exc, 404)
        except (toolbox.CatalogError, ValueError) as exc:
            core.audit(conn(), actor(), 'toolbox.profile.stage', 'failed', ((hp or {}).get('host') or host)[:80] or None,
                       {'role': str((hp or {}).get('role') or '')[:60], 'why': str(exc)[:200]})
            return bad(exc)
        core.audit(conn(), actor(), 'toolbox.profile.stage', 'ok', got['host'], {'plan': got['plan_id'], 'order': got['order']})
        return jsonify(got), 201

    @web.get('/api/toolbox/dash/tiles')
    @login_required
    def api_toolbox_dash_tiles():
        kinds = secplus.tile_kinds(conn())
        return jsonify(tiles={k: v for k, v in kinds.items() if k == 'toolbox' or k.startswith('tool:')}, all_tiles=kinds)

    @web.get('/api/toolbox/dash/tile/<kind>')
    @login_required
    def api_toolbox_dash_tile(kind):
        try:
            return jsonify(secplus.tile(conn(), kind, request.args.get('host') or None))
        except LookupError as exc:
            return bad(exc, 404)
