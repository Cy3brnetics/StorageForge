"""Web routes: workloads, networks, firewall rules and exposure. Views read the index. Only /api/infra/measure runs anything on a host."""
from __future__ import annotations

import json
import re
import time

from flask import Response, abort, jsonify, request
from flask_login import current_user, login_required

from . import alerts, apiviews, changes, deploy, desktop, exposure, graph, infragraph, inframeasure, mapdesign, mapexport, netdevice, netfacts, osoffer, pqsign, reach, security, sfnet, sfnetwork, whatif, workloads
from .vault import Vault


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    def must_host():
        return security.known_host(conn(), request.args.get('host'))

    def map_graph():
        """What this account may see. Firewall rules and exposure say how to get in, so they stay behind security.view."""
        wanted = [x for x in (request.args.get('layers') or ','.join(infragraph.LAYERS)).split(',') if x in infragraph.LAYERS] or list(infragraph.LAYERS)
        secure = 'security.view' in current_user.permissions
        layers = [x for x in wanted if secure or x != 'firewall']
        at = request.args.get('at')
        if at and at.isdigit():                     # the timeline: what was read then, and nothing of today's
            g = infragraph.at_time(conn(), int(at), request.args.get('host') or None)
            g['nodes'] = [n for n in g['nodes'] if n['kind'] == 'Host' or n.get('layer') in layers]
            ids = {n['id'] for n in g['nodes']}
            g['edges'] = [e for e in g['edges'] if e['src'] in ids and e['dst'] in ids]
            if not secure:
                for n in g['nodes']:
                    for k in ('exposure', 'rule', 'why', 'bypasses_frontend'):
                        n['props'].pop(k, None)
            return g
        g = graph.load(conn(), request.args.get('host') or None, layers=tuple(set(layers) | {'storage'}))
        if 'manual' in layers and not request.args.get('host'):
            extra = infragraph.manual_nodes(conn())
            g['nodes'] += extra['nodes']
            known = {n['id'] for n in g['nodes']}
            g['edges'] += [e for e in extra['edges'] if e['dst'] in known]
        if 'scan' in layers and not request.args.get('host'):
            scan_extra = infragraph.scan_nodes(conn())
            by_id = {n['id']: n for n in g['nodes']}
            for sn in scan_extra['nodes']:
                if sn['id'] in by_id:
                    by_id[sn['id']]['props'] = {**by_id[sn['id']].get('props', {}), **sn.get('props', {})}
                else:
                    g['nodes'].append(sn)
                    by_id[sn['id']] = sn
            for se in scan_extra['edges']:
                if se['src'] in by_id and se['dst'] in by_id:
                    g['edges'].append(se)
        if not request.args.get('host'):
            apiviews.map_extra(conn(), g, layers)          # what platform API connections read, beside the scans: source api
        if 'storage' not in layers:           # the hosts everything hangs from stay, and the rest of storage goes
            g['nodes'] = [n for n in g['nodes'] if n['layer'] != 'storage' or n['kind'] == 'Host']
            ids = {n['id'] for n in g['nodes']}
            g['edges'] = [e for e in g['edges'] if e['src'] in ids and e['dst'] in ids]
        if not secure:
            for n in g['nodes']:
                for k in ('exposure', 'rule', 'why', 'bypasses_frontend'):
                    n['props'].pop(k, None)
        else:
            badges = infragraph.security_badges(conn())
            mounts = infragraph.mount_badges(conn())
            devices = netdevice.names(conn())
            for n in g['nodes']:
                if n['kind'] == 'Host' and n['label'] in devices:
                    n['props']['device'] = devices[n['label']]
                if n['kind'] == 'Host' and n['label'] in badges:
                    n['props']['security'] = badges[n['label']]
                elif n['kind'] == 'MountPoint' and (m := mounts.get(n.get('host'), {}).get(n['label'])):
                    n['props']['security'] = m
        return g

    @web.get('/api/map')
    @login_required
    def api_map():
        g = map_graph()
        return jsonify(mapexport.redact(g) if request.args.get('redact') == '1' else g)

    @web.get('/api/map/export')
    @login_required
    def api_map_export():
        fmt = request.args.get('format') or 'json'
        if fmt not in mapexport.FORMATS:
            raise ValueError('format is one of ' + ', '.join(mapexport.FORMATS))
        redacted = request.args.get('redact') == '1'
        g = mapexport.redact(map_graph()) if redacted else map_graph()
        mime, ext, render = mapexport.FORMATS[fmt]
        core.audit(conn(), actor(), 'map.export', 'ok', request.args.get('host') or None, {'format': fmt, 'redacted': redacted})
        return Response(render(g), mimetype=mime, headers={'Content-Disposition': f'attachment; filename="storageforge-map.{ext}"'})

    @web.get('/api/map/formats')
    @login_required
    def api_map_formats():
        return jsonify(formats=list(mapexport.FORMATS))

    def _visible(node_id):
        """An id is only worth answering if this account may see that layer."""
        g = map_graph()
        return g, next((n for n in g['nodes'] if n['id'] == node_id), None)

    @web.get('/api/map/node/<path:node_id>')
    @login_required
    def api_map_node(node_id):
        g, node = _visible(node_id)
        if not node:
            return jsonify(error='nothing with that id on the map'), 404
        names = {n['id']: n['label'] for n in g['nodes']}
        links = [{**e, 'src_label': names.get(e['src']), 'dst_label': names.get(e['dst'])} for e in g['edges'] if e['src'] == node_id or e['dst'] == node_id]
        return jsonify(node=node, edges=links, history=infragraph.history_of(conn(), node_id))

    @web.get('/api/map/edge')
    @login_required
    def api_map_edge():
        g = map_graph()
        edge = next((e for e in g['edges'] if e['src'] == request.args.get('src') and e['dst'] == request.args.get('dst') and e['rel'] == request.args.get('rel')), None)
        if not edge:
            return jsonify(error='no such link on the map'), 404
        return jsonify(edge=edge)

    @web.get('/api/map/exposure')
    @login_required
    def api_map_exposure():
        scope = request.args.get('scope') or 'all'
        if scope not in ('all', 'lan', 'vpn', 'any'):
            raise ValueError('scope is lan, vpn or any')
        names = [security.known_host(conn(), request.args['host'])] if request.args.get('host') else [r[0] for r in conn().all('SELECT hostname FROM hosts ORDER BY hostname')]
        forwards = netdevice.forwards(conn())
        reports = [exposure.host_report(netfacts.reading(conn(), n), inframeasure.reading(conn(), n), workloads.containers_of(conn(), n), n, forwards) for n in names]
        for r in reports:
            r['items'] = [i for i in r['items'] if i['level'] not in ('loopback', 'blocked') and exposure.in_scope(i['level'], scope)]
        return jsonify(scope=scope, hosts=reports)

    @web.get('/api/map/reach')
    @login_required
    def api_map_reach():
        a, b = request.args.get('from'), request.args.get('to')
        port = request.args.get('port') or ''
        if not a or not b or not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError('asks for from, to and a port')
        return jsonify(reach.query(reach.load(conn()), a, b, int(port), 'udp' if request.args.get('proto') == 'udp' else 'tcp'))

    @web.post('/api/map/whatif')
    @login_required
    def api_map_whatif():
        """Reads only: a draft plan against a copy of the facts."""
        return jsonify(whatif.run(conn(), json_body()))

    @web.get('/api/map/coverage')
    @login_required
    def api_map_coverage():
        return jsonify(coverage=infragraph.coverage(conn(), request.args.get('host') or None), warnings=infragraph.warnings(conn()), device_warnings=netdevice.warnings(conn()))

    @web.post('/api/map/stage')
    @login_required
    def api_map_stage():
        """A step from the map, added to a plan in Changes. It only sits in the database until someone applies it."""
        body = json_body()
        name = str(body.get('plan') or 'From the map').strip()[:80]
        new = body.get('tasks') or []
        plan_id = changes.stage(conn(), name, new, actor(), on_clash='append')
        core.audit(conn(), actor(), 'map.stage', 'ok', None, {'plan': plan_id, 'steps': len(new)})
        plan = changes.get_plan(conn(), plan_id)
        return jsonify(ok=True, plan_id=plan_id, tasks=len(plan.get('tasks') or []), check=changes.check(conn(), plan))

    @web.post('/api/map/placeholders/<path:node_id>/promote')
    @login_required
    @password_confirmed
    def api_map_promote(node_id):
        """Starts enrolling something only ever seen from elsewhere. A name proves nothing, so it goes through the normal first scan:
        host key confirmation, a bound key, and consent on that machine. Its edges turn solid when a scan holds its address."""
        rows = conn().all("SELECT label, props_json FROM graph_nodes WHERE node_id = :i", {'i': node_id})
        if rows:
            props = json.loads(rows[0][1] or '{}')
            label = props.get('ip') or rows[0][0]
        else:
            sn = next((n for n in infragraph.scan_nodes(conn())['nodes'] if n['id'] == node_id), None)
            if not sn:
                return jsonify(error='that is not a placeholder'), 404
            props = sn.get('props') or {}
            label = props.get('ip') or sn['label']
        if not props.get('placeholder'):
            return jsonify(error='that is not a placeholder'), 404
        address = label
        core.audit(conn(), actor(), 'map.promote', 'ok', address, {'node': node_id})
        return jsonify(ok=True, address=address, message=f'To add {address}: bind a key to it in Keys, then scan it. Its host key is shown for you to confirm, and its lines turn solid after the first scan.', next={'scan': address})

    @web.get('/api/map/manual')
    @login_required
    def api_map_manual():
        return jsonify(infragraph.manual_nodes(conn()))

    @web.post('/api/map/manual')
    @login_required
    @password_confirmed
    def api_map_manual_save():
        res = infragraph.save_manual(conn(), json_body(), actor())
        core.audit(conn(), actor(), 'map.manual.save', 'ok', None, {'id': res['id']})
        return jsonify(res)

    @web.delete('/api/map/manual/<int:manual_id>')
    @login_required
    @password_confirmed
    def api_map_manual_delete(manual_id):
        conn().execute('DELETE FROM map_manual WHERE id = :i', {'i': manual_id})
        core.audit(conn(), actor(), 'map.manual.delete', 'ok', None, {'id': manual_id})
        return jsonify(ok=True)

    @web.get('/api/map/annotations')
    @login_required
    def api_map_annotations():
        return jsonify(annotations=infragraph.annotations(conn()))

    @web.post('/api/map/annotations')
    @login_required
    def api_map_annotations_save():
        res = infragraph.save_annotation(conn(), json_body(), actor())
        core.audit(conn(), actor(), 'map.annotation.save', 'ok', None, {'id': res['id']})
        return jsonify(res)

    @web.delete('/api/map/annotations/<int:note_id>')
    @login_required
    def api_map_annotations_delete(note_id):
        conn().execute('DELETE FROM map_annotations WHERE id = :i', {'i': note_id})
        core.audit(conn(), actor(), 'map.annotation.delete', 'ok', None, {'id': note_id})
        return jsonify(ok=True)

    # ── designs ─────────────────────────────────────────────────────
    @web.get('/api/map/designs/migration-preview')
    @login_required
    def api_design_migration_preview():
        host = request.args.get('host', '').strip()
        if not host:
            raise ValueError('give host')
        return jsonify(mapdesign.migration_preview(conn(), host, perms=current_user.permissions))

    @web.put('/api/planner/infrastructure')
    @login_required
    def api_planner_infrastructure():
        body = json_body()
        host, design_id = body.get('host'), body.get('design_id')
        if not isinstance(host, str) or type(design_id) is not int or not isinstance(body.get('revision'), str):
            raise ValueError('provide a host, design id and revision')
        with conn().tx():
            if not mapdesign.edit_member(conn(), design_id, host, body['revision'], body.get('sections')):
                return jsonify(error='The saved host design changed. Reopen the preview and review its current settings.'), 409
            core.audit(conn(), actor(), 'planner.infrastructure.save', 'ok', host, {'design_id': design_id})
        return jsonify(ok=True)

    @web.get('/api/map/designs')
    @login_required
    def api_map_designs():
        return jsonify(designs=mapdesign.list_designs(conn()))

    @web.get('/api/map/designs/<int:design_id>')
    @login_required
    def api_map_design(design_id):
        return jsonify(mapdesign.get_design(conn(), design_id))

    @web.post('/api/map/designs')
    @login_required
    def api_map_design_save():
        res = mapdesign.save_design(conn(), json_body(), actor())
        core.audit(conn(), actor(), 'map.design.save', 'ok', None, {'name': res['name']})
        return jsonify(res)

    @web.delete('/api/map/designs/<int:design_id>')
    @login_required
    def api_map_design_delete(design_id):
        mapdesign.delete_design(conn(), design_id)
        core.audit(conn(), actor(), 'map.design.delete', 'ok', None, {'id': design_id})
        return jsonify(ok=True)

    @web.get('/api/map/designs/<int:design_id>/compare')
    @login_required
    def api_map_design_compare(design_id):
        d = mapdesign.get_design(conn(), design_id)
        return jsonify(name=d['name'], **mapdesign.compare(conn(), d['doc']))

    @web.post('/api/map/designs/<int:design_id>/stage')
    @login_required
    def api_map_design_stage(design_id):
        d = mapdesign.get_design(conn(), design_id)
        what = (request.args.get('what') or 'missing').strip().lower()
        if what not in ('missing', 'different'):
            raise ValueError('what must be missing or different')
        if what == 'different':
            body = json_body() if request.data else {}
            confirm = body.get('confirm') if isinstance(body, dict) and isinstance(body.get('confirm'), dict) else {}
            tasks = mapdesign.different_tasks(conn(), d['doc'], confirm=confirm)
            empty_msg = 'nothing in this design differs'
            name = f'Design diff: {d["name"]}'[:80]
        else:
            tasks = mapdesign.missing_tasks(conn(), d['doc'])
            empty_msg = 'nothing in this design is missing'
            name = f'Design: {d["name"]}'[:80]
        if not tasks:
            return jsonify(ok=True, plan_id=None, tasks=0, message=empty_msg)
        plan_id = changes.stage(conn(), name, tasks, actor())
        core.audit(conn(), actor(), 'map.design.stage', 'ok', None, {'plan': plan_id, 'steps': len(tasks), 'what': what})
        return jsonify(ok=True, plan_id=plan_id, tasks=len(tasks))

    @web.get('/api/map/designs/<int:design_id>/export')
    @login_required
    def api_map_design_export(design_id):
        d = mapdesign.get_design(conn(), design_id)
        target = request.args.get('target') or 'bash'
        plan = {'name': f'Design {d["name"]}', 'tasks': mapdesign.tasks_of(d['doc'])}
        if target == 'bash':
            text, ext, mime = changes.script(conn(), plan), 'sh', 'text/x-shellscript'
        elif target == 'ansible':
            text, ext, mime = changes.ansible(conn(), plan), 'yml', 'text/yaml'
        elif target == 'terraform':
            text, ext, mime = mapdesign.terraform(d['doc']), 'tf', 'text/plain'
        elif target == 'puppet':
            text, ext, mime = mapdesign.puppet(d['doc']), 'pp', 'text/plain'
        else:
            raise ValueError('target is bash, ansible, terraform or puppet')
        core.audit(conn(), actor(), 'map.design.export', 'ok', None, {'id': design_id, 'target': target})
        return ctx.download(text, f'design-{design_id}.{ext}', mime)

    @web.get('/api/map/snapshots')
    @login_required
    def api_map_snapshots():
        return jsonify(changes=infragraph.timeline(conn(), request.args.get('host') or None))

    @web.get('/api/map/views')
    @login_required
    def api_map_views():
        """Your own, and those someone chose to share. Nobody but its owner changes a view."""
        me = actor()
        views = [{'id': i, 'name': n, 'owner': o, 'mine': o == me, 'body': json.loads(b), 'updated_at': t} for i, n, o, b, t in conn().all('SELECT id, name, owner, body_json, updated_at FROM map_views ORDER BY name')]
        raw_def = conn().scalar("SELECT value_json FROM settings WHERE key = 'map.role_defaults'")
        defaults = json.loads(raw_def) if raw_def else {}
        role = getattr(current_user, 'role', None) or 'viewer'
        return jsonify(views=[v for v in views if v['mine'] or v['body'].get('shared') is True], defaults=defaults, default_view=defaults.get(role))

    @web.get('/api/map/views/defaults')
    @login_required
    def api_map_views_defaults():
        raw_def = conn().scalar("SELECT value_json FROM settings WHERE key = 'map.role_defaults'")
        defaults = json.loads(raw_def) if raw_def else {}
        return jsonify(defaults=defaults)

    @web.put('/api/map/views/defaults')
    @login_required
    def api_map_views_defaults_set():
        body = json_body()
        raw_def = conn().scalar("SELECT value_json FROM settings WHERE key = 'map.role_defaults'")
        defaults = json.loads(raw_def) if raw_def else {}
        for role, view_name in (body.get('defaults') or body).items():
            if not isinstance(role, str) or not role.strip():
                continue
            if view_name:
                defaults[role.strip()] = str(view_name).strip()[:80]
            else:
                defaults.pop(role.strip(), None)
        conn().execute("INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('map.role_defaults', :v, :t, :a) ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                       {'v': json.dumps(defaults), 't': int(time.time()), 'a': actor()[:60]})
        core.audit(conn(), actor(), 'map.view.defaults', 'ok', None, defaults)
        return jsonify(defaults=defaults)

    @web.get('/api/map/tile')
    @login_required
    def api_map_tile():
        g = map_graph()
        hosts = sum(1 for n in g['nodes'] if n['kind'] == 'Host')
        placeholders = sum(1 for n in g['nodes'] if (n.get('props') or {}).get('placeholder'))
        exposed = sum(1 for n in g['nodes'] if n['kind'] == 'Listener' and (n.get('props') or {}).get('exposure') == 'any')
        subnets = sum(1 for n in g['nodes'] if n['kind'] == 'Subnet')
        return jsonify(hosts=hosts, nodes=len(g['nodes']), edges=len(g['edges']), exposed=exposed, placeholders=placeholders, subnets=subnets)

    @web.post('/api/map/views')
    @login_required
    def api_map_views_save():
        body = json_body()
        name = str(body.get('name') or '').strip()[:80]
        if not name or any(c in name for c in '<>"`') or any(ord(c) < 32 for c in name):
            raise ValueError('a view needs a plain name')
        keep = {k: body.get(k) for k in ('layers', 'filter', 'positions', 'host', 'mode', 'group', 'layout', 'style_rules', 'shared', 'rules') if k in (body or {})}
        keep['shared'] = keep.get('shared') is True
        text = json.dumps(keep)
        if len(text) > 200_000:
            raise ValueError('that view is too large to save')
        taken = conn().scalar('SELECT owner FROM map_views WHERE name = :n', {'n': name})
        if taken is not None and taken != actor():       # names are unique across the site, so this says only that the name is in use
            return jsonify(error='someone else has a view with that name: choose another'), 409
        conn().execute("""INSERT INTO map_views (name, owner, body_json, updated_at) VALUES (:n, :o, :b, :t)
                          ON CONFLICT (name) DO UPDATE SET body_json = excluded.body_json, owner = excluded.owner, updated_at = excluded.updated_at""",
                       {'n': name, 'o': actor(), 'b': text, 't': int(time.time())})
        core.audit(conn(), actor(), 'map.view.save', 'ok', None, {'name': name})
        return jsonify(ok=True, name=name)

    @web.delete('/api/map/views/<int:view_id>')
    @login_required
    def api_map_views_delete(view_id):
        owner = conn().scalar('SELECT owner FROM map_views WHERE id = :i', {'i': view_id})
        if owner is None:
            return jsonify(error='no such view'), 404
        if owner != actor():
            return jsonify(error='only the person who saved a view can remove it'), 403
        conn().execute('DELETE FROM map_views WHERE id = :i', {'i': view_id})
        core.audit(conn(), actor(), 'map.view.delete', 'ok', None, {'id': view_id})
        return jsonify(ok=True)

    @web.get('/api/workloads')
    @login_required
    def api_workloads():
        host = request.args.get('host') or None
        out = apiviews.annotate_workloads(conn(), workloads.listing(conn(), host), host)   # the API beside the scan, compared
        if not host:          # the Xen Orchestra connections and TrueNAS appliances a VM can be made or seeded through (CT-09)
            from . import steps_truenas, steps_xo
            out['makers'] = steps_xo.makers(conn())
            out['truenas_makers'] = steps_truenas.makers(conn())
        return jsonify(out)

    @web.get('/api/workloads/libvirt')
    @login_required
    def api_workloads_libvirt():
        return jsonify(hosts=workloads.libvirt_of(conn(), request.args.get('host') or None))

    @web.get('/api/network')
    @login_required
    def api_network():
        name = must_host()
        return jsonify(host=name, network=netfacts.reading(conn(), name))

    @web.get('/api/firewall')
    @login_required
    def api_firewall():
        name = must_host()
        m = inframeasure.reading(conn(), name)
        return jsonify(host=name, firewall=(m or {}).get('firewall'), measured_at=(m or {}).get('measured_at'), stale=(m or {}).get('stale'))

    @web.get('/api/exposure')
    @login_required
    def api_exposure():
        names = [security.known_host(conn(), request.args['host'])] if request.args.get('host') else [r[0] for r in conn().all('SELECT hostname FROM hosts ORDER BY hostname')]
        forwards = netdevice.forwards(conn())
        return jsonify(hosts=[exposure.host_report(netfacts.reading(conn(), n), inframeasure.reading(conn(), n), workloads.containers_of(conn(), n), n, forwards) for n in names])

    @web.post('/api/infra/measure')
    @login_required
    @password_confirmed
    def api_infra_measure():
        wanted = json_body().get('host')
        if netdevice.is_device(conn(), str(wanted or '')):       # a device is read as a device: it takes no signed run
            res = netdevice.read(db, conn(), wanted, actor())
            res['host'] = res.pop('device')
            core.audit(conn(), actor(), 'infra.measure', 'ok' if res.get('ok') else 'failed', res['host'], {})
            core.alerts_wake.set()
            return jsonify(res), 200 if res.get('ok') else 409
        res = inframeasure.measure(db, conn(), wanted, actor())
        core.audit(conn(), actor(), 'infra.measure', 'ok' if res.get('ok') else 'failed', res.get('host'), {'run_id': res.get('run_id')})
        core.alerts_wake.set()
        return jsonify(res), 200 if res.get('ok') else 409

    # StorageForge's own WireGuard network (sfnetwork.py). Nothing here reaches a host: what changes one is the plan, run like any other
    sfnetwork.carry(db)          # and from here on this server's own SSH connections go over it where the readings confirm they can
    @web.get('/api/sfnet')
    @login_required
    def api_sfnet():
        return jsonify(sfnetwork.status(conn()))

    @web.post('/api/sfnet')
    @login_required
    @password_confirmed
    def api_sfnet_create():
        body = json_body()
        network = sfnetwork.create(conn(), actor(), str(body.get('range') or '').strip() or None, str(body.get('topology') or 'mesh'))
        core.audit(conn(), actor(), 'sfnet.create', 'ok', network['range'], {'topology': network['topology'], 'port': network['port']})
        return jsonify(sfnetwork.status(conn()))

    @web.post('/api/sfnet/members')
    @login_required
    @password_confirmed
    def api_sfnet_join():
        body = json_body()
        member = sfnetwork.join(conn(), body.get('host'), actor(), body.get('endpoint') or None, body.get('hub') is True, body.get('reachable') is not False)
        core.audit(conn(), actor(), 'sfnet.join', 'ok', member['host'], {'address': member['address'], 'endpoint': member['endpoint'], 'hub': member['hub']})
        return jsonify(member)

    @web.post('/api/sfnet/members/remove')
    @login_required
    @password_confirmed
    def api_sfnet_leave():
        member = sfnetwork.leave(conn(), json_body().get('host'), actor())
        core.audit(conn(), actor(), 'sfnet.leave', 'ok', member['host'], {'address': member['address']})
        return jsonify(member)

    @web.post('/api/sfnet/members/rotate')
    @login_required
    @password_confirmed
    def api_sfnet_rotate():
        body = json_body()
        cancel = body.get('cancel') is True
        member = sfnetwork.rotate(conn(), body.get('host'), actor(), cancel)
        core.audit(conn(), actor(), 'sfnet.rotate.cancel' if cancel else 'sfnet.rotate', 'ok', member['host'], {'address': member['address'], 'key': (member['public_key'] or '')[:12]})
        return jsonify(member)

    @web.post('/api/sfnet/controller')
    @login_required
    @password_confirmed
    def api_sfnet_controller():
        body = json_body()
        if 'on' in body:
            # the controller runs on a member and uses that host's interface; "on": null takes that back
            member = sfnetwork.controller_on(conn(), body['on'] or None, actor())
            core.audit(conn(), actor(), 'sfnet.controller.on', 'ok', member['host'] or '', {})
            return jsonify(member)
        # the controller as a member of its own: nothing is made yet, the link is asked by the apply below
        member = sfnetwork.join_controller(conn(), actor(), body.get('endpoint') or None, body.get('hub') is True)
        core.audit(conn(), actor(), 'sfnet.join', 'ok', member['host'], {'address': member['address'], 'endpoint': member['endpoint'], 'hub': member['hub'], 'controller': True})
        return jsonify(member)

    @web.post('/api/sfnet/controller/apply')
    @login_required
    @password_confirmed
    def api_sfnet_controller_apply():
        # the link gets the preshared keys of the controller's pairs, released from the vault for it
        done = sfnetwork.apply_controller(conn(), actor(), lambda: Vault(db, conn()).unlock())
        core.audit(conn(), actor(), 'sfnet.controller.apply', 'ok', sfnetwork.sfcontroller.NAME, done)
        return jsonify(done)

    @web.post('/api/sfnet/plan')
    @login_required
    def api_sfnet_plan():
        # a pair of peers without its preshared key gets one in the vault first: the plan names it, and its apply sends it
        made = sfnetwork.plan(conn(), actor(), lambda: Vault(db, conn()).unlock())
        core.audit(conn(), actor(), 'sfnet.plan', 'ok', str(made['plan_id'] or ''), {'tasks': made['tasks']})
        return jsonify(made)

    @web.post('/api/sfnet/psk')
    @login_required
    @password_confirmed
    def api_sfnet_psk():
        """{host?}: new preshared keys for every pair of peers, or every pair of one member, made at the next plan, which stages both ends."""
        body = json_body()
        done = sfnetwork.renew_psk(conn(), actor(), body.get('host') or None)
        core.audit(conn(), actor(), 'sfnet.psk.renew', 'ok', str(body.get('host') or ''), {'pairs': len(done['pairs'])})
        return jsonify(done)

    @web.get('/api/sfnet/directory')
    @login_required
    def api_sfnet_directory():
        cached = sfnetwork.cached_directory(conn())
        if request.args.get('script'):
            if 'plans.scripts' not in current_user.permissions:
                abort(403, description='needs plans.scripts')
            if not cached or not cached.get('signer_public'):
                return jsonify(error='sign the directory first before downloading a roaming-peer pull script'), 400
            # the controller's public copy first (a roaming peer has no session), then any mirror named with ?mirror=, then the
            # copy the peer holds (the script adds that itself). The signer key is pinned in the script, so a mirror can lie only by
            # not answering
            raw = [request.args.get('url') or ''] + request.args.getlist('mirror')
            mirrors = [u.strip() for u in raw if u.strip()]
            if any(not re.fullmatch(r'https?://[^\s\'"`$\\]{1,500}', u) for u in mirrors):
                raise ValueError('a mirror is an http:// or https:// URL')
            base = (alerts.settings(conn()).get('report_url') or request.url_root).rstrip('/') + '/sfnet/directory.json'
            script = sfnet.mirror_pull_script(mirrors if request.args.get('url') else [base] + mirrors, [cached['signer_public']], iface=sfnet.INTERFACE,
                                              mldsa_signers=[cached['signer_mldsa87']] if cached.get('signer_mldsa87') else [],
                                              require_pq=request.args.get('require_pq') == '1')
            return ctx.download(script, 'sfnet-directory-pull.sh')
        if cached:
            return jsonify(cached)
        network = sfnetwork.load(conn())
        if network is None:
            return jsonify(directory=None, signed=False)
        return jsonify(directory=sfnet.directory_payload(network), signed=False)

    @web.post('/api/sfnet/directory')
    @login_required
    @password_confirmed
    def api_sfnet_directory_sign():
        """{ttl: seconds, public: bool}: sign the directory as it stands, for an hour to 30 days. public lets anyone fetch its signed
        fields from /sfnet/directory.json, which a roaming peer's pull script reads."""
        c = conn()
        body = json_body()
        try:
            ttl = int(body.get('ttl') or 86400)
        except (TypeError, ValueError):
            raise ValueError('ttl is a number of seconds') from None
        ttl = max(sfnetwork.TTL[0], min(sfnetwork.TTL[1], ttl))
        with Vault(db, c).unlock() as v:
            signer = deploy._signer(v)
            pub = v.public_key(deploy.SIGNING_KEY)
            pq_pub = deploy.ensure_pq_key(v)          # the directory is signed with the ML-DSA-87 twin too
            rec = sfnetwork.sign_directory(c, signer, pub, pq=pqsign.twin_signer(v, deploy.SIGNING_KEY), pq_public=pq_pub, ttl=ttl, actor=actor(),
                                           public=body.get('public') is True)
        core.audit(c, actor(), 'sfnet.directory.sign', 'ok', str(rec['directory']['seq']), {'expires': rec['directory']['expires'], 'public': rec['public']})
        return jsonify(rec)

    @web.post('/api/sfnet/directory/plan')
    @login_required
    def api_sfnet_directory_plan():
        made = sfnetwork.directory_plan(conn(), actor())
        core.audit(conn(), actor(), 'sfnet.directory.plan', 'ok', str(made['plan_id'] or ''), {'tasks': made['tasks']})
        return jsonify(made)

    # No session: a roaming peer fetches this with curl. Only the signed text, its signature and the namespace, and only when the
    # directory was signed to be published; the peer checks the signature against the key pinned in its pull script.
    @web.get('/sfnet/directory.json')
    @ctx.limiter.limit('30 per minute')
    def sfnet_directory_public():
        rec = sfnetwork.public_record(conn())
        if rec is None:
            return jsonify(error='no published SFNet directory'), 404
        resp = jsonify(rec)
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    # Desktop profiles (desktop.py): kept here, written to hosts by the desktop-profile plan step and by nothing else
    @web.get('/api/desktop/profiles')
    @login_required
    def api_desktop_profiles():
        return jsonify(profiles=sorted(desktop.profiles(conn()).values(), key=lambda p: p['name'].lower()), compositors=list(desktop.COMPOSITORS))

    @web.put('/api/desktop/profiles/<name>')
    @login_required
    def api_desktop_profile_save(name):
        body = json_body()
        if str(body.get('name') or name) != name:
            raise ValueError('the name in the profile is not the one in the address')
        saved = desktop.save(conn(), body | {'name': name}, actor())
        core.audit(conn(), actor(), 'desktop.profile.save', 'ok', saved['name'], {'binds': len(saved['binds']), 'rules': len(saved['rules']), 'displays': len(saved['displays']), 'hosts': sorted(saved['hosts'])})
        return jsonify(saved)

    @web.delete('/api/desktop/profiles/<name>')
    @login_required
    def api_desktop_profile_delete(name):
        desktop.delete(conn(), name, actor())
        core.audit(conn(), actor(), 'desktop.profile.delete', 'ok', name, {})
        return jsonify(ok=True)

    @web.get('/api/desktop/profiles/<name>/render')
    @login_required
    def api_desktop_profile_render(name):
        text = desktop.render(desktop.get(conn(), name), request.args.get('compositor', ''), request.args.get('host') or None)
        return Response(text, mimetype='text/plain')

    @web.post('/api/desktop/render')
    @login_required
    def api_desktop_render():
        """A profile as it is in the form, not yet saved, as the text a compositor would get."""
        body = json_body()
        return Response(desktop.render(body.get('profile'), str(body.get('compositor') or ''), body.get('host') or None), mimetype='text/plain')

    # A second system beside the first (osoffer.py): what a host has room for, read from the index, and plans that are saved and not run
    @web.get('/api/os-install/offer')
    @login_required
    def api_os_install_offer():
        return jsonify(osoffer.offer(conn(), keys='keys.view' in current_user.permissions))

    @web.post('/api/os-install/plan')
    @login_required
    def api_os_install_plan():
        body = json_body()
        made = osoffer.stage(conn(), body, actor())
        core.audit(conn(), actor(), 'osinstall.plan', 'ok', str(body.get('host') or ''), {'kind': body.get('kind') or 'install', 'system': str(body.get('name') or '')[:64], 'plans': [p['plan_id'] for p in made['plans']]})
        return jsonify(made), 201

    @web.get('/api/infra/settings')
    @login_required
    def api_infra_settings():
        return jsonify(off=inframeasure.off_hosts(conn()))

    @web.post('/api/infra/settings')
    @login_required
    @password_confirmed
    def api_infra_settings_set():
        body = json_body()
        res = inframeasure.set_off(conn(), body.get('host'), body.get('off') is True, actor())
        core.audit(conn(), actor(), 'infra.settings', 'ok', res['host'], {'off': res['off']})
        return jsonify(res)
