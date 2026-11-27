"""Web routes: cloud-init templates (cloudinit_store.py, design 2026-11-26-cloud-init-templates, CT-02).

Under /api/cloudinit, not /api/workloads, where every read takes workloads.view. Reading, previewing and making a body from a filled
VM step (from-step, for the Workloads page's Make a template from this VM, CT-11) take plans.view; saving and
removing take cloudinit.edit, and saving a template whose commands, files, extra block or keyed sudo user run as root on every VM made
from it takes hosts.command as well (permissions.py, the owner's answer 8). A template only shapes a VM step when a plan is saved, so
nothing here runs on a host or asks for a fresh password. Saves and removes are audited with the name, the version and the hash, never
the body."""
from __future__ import annotations

from flask import jsonify, request
from flask_login import login_required

from . import cloudinit, cloudinit_store as store


def register(web, ctx):
    core, conn, actor, need, json_body = ctx.core, ctx.conn, ctx.actor, ctx.need, ctx.json_body

    def who() -> str:
        """The account's name as a person reads it: the audit log keeps the 'web:' that says how they came in."""
        return actor().removeprefix('web:')

    def number(value, what: str) -> int:
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise ValueError(f'{what} must be the number of a version') from None
        if n < 1:
            raise ValueError(f'{what} must be the number of a version')
        return n

    def refused(exc: cloudinit.TemplateError):
        return jsonify(error=str(exc), problems=exc.problems), 400

    @web.get('/api/cloudinit/templates')
    @login_required
    def api_cloudinit_templates():
        return jsonify(templates=store.listing(conn(), removed=request.args.get('removed') in ('1', 'true')),
                       fields=list(cloudinit.BODY_FIELDS), limits=cloudinit.LIMITS, targets=list(cloudinit.TARGETS),
                       template_targets=list(cloudinit.TEMPLATE_TARGETS), kinds=list(cloudinit.KINDS),
                       max_templates=store.MAX_TEMPLATES, max_versions=store.MAX_VERSIONS)

    @web.get('/api/cloudinit/templates/<name>')
    @login_required
    def api_cloudinit_template(name):
        v = request.args.get('version')
        return jsonify(store.get(conn(), name, number(v, 'version') if v else None))

    @web.get('/api/cloudinit/templates/<name>/compare')
    @login_required
    def api_cloudinit_template_compare(name):
        return jsonify(store.compare(conn(), name, number(request.args.get('a'), 'a'), number(request.args.get('b'), 'b')))

    @web.route('/api/cloudinit/templates/<name>', methods=['PUT', 'DELETE'])
    @login_required
    def api_cloudinit_template_write(name):
        c = conn()
        if request.method == 'DELETE':
            v = request.args.get('version')
            if v:
                res = store.delete_version(c, name, number(v, 'version'))
                core.audit(c, actor(), 'cloudinit.template.remove', 'ok', None, {'name': res['name'], 'version': res['version']})
                return jsonify(res)
            res = store.remove(c, name, who())
            core.audit(c, actor(), 'cloudinit.template.remove', 'ok', None, {'name': res['name']})
            return jsonify(res)
        body = json_body()
        if not isinstance(body.get('template'), dict):
            return jsonify(error='give the template as an object of its fields'), 400
        try:
            checked, _ = cloudinit.check(body['template'])
            if store.root_parts(checked):
                need('hosts.command')        # these run as root on every VM later made from the template, by anyone
            res = store.save(c, name, body['template'], who(), body.get('note') or '')
        except cloudinit.TemplateError as exc:
            return refused(exc)
        core.audit(c, actor(), 'cloudinit.template.save', 'ok', None, {'name': res['name'], 'version': res['version'], 'sha256': res['sha256']})
        return jsonify(res)

    @web.post('/api/cloudinit/render')
    @login_required
    def api_cloudinit_render():
        b = json_body()
        tpl = b.get('template')
        if tpl is not None and not isinstance(tpl, dict):
            return jsonify(error='give the template as an object of its fields'), 400
        try:
            return jsonify(store.preview(conn(), name=b.get('name') or None, version=number(b['version'], 'version') if b.get('version') else None,
                                         template=tpl, target=str(b.get('target') or 'vm-create'), values=b.get('values'), vm=b.get('vm')))
        except cloudinit.TemplateError as exc:
            return refused(exc)

    @web.post('/api/cloudinit/from-step')
    @login_required
    def api_cloudinit_from_step():
        # Make a template from this VM: a body of what a filled VM step says beyond its login, for the editor to open. Saves nothing
        b = json_body()
        return jsonify(store.from_step(str(b.get('type') or ''), b.get('params') if 'params' in b else {}))
