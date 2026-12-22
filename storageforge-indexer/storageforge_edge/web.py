"""The page and the API behind it: the overview, nodes, bundles, tokens, resources, the edge network, plans, the audit log, settings
and the crypto inventory. The nodes' own API (/api/v1/...) is app.py's. Who is asking is Authelia's answer, passed on by the reverse proxy
(access.py); the controller has no sign-in of its own.

**Default deny.** Every route is registered with what it needs (kept in app.extensions['sfedge_needs']):

    public    anyone who reaches it: the page's files, the brand's images, the licences page
    key       a scoped DNS API key, from a private network only (pdnsapi.py: the PowerDNS-compatible API)
    view, audit, change, settings   a permission of the role the user's Authelia groups map to (access.PERMISSIONS)
    node      a node's signed request (app.py)

A request to a route with nothing registered is refused, and so is every request, to any route, that carries identity headers from
an address that is not the trusted proxy (tests/test_edge_access.py walks every route for every role and for spoofed headers).

**CSRF.** The identity is Authelia's session cookie, which the browser sends with any request to the domain. A request that changes
something is refused when the browser says it came from another site (Sec-Fetch-Site, else Origin), and it must be JSON, which a page
on another site cannot send without the browser asking first, as the main controller does (server.same_origin_only).

**Re-confirm.** Applying a plan needs a fresh second factor: a TOTP code or a security key's assertion, which the controller hands to
Authelia's own second-factor API with the user's Authelia session (authelia.Elevation). Each one Authelia does not take is in the
audit chain, and is counted: 5 a minute and 20 an hour per user, on top of Authelia's own regulation.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from urllib.parse import urlsplit

from flask import abort, g, jsonify, request

from storageforge_index import __version__

from . import (access, authelia, brand, compile_nginx, compile_workers, devicedns, easypublish, edgedevices, edgedns, edgeexits, edgelogin, edgenet,
               edgepath, edgepolicy, edgesites, edgevisitors, edgeworkers, exithealth, inventory, monitor, plans, resourceexits, sitedns, store, tls)

STATIC = Path(__file__).resolve().parent / 'static'
RECONFIRM_LIMIT = '5 per minute; 20 per hour'
SECURITY_HEADERS = {
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin', 'Cache-Control': 'no-store',
}
CHANGING = ('POST', 'PUT', 'PATCH', 'DELETE')
FILES = {'/': ('edge.html', 'text/html'), '/edge.js': ('edge.js', 'text/javascript'), '/edge.css': ('edge.css', 'text/css'),
         '/shell.css': ('shell.css', 'text/css'), '/shell.js': ('shell.js', 'text/javascript'),
         '/licences': ('licences.html', 'text/html'), '/worldmap.json': ('worldmap.json', 'application/json')}
SIGN_OUT = '/authelia/logout'
SIGN_OUT_API = '/authelia/api/logout'          # Authelia's own: POST ends the session; the page calls it after the idle sign-out


def install(app, ctl, limiter, trusted: access.Trusted) -> None:
    needs: dict[str, str] = app.extensions.setdefault('sfedge_needs', {})

    def route(rule: str, need: str, methods=('GET',)):
        def wrap(view):
            needs[view.__name__] = need
            return app.route(rule, methods=list(methods), endpoint=view.__name__)(view)
        return wrap

    def conn():
        if 'conn' not in g:
            g.conn = store.connect(ctl.db_path)
        return g.conn

    @app.teardown_appcontext
    def close(_exc):
        c = g.pop('conn', None)
        if c is not None:
            c.close()

    def body() -> dict:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400, description='send a JSON object')
        return data

    def actor() -> str:
        return f'authelia:{g.user["username"]}'

    def client() -> str:
        return access.client_address(request.remote_addr, request.headers, trusted)

    # ── every request ────────────────────────────────────────────────
    def same_site() -> bool:
        fetch, origin = request.headers.get('Sec-Fetch-Site'), request.headers.get('Origin')
        if fetch:
            return fetch in ('same-origin', 'none')
        if not origin:
            return True
        o, h = urlsplit(origin), urlsplit(f'//{request.host}')
        return o.scheme == 'https' and o.hostname == h.hostname and (o.port or 443) == (h.port or 443)

    @app.before_request
    def gate():
        try:
            g.user = access.identity(request.remote_addr, request.headers, trusted, access.mapping(conn()))
        except access.AccessError as exc:
            return jsonify(error=f'refused: {exc}'), 403
        if request.endpoint is None:
            return None                                   # Flask answers 404 or 405
        need = needs.get(request.endpoint)
        if need is None:
            return jsonify(error='refused: nothing is allowed here unless a rule says so'), 403
        if need in ('node', 'public', 'key'):
            return None                                   # a node's signature, or a DNS API key (pdnsapi.py), is checked by the route
        if request.method in CHANGING:
            if not same_site():
                return jsonify(error='this request came from another site'), 403
            if not request.is_json:
                return jsonify(error='send JSON (Content-Type: application/json)'), 415
        if not g.user:
            return jsonify(error='sign in required', signin=True), 401
        if not g.user['role']:
            return jsonify(error='your account is in no group that is given a role here'), 403
        if need not in g.user['permissions']:
            return jsonify(error=f'your account ({g.user["role"]}) may not do this'), 403
        return None

    @app.after_request
    def headers(resp):
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        resp.headers['Cache-Control'] = 'no-store'        # nothing here is cached, the page included
        return resp

    # ── the page ─────────────────────────────────────────────────────
    def page_file():
        name, mimetype = FILES[request.url_rule.rule]
        return app.response_class((STATIC / name).read_bytes(), mimetype=mimetype)

    for rule in FILES:
        endpoint = 'page_' + (rule.strip('/').replace('.', '_') or 'index')
        needs[endpoint] = 'public'
        app.add_url_rule(rule, endpoint, page_file)

    @route('/brand.json', 'public')
    def brand_json():
        return jsonify(brand.public(conn()))

    @route('/brand/logo', 'public')
    def brand_logo():
        logo = brand.get(conn())['logo']
        if not logo:
            return jsonify(error='no logo is set'), 404
        return app.response_class(logo, mimetype='image/png')

    @route('/favicon.ico', 'public')
    def brand_favicon():
        fav = brand.get(conn())['favicon'] or brand.ico_of_png(brand.transparent_png(16))
        return app.response_class(fav, mimetype='image/png' if fav.startswith(brand.PNG_MAGIC) else 'image/x-icon')

    # ── who is asking ────────────────────────────────────────────────
    @route('/api/whoami', 'view')
    def api_whoami():
        u = g.user
        return jsonify(username=u['username'], name=u['name'], email=u['email'], groups=u['groups'], role=u['role'],
                       permissions=u['permissions'], sign_out=SIGN_OUT, sign_out_api=SIGN_OUT_API,
                       idle_minutes=authelia.idle_minutes(conn()))

    # ── what the controller holds ────────────────────────────────────
    def cert_info():
        try:
            return tls.info(ctl.tls_dir)
        except (OSError, tls.TlsError):
            return None

    @route('/api/status', 'view')
    def api_status():
        # Poll counts without loading manifests, verifying the audit chain or fetching plan diffs.
        c = conn()
        return jsonify(
            waiting=c.execute("SELECT count(*) FROM edge_plans WHERE state = 'planned'").fetchone()[0],
            alerts=c.execute("SELECT count(*) FROM edge_alerts WHERE cleared_at IS NULL").fetchone()[0],
            dns=c.execute("SELECT count(*) FROM edge_domains WHERE coalesce(sync_error, '') <> '' "
                          "OR coalesce(drift_json, '') NOT IN ('', '[]', 'null')").fetchone()[0],
            exits=c.execute("SELECT count(DISTINCT h.exit) FROM edge_exit_health h JOIN edge_resource_exits r "
                            "USING (exit, resource) WHERE h.state = 'down' AND r.role <> 'drain'").fetchone()[0])

    @route('/api/overview', 'view')
    def api_overview():
        c = conn()
        nodes = ctl.nodes(c)
        bundles = c.execute('SELECT node, serial, created_at, created_by, length(manifest) FROM edge_bundles ORDER BY created_at DESC, serial DESC LIMIT 20').fetchall()
        ok, n, bad = ctl.verify_audit(c)
        return jsonify(version=__version__, fingerprint=ctl.fingerprint, tls=cert_info(), nodes=nodes,
                       last_pull=max((x['last_pull'] or 0 for x in nodes), default=0) or None,
                       last_backup=json.loads(store.get_setting(c, 'last_backup') or '{}').get('at'),
                       bundles=[{'node': r[0], 'serial': r[1], 'created_at': r[2], 'created_by': r[3], 'bytes': r[4]} for r in bundles],
                       resources=c.execute('SELECT count(*) FROM edge_resources').fetchone()[0],
                       plans_waiting=c.execute("SELECT count(*) FROM edge_plans WHERE state = 'planned'").fetchone()[0],
                       audit={'ok': ok, 'entries': n, 'first_bad': bad})

    @route('/api/tokens', 'view')
    def api_tokens():
        now = int(time.time())
        rows = conn().execute('SELECT name, kind, replace_node, created_at, created_by, expires_at, used_at FROM edge_tokens '
                              'ORDER BY created_at DESC LIMIT 200').fetchall()
        return jsonify(tokens=[{'name': r[0], 'kind': r[1], 'replace': bool(r[2]), 'created_at': r[3], 'created_by': r[4], 'expires_at': r[5],
                                'used_at': r[6], 'state': 'used' if r[6] else 'expired' if r[5] <= now else 'open'} for r in rows])

    @route('/api/resources', 'view')
    def api_resources():
        rows = conn().execute('SELECT name FROM edge_resources ORDER BY name').fetchall()
        c = conn()
        out = []
        for (rname,) in rows:
            rrow = edgeexits.resource_row(c, rname)
            out.append({'name': rname, **plans.current(c, f'resource:{rname}'), **plans.current(c, f'route:{rname}'),
                        'exit_list': resourceexits.exits_of(c, rname), 'dns_pinned': bool(rrow['dns_pinned']),
                        'pin_set': bool(rrow['pin_configured']), 'pin_ttl': rrow['pin_ttl'], 'pin_label': rrow['pin_label'],
                        'dns_exits': (exithealth.last_set(c, rname) or {}).get('exits'),
                        'targets': edgesites.targets(c, resource=rname)})
        return jsonify(resources=out,
                       exits=[n for (n,) in c.execute("SELECT name FROM edge_nodes WHERE kind = 'exit' ORDER BY name").fetchall()],
                       roles=list(resourceexits.ROLES))

    @route('/api/publish', 'view')
    def api_publish():
        # what the one form for a new resource starts from (easypublish.py)
        return jsonify(easypublish.options(ctl, conn(), g.user['permissions']))

    @route('/api/exits', 'view')
    def api_exits():
        c = conn()
        exits = []
        for x in exithealth.exits_view(c):
            rs = edgepolicy.rules_of(c, edgepolicy.exit_scope(x['name']))
            exits.append({**x, 'policy': {'rules': len(rs), 'summary': edgepolicy.layer_summary(rs, edgepolicy.exit_scope(x['name'])),
                                          'permissions': edgepolicy.node_permissions(c, x['name'], 'exit')}})
        return jsonify(exits=exits, settings=exithealth.settings(c), now=int(time.time()))

    @route('/api/policy', 'view')
    def api_policy():
        return jsonify(edgepolicy.overview(conn()))

    @route('/api/rules/<name>', 'view')
    def api_rules(name: str):
        c = conn()
        res = edgeexits.resource_row(c, name)
        if not res:
            return jsonify(error='no such resource'), 404
        rules = edgeexits.rules_of(c, name)
        exits = resourceexits.names_of(c, name)
        sites = sorted({t['site'] for t in edgesites.targets(c, resource=name)})
        layers = []
        for scope in (edgepolicy.MASTER_SCOPE, *[edgepolicy.exit_scope(e) for e in exits], *[edgepolicy.site_scope(s) for s in sites]):
            lr = edgepolicy.rules_of(c, scope)
            if lr:
                layers.append({'scope': scope, 'label': edgepolicy.scope_label(scope), 'rules': lr,
                               'text': [edgeexits.rule_text(r) for r in lr], 'summary': edgepolicy.layer_summary(lr, scope)})
        return jsonify(resource=name, kind=edgeexits.kind_of(c, name), login=res['login'], rules=rules,
                       audience=res['audience'], domain=res['domain'], exits=exits, sites=sites,
                       pin={'set': bool(res['pin_configured']), 'ttl': res['pin_ttl'], 'label': res['pin_label']},
                       policy_layers=layers, routing_blocks=edgepolicy.routing_blocks_for_resource(c, name),
                       text=[edgeexits.rule_text(r) for r in rules], access=compile_nginx.access_summary(rules, res['login']),
                       findings=edgeexits.findings(c, name), lists=sorted(edgeexits.lists_of(c)))

    # ── edge functions (edgeworkers.py): their code is shown to whoever may view, as rules are; never a secret in it ──
    @route('/api/workers', 'view')
    def api_workers():
        c = conn()
        http = [r for (r,) in c.execute('SELECT name FROM edge_resources ORDER BY name').fetchall() if edgeexits.kind_of(c, r) == 'http']
        return jsonify(workers=edgeworkers.listing(c), resources=http, runtime=edgeworkers.runtime(c),
                       limits={'bytes': compile_workers.MAX_WORKER_BYTES, 'modules': compile_workers.MAX_MODULES,
                               'outbound': compile_workers.MAX_OUTBOUND, 'timeout_ms': compile_workers.TIMEOUT_MS,
                               'memory_mb': compile_workers.MEMORY_MB, 'types': compile_workers.TYPES, 'fails': compile_workers.FAILS})

    @route('/api/workers/<name>', 'view')
    def api_worker(name: str):
        d = edgeworkers.detail(conn(), name)
        return (jsonify(d), 200) if d else (jsonify(error='no such worker'), 404)

    @route('/api/workers/<name>/versions/<int:version>', 'view')
    def api_worker_version(name: str, version: int):
        d = edgeworkers.version_definition(conn(), name, version)
        return (jsonify(name=name, version=version, definition=d), 200) if d else (jsonify(error='no such version'), 404)

    @route('/api/worker-logs', 'view')
    def api_worker_logs():
        return jsonify(logs=edgeworkers.logs(conn(), request.args.get('resource') or None, request.args.get('exit') or None,
                                             request.args.get('limit', 200, type=int) or 200))

    @route('/api/lists', 'view')
    def api_lists():
        c = conn()
        return jsonify(lists=[{'name': k, **v, 'used_by': edgeexits.used_by(c, k)} for k, v in sorted(edgeexits.lists_full(c).items())])

    @route('/api/devices', 'view')
    def api_devices():
        c = conn()
        days = min(max(request.args.get('days', edgevisitors.KEEP_DAYS, type=int) or 1, 1), edgevisitors.KEEP_DAYS)
        exits = [n for (n,) in c.execute("SELECT name FROM edge_nodes WHERE kind = 'exit' ORDER BY name").fetchall()]
        return jsonify(**edgedevices.listing(c, days=days), exits=exits, unseen_days=monitor.thresholds(c)['device_unseen_days'],
                       now=int(time.time()), admin_page=edgedevices.admin_on(c),
                       admin_name=f'{edgedevices.private_name(edgedevices.ADMIN)}:{edgedevices.ADMIN_PORT}',
                       dns=devicedns.listing(c))

    @route('/api/dns-names', 'audit')
    def api_dns_names():
        # the names the remote devices asked, only where an exit's log_names is on: as the audit log, for those who read it
        kind = 'site' if request.args.get('kind') == 'site' else 'exit'       # a site's LAN only when asked for, never mixed in
        return jsonify(names=devicedns.names(conn(), request.args.get('device') or None, request.args.get('limit', 200, type=int) or 200, kind))

    @route('/api/sites', 'view')
    def api_sites():
        c = conn()
        sites = []
        for s in edgesites.listing(c):
            rs = edgepolicy.rules_of(c, edgepolicy.site_scope(s['name']))
            sites.append({**s, 'policy': {'rules': len(rs), 'summary': edgepolicy.layer_summary(rs, edgepolicy.site_scope(s['name'])),
                                          'permissions': edgepolicy.node_permissions(c, s['name'], 'site')}})
        return jsonify(sites=sites, targets=edgesites.targets(c))

    @route('/api/site-dns', 'view')
    def api_site_dns():
        return jsonify(**sitedns.listing(conn()))

    @route('/api/site-dns/<site>/setup', 'view')
    def api_site_dns_setup(site):
        # what the LAN's devices and DHCP are set to, with no token; the connector's own authority is checked and pinned here
        c = conn()
        if not sitedns.of(c, site)['on'] or not sitedns._is_site(c, site):
            return jsonify(error=f'no site {site[:63]} with its DNS on'), 404
        with store.tx(c):
            return jsonify(**sitedns.setup(c, site))

    @route('/api/net', 'view')
    def api_net():
        return jsonify(edgenet.status(conn()))

    @route('/api/net/paths', 'view')
    def api_net_paths():
        # measured only: each node's path probe, the matrix, and which pairs would go through a relay; nothing is switched
        return jsonify(edgepath.paths(conn()))

    @route('/api/crypto', 'view')
    def api_crypto():
        return jsonify(inventory.inventory(ctl, conn()))

    @route('/api/settings', 'view')
    def api_settings():
        c = conn()
        return jsonify(url=ctl.public_url(c), domain=store.get_setting(c, 'domain'), role_groups=access.mapping(c),
                       brand=brand.public(c), tls=cert_info(), sign_out=SIGN_OUT, acme=edgeexits.acme(c), idle_minutes=authelia.idle_minutes(c),
                       portals={n: (edgelogin.portal_of(c, n) or {}) for (n,) in c.execute("SELECT name FROM edge_nodes WHERE kind = 'exit' ORDER BY name")},
                       login_users=len(authelia.list_users(edgelogin.users_dir(ctl))) if (edgelogin.users_dir(ctl) / 'users_database.yml').exists() else 0)

    # ── monitoring, visitors, alerts (monitor.py, edgevisitors.py) ──
    @route('/api/monitor', 'view')
    def api_monitor():
        c = conn()
        return jsonify(resources=monitor.resources(c), nodes=monitor.health(c), now=int(time.time()), keep_days=edgevisitors.KEEP_DAYS,
                       release=monitor.controller_release(),
                       device_dns=devicedns.counts(c, int(time.time()) - devicedns.KEEP_MAX * 86400, 'exit'))

    @route('/api/monitor/<name>', 'view')
    def api_monitor_resource(name: str):
        days = min(max(request.args.get('days', 7, type=int) or 7, 1), edgevisitors.KEEP_DAYS)
        d = monitor.resource_detail(conn(), name, days=days)
        return (jsonify(d), 200) if d else (jsonify(error='no such resource'), 404)

    @route('/api/visitors', 'view')
    def api_visitors():
        c = conn()
        resource = request.args.get('resource') or None
        country = (request.args.get('country') or '').upper()[:2] or None
        days = min(max(request.args.get('days', edgevisitors.KEEP_DAYS, type=int) or 1, 1), edgevisitors.KEEP_DAYS)
        since = int(time.time()) - days * 86400
        devices = edgedevices.by_address(c)
        return jsonify(countries=edgevisitors.countries(c, resource, since),
                       addresses=[{**a, **({'device': devices[a['address']]} if a['address'] in devices else {})}
                                  for a in edgevisitors.addresses(c, resource, country, since, limit=200)],
                       resources=[r[0] for r in c.execute('SELECT name FROM edge_resources ORDER BY name').fetchall()],
                       bans=edgeexits.bans(c), never_ban=edgeexits.bans(c, edgeexits.NEVER_KEY), days=days, keep_days=edgevisitors.KEEP_DAYS)

    @route('/api/alerts', 'view')
    def api_alerts():
        c = conn()
        return jsonify(alerts=monitor.listing(c), thresholds=monitor.thresholds(c), defaults=monitor.THRESHOLDS, limits=monitor.LIMITS,
                       notify=monitor.notify_settings(c), secrets={k: bool(monitor._secret(ctl, k)) for k in monitor.SECRETS})

    @route('/api/audit', 'audit')
    def api_audit():
        limit = min(max(request.args.get('limit', 100, type=int) or 100, 1), 500)
        before = request.args.get('before', type=int)
        rows = conn().execute('SELECT audit_id, ts_us, actor, action, subject, outcome, detail_json FROM edge_audit '
                              + ('WHERE audit_id < ? ' if before else '') + 'ORDER BY audit_id DESC LIMIT ?',
                              ((before, limit) if before else (limit,))).fetchall()
        ok, n, bad = ctl.verify_audit(conn())
        return jsonify(chain={'ok': ok, 'entries': n, 'first_bad': bad},
                       entries=[{'id': r[0], 'ts': r[1] / 1e6, 'actor': r[2], 'action': r[3], 'subject': r[4], 'outcome': r[5],
                                 'detail': json.loads(r[6])} for r in rows])

    # ── domains and their records (edgedns.py) ────────────────────────
    @route('/api/domains', 'view')
    def api_domains():
        return jsonify(edgedns.listing(conn()))

    @route('/api/domains/<zone>', 'view')
    def api_domain(zone: str):
        d = edgedns.zone_detail(conn(), zone.lower().rstrip('.'))
        return (jsonify(d), 200) if d else (jsonify(error='no such domain'), 404)

    @route('/api/domains/<zone>/export', 'view')
    def api_domain_export(zone: str):
        text = edgedns.export(conn(), zone.lower().rstrip('.'))
        if text is None:
            return jsonify(error='no such domain'), 404
        resp = app.response_class(text, mimetype='text/plain')
        resp.headers['Content-Disposition'] = f'attachment; filename="{zone.lower().rstrip(".")}.zone"'
        return resp

    # ── plans ────────────────────────────────────────────────────────
    @route('/api/plans', 'view')
    def api_plans():
        return jsonify(plans=[plans.shown(p) for p in plans.listing(conn(), pending=request.args.get('state') == 'planned')], kinds={k: plans.PERMISSION[k] for k in plans.KINDS})

    @route('/api/plans/<int:plan_id>', 'view')
    def api_plan(plan_id: int):
        plan = plans.get(conn(), plan_id)
        return (jsonify(plans.shown(plan)), 200) if plan else (jsonify(error='no such plan'), 404)

    @route('/api/plans', 'change', ('POST',))
    def api_plan_new():
        b = body()
        return jsonify(plans.shown(plans.make(ctl, conn(), b.get('kind'), b.get('params') or {}, actor(), g.user['permissions'])))

    @route('/api/plans/<int:plan_id>/discard', 'change', ('POST',))
    def api_plan_discard(plan_id: int):
        return jsonify(plans.shown(plans.discard(ctl, conn(), plan_id, actor(), g.user['permissions'])))

    def elevation() -> authelia.Elevation:
        return authelia.Elevation(public=ctl.public_url(conn()), send=app.config.get('EDGE_AUTHELIA_SEND'), cafile=ctl.tls_dir / tls.INTERNAL_CERT)

    def handed_on(resp, el: authelia.Elevation):
        """Authelia's new session cookie, to the browser: it gives the session a new id when a second factor is taken."""
        for value in el.set_cookies:
            resp.headers.add('Set-Cookie', value)
        return resp

    def not_taken(resp) -> bool:
        return resp.status_code == 403 and (resp.get_json(silent=True) or {}).get('reconfirm_failed') is True

    def per_user() -> str:
        return f'user:{g.user["username"]}' if g.get('user') else f'addr:{client()}'

    @route('/api/reconfirm/webauthn', 'change', ('POST',))
    @limiter.limit(RECONFIRM_LIMIT, key_func=per_user, error_message='too many tries; try again later')
    def api_reconfirm_webauthn():
        """The security key challenge, Authelia's, for the apply that follows."""
        el = elevation()
        try:
            return handed_on(jsonify(el.webauthn_options(request.cookies.get(authelia.COOKIE, ''), client())), el)
        except authelia.AutheliaError as exc:
            return handed_on(jsonify(error=str(exc)), el), 409

    @route('/api/plans/<int:plan_id>/apply', 'change', ('POST',))
    @limiter.limit(RECONFIRM_LIMIT, key_func=per_user, deduct_when=not_taken, error_message='too many failed confirmations; try again later')
    def api_plan_apply(plan_id: int):
        plan = plans.get(conn(), plan_id)
        if not plan:
            return jsonify(error='no such plan'), 404
        if plans.PERMISSION[plan['kind']] not in g.user['permissions']:
            return jsonify(error=f'your account may not apply {plan["kind"]}'), 403
        if plan['state'] != 'planned':
            return jsonify(error=f'that plan is {plan["state"]}: make a new one'), 409
        b = body()
        method, cookie, el = b.get('method'), request.cookies.get(authelia.COOKIE, ''), elevation()
        if method == 'totp':
            taken = el.totp(cookie, str(b.get('code') or ''), client())
        elif method == 'webauthn':
            taken = el.webauthn(cookie, b.get('credential'), client())
        else:
            return jsonify(error='confirm it is you: method totp with a code, or webauthn with a security key'), 400
        how = f'authelia-{method}'
        if not taken:
            plans.deny(ctl, conn(), plan_id, actor(), how)
            return handed_on(jsonify(error='the sign-in service did not take that: the plan was not applied', reconfirm_failed=True), el), 403
        try:
            done = plans.apply(ctl, conn(), plan_id, actor(), g.user['permissions'], reconfirm=how)
            return handed_on(jsonify({**done, 'plan': plans.shown(done['plan'])}), el)
        except plans.PlanError as exc:
            return handed_on(jsonify(error=str(exc)), el), exc.status

    @app.errorhandler(plans.PlanError)
    def plan_error(exc):
        return jsonify(error=str(exc)), exc.status


def needs_of(app) -> dict:
    return dict(app.extensions.get('sfedge_needs', {}))
