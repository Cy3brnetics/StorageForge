"""Every change the web page makes is a plan first: made, reviewed as a diff, then applied only once the person confirms it is them
again with a fresh second factor through Authelia (the spec's "plan, review, re-confirm, audit"; authelia.Elevation). Each step is in
the audit chain, keyed by the Authelia username: plan-new, plan-discard, plan-apply (ok with the re-confirm method, denied when the
second factor was not taken, refused when the plan is stale or out of date) and the change itself.

    kind              what it changes                                   who may plan and apply it
    token-new         a one-time enrolment token for a node              operator, admin
    node-remove       a node, its bundles and its unused tokens           operator, admin
    resource-add      a resource: domain, protocol; WAF block, no rule    operator, admin
    resource-change   a resource's WAF mode (detect for up to 14 days) and login
    resource-remove   a resource and its targets
    brand-change      the display name, logo and favicon (white-label)      admin
    exit-endpoint     the public address and port sites call an exit at    operator, admin
    net-renew         new preshared keys for every pair on the edge network, or every pair of one node
    site-add          a site and its target allow list; a one-time token for its connector, shown once
    site-allow        a site's target allow list (what is a target of a resource stays on it)
    site-retire       a site: its targets, its connector's node and its place on the edge network; refused while a resource
                      has its only targets there
    target-add        a target of a resource on a site, from the site's allow list
    target-remove     a target
    resource-exit     the exit (and standby exit) a resource is served from

People are not planned here: they are Authelia's (its users file; `storageforge-edge authelia user add` on the host).

A plan holds what was asked (params) and the diff (changes: [{object, before, after}]), never a token: a token is made when the plan
is applied and shown once in that answer. A plan is applied against the state it was made from: if any
object's "before" is no longer what it was, the plan is stale and refused, and a new one has to be made. A plan is good for
24 hours.

**Deny by default** (owner's answer 5): a new resource has no allow rule, so it serves nobody until one is added, and the diff says so
in those words. Its WAF starts in block (the owner's default for open question 1); detect is something a person turns on for at
most 14 days. TCP and UDP resources have no WAF: they are marked so. Resources are kept here now; the exit config made from them
comes with phase 4, so applying one changes no node yet.

A plan that changes who peers with whom on the edge network, or with which keys (PUBLISHES), is followed by a publish
(publish.py): the nodes it touches get their next bundle in the same answer.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time

import base64

from . import brand, edgenet, edgesites, store, tokens

KINDS = ('token-new', 'node-remove', 'resource-add', 'resource-change', 'resource-remove', 'brand-change', 'exit-endpoint', 'net-renew',
         'site-add', 'site-allow', 'site-retire', 'target-add', 'target-remove', 'resource-exit')
PUBLISHES = ('node-remove', 'resource-remove', 'exit-endpoint', 'net-renew', 'site-retire', 'target-add', 'target-remove', 'resource-exit')
PERMISSION = {k: ('settings' if k == 'brand-change' else 'change') for k in KINDS}
GOOD_FOR = 24 * 3600
PROTOCOLS = ('http', 'https', 'tcp', 'udp')
WAF_MODES = ('block', 'detect')
LOGINS = ('none', 'authelia')
MAX_DETECT_DAYS = 14
RESOURCE_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]')
NOBODY = 'deny by default: no rule allows anyone yet, so it serves nobody'


class PlanError(ValueError):
    """A plan that cannot be made or applied, with a status for the API."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── the state an object is in, as a plan shows it ──────────────────
def current(conn: sqlite3.Connection, obj: str) -> dict | None:
    what, _, name = obj.partition(':')
    if what == 'node':
        row = conn.execute('SELECT kind, enrolled_at FROM edge_nodes WHERE name = ?', (name,)).fetchone()
        return {'kind': row[0], 'enrolled': time.strftime('%Y-%m-%d %H:%M', time.gmtime(row[1])) + ' UTC'} if row else None
    if what == 'resource':
        row = conn.execute('SELECT domain, protocol, waf_mode, detect_until, login, state FROM edge_resources WHERE name = ?', (name,)).fetchone()
        if not row:
            return None
        out = {'domain': row[0], 'protocol': row[1], 'waf': row[2] if row[1] in ('http', 'https') else 'none (not HTTP)',
               'login': row[4], 'state': row[5], 'access': NOBODY}
        if row[2] == 'detect' and row[3]:
            out['detect until'] = time.strftime('%Y-%m-%d', time.gmtime(row[3]))
        return out
    if what == 'exit':
        network = edgenet.load(conn)
        m = edgenet.member(network, name) if network else None
        if m is None or m['state'] != 'active' or m.get('kind') != 'exit':
            return None
        return {'address on the edge network': m['address'],
                'endpoint': edgenet.sfnet.format_endpoint(m['endpoint'], m.get('endpoint_port') or network['port']) if m.get('endpoint') else '(none: sites cannot call it)'}
    if what == 'site':
        st = edgesites.get(conn, name)
        if st is None:
            return None
        if st['state'] == 'retired':
            return {'state': 'retired'}
        enrolled = conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'site'", (name,)).fetchone()
        return {'host': st['host'] or '(not named)', 'allows': st['allowed'] or '(nothing yet)',
                'connector': 'enrolled' if enrolled else 'not enrolled yet', 'targets': len(edgesites.targets(conn, name))}
    if what == 'target':
        resource, _, rest = name.partition('/')
        site, _, where = rest.partition('/')
        rows = [t for t in edgesites.targets(conn, site, resource) if edgesites.target_text(t['address'], t['port'], t['proto']) == where]
        if not rows:
            return None
        t = rows[0]
        return {'listens on': f'port {t["listen_port"]} of the site\'s edge network address', 'exits that may reach it': t['exits'] or '(none yet)'}
    if what == 'route':
        row = conn.execute('SELECT exit_host, standby_host FROM edge_resources WHERE name = ?', (name,)).fetchone()
        if not row:
            return None
        return {'exit': row[0] or '(none)', 'standby': row[1] or '(none)'}
    if what == 'net' and name == 'keys':
        st = edgenet.psk_state(conn)
        return {'pairs with a preshared key': len(st['pairs']), 'generations': sorted({int(r['gen']) for r in st['pairs'].values()}),
                'asked to renew': len(st['renew'])}
    if what == 'settings' and name == 'brand':
        b = brand.get(conn)
        return {'display name': b['display_name'] or '(none: no name is shown)', 'logo': brand.fingerprint_of(b['logo']),
                'favicon': brand.fingerprint_of(b['favicon'])}
    raise PlanError(f'no such kind of object: {what}')


def _change(conn, obj: str, after) -> dict:
    return {'object': obj, 'before': current(conn, obj), 'after': after}


def _need(value, what: str, rx: re.Pattern) -> str:
    if not isinstance(value, str) or not rx.fullmatch(value):
        raise PlanError(f'{what} is not valid')
    return value


# ── making a plan ───────────────────────────────────────────────────
def _plan(conn, kind: str, p: dict, now: int) -> tuple[dict, list[dict], str]:
    """(params kept, changes, summary) for a kind, after checking what was asked against what is there."""
    if kind == 'token-new':
        name, nkind = p.get('name'), p.get('kind')
        try:
            tokens.check_name(name, nkind)
        except tokens.TokenError as exc:
            raise PlanError(str(exc)) from None
        replace = bool(p.get('replace'))
        before = current(conn, f'node:{name}')
        if before and not replace:
            raise PlanError(f'{name} is enrolled already: a token for it re-enrols it only with replace')
        if before and before['kind'] != nkind:
            raise PlanError(f'{name} is enrolled as {before["kind"]}, not {nkind}')
        after = {'kind': nkind, 'enrolment token': f'one new, shown once when this plan is applied, good for {tokens.HOURS} hours'}
        if before:
            after['enrolled'] = before['enrolled'] + ' (its keys are pinned anew when it joins with the token)'
        return ({'name': name, 'kind': nkind, 'replace': replace}, [_change(conn, f'node:{name}', after)],
                f'{"re-enrol" if before else "enrol"} {nkind} {name}: a one-time token')
    if kind == 'node-remove':
        name = _need(p.get('name'), 'the node name', tokens.NAME)
        if not current(conn, f'node:{name}'):
            raise PlanError(f'no node {name} is enrolled', 404)
        return {'name': name}, [_change(conn, f'node:{name}', None)], f'remove node {name}: its pinned keys and its bundles'
    if kind == 'resource-add':
        name = _need(p.get('name'), 'the resource name (lower-case letters, digits and -)', RESOURCE_NAME)
        domain = _need(str(p.get('domain') or '').lower().rstrip('.'), 'the domain', DOMAIN)
        protocol = p.get('protocol') or 'https'
        if protocol not in PROTOCOLS:
            raise PlanError(f'the protocol is one of {", ".join(PROTOCOLS)}')
        if current(conn, f'resource:{name}'):
            raise PlanError(f'there is a resource {name} already')
        if conn.execute('SELECT name FROM edge_resources WHERE domain = ?', (domain,)).fetchone():
            raise PlanError(f'{domain} is another resource\'s domain')
        after = {'domain': domain, 'protocol': protocol, 'waf': 'block' if protocol in ('http', 'https') else 'none (not HTTP)',
                 'login': 'none', 'state': 'new', 'access': NOBODY}
        return ({'name': name, 'domain': domain, 'protocol': protocol}, [_change(conn, f'resource:{name}', after)],
                f'add resource {name} ({protocol}://{domain})')
    if kind == 'resource-change':
        name = _need(p.get('name'), 'the resource name', RESOURCE_NAME)
        before = current(conn, f'resource:{name}')
        if not before:
            raise PlanError(f'no resource {name}', 404)
        after, kept = dict(before), {'name': name}
        http = before['protocol'] in ('http', 'https')
        if p.get('waf_mode') is not None:
            if not http:
                raise PlanError(f'{name} is {before["protocol"]}: a TCP or UDP resource has no WAF')
            if p['waf_mode'] not in WAF_MODES:
                raise PlanError('the WAF mode is block or detect')
            kept['waf_mode'] = after['waf'] = p['waf_mode']
            after.pop('detect until', None)
            if p['waf_mode'] == 'detect':
                days = p.get('detect_days')
                if type(days) is not int or not 1 <= days <= MAX_DETECT_DAYS:
                    raise PlanError(f'detect is for 1 to {MAX_DETECT_DAYS} days, then block comes back')
                kept['detect_days'] = days
                after['detect until'] = time.strftime('%Y-%m-%d', time.gmtime(now + days * 86400))
        if p.get('login') is not None:
            if p['login'] not in LOGINS:
                raise PlanError('the login is none or authelia')
            if p['login'] != 'none' and not http:
                raise PlanError('only an HTTP resource can have a login in front of it')
            kept['login'] = after['login'] = p['login']
        if after == before:
            raise PlanError('that changes nothing')
        return kept, [_change(conn, f'resource:{name}', after)], f'change resource {name}'
    if kind == 'resource-remove':
        name = _need(p.get('name'), 'the resource name', RESOURCE_NAME)
        if not current(conn, f'resource:{name}'):
            raise PlanError(f'no resource {name}', 404)
        return {'name': name}, [_change(conn, f'resource:{name}', None)], f'remove resource {name} and its targets'
    if kind == 'exit-endpoint':
        name = _need(p.get('name'), 'the exit\'s name', tokens.NAME)
        before = current(conn, f'exit:{name}')
        if not before:
            raise PlanError(f'{name} is not an exit on the edge network', 404)
        try:
            address, port = edgenet.parse_endpoint(p.get('endpoint'))
        except edgenet.NetError as exc:
            raise PlanError(str(exc)) from None
        network = edgenet.load(conn)
        after = {**before, 'endpoint': edgenet.sfnet.format_endpoint(address, port or network['port'])}
        if after == before:
            raise PlanError('that changes nothing')
        return ({'name': name, 'endpoint': f'[{address}]:{port}' if ':' in address and port else (f'{address}:{port}' if port else address)},
                [_change(conn, f'exit:{name}', after)], f'sites call exit {name} at {after["endpoint"]}')
    if kind == 'net-renew':
        network = edgenet.load(conn)
        if network is None:
            raise PlanError('there is no edge network yet: it is made when the first node enrols')
        node = p.get('node') or None
        if node is not None and not edgenet.member(network, _need(node, 'the node name', tokens.NAME)):
            raise PlanError(f'{node} is not on the edge network', 404)
        n = len([x for x in edgenet.pairs(network, edgenet.links(conn)) if node is None or node in x.split('\n')])
        if not n:
            raise PlanError('no pair of peers has a key to renew')
        before = current(conn, 'net:keys')
        after = {**before, 'asked to renew': f'{n} pair(s): new keys, sealed to both ends, at the next publish (right after this plan)'}
        return {'node': node} if node else {}, [_change(conn, 'net:keys', after)], \
            f'new preshared keys for {"every pair of " + node if node else "every pair"} on the edge network'
    if kind in SITE_KINDS:
        try:
            return _plan_site(conn, kind, p)
        except (edgesites.SiteError, tokens.TokenError) as exc:
            raise PlanError(str(exc), 404 if str(exc).startswith('no ') else 400) from None
    if kind == 'brand-change':
        before, after, kept = current(conn, 'settings:brand'), {}, {}
        try:
            if p.get('display_name') is not None:
                kept['display_name'] = brand.check_name(p['display_name'])
            for what in ('logo', 'favicon'):
                if p.get(what) is not None:
                    data = brand.decode(p[what], what, ico=what == 'favicon')
                    kept[what] = base64.b64encode(data).decode()
        except brand.BrandError as exc:
            raise PlanError(str(exc)) from None
        after = dict(before)
        if 'display_name' in kept:
            after['display name'] = kept['display_name'] or '(none: no name is shown)'
        for what in ('logo', 'favicon'):
            if what in kept:
                after[what] = brand.fingerprint_of(base64.b64decode(kept[what]))
        if after == before:
            raise PlanError('that changes nothing')
        return kept, [_change(conn, 'settings:brand', after)], 'change the display name and images'
    raise PlanError(f'no such kind of plan: {kind}')


SITE_KINDS = ('site-add', 'site-allow', 'site-retire', 'target-add', 'target-remove', 'resource-exit')


def _target_obj(t: dict) -> str:
    return f'target:{t["resource"]}/{t["site"]}/{edgesites.target_text(t["address"], t["port"], t["proto"])}'


def _plan_site(conn, kind: str, p: dict) -> tuple[dict, list[dict], str]:
    if kind == 'site-add':
        name, host, allowed = edgesites.check_add(conn, p.get('name'), p.get('host'), p.get('allowed'))
        enrolled = conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'site'", (name,)).fetchone()
        after = {'host': host or '(not named)', 'allows': allowed or '(nothing yet)',
                 'connector': 'enrolled' if enrolled else
                 f'not enrolled yet: a one-time token for it, shown once when this plan is applied, good for {tokens.HOURS} hours',
                 'targets': 0}
        return ({'name': name, 'host': host, 'allowed': allowed}, [_change(conn, f'site:{name}', after)],
                f'add site {name}' + ('' if enrolled else ': a one-time token for its connector'))
    if kind == 'site-allow':
        name = _need(p.get('name'), 'the site name', tokens.NAME)
        allowed = edgesites.check_allow(conn, name, p.get('allowed'))
        before = current(conn, f'site:{name}')
        after = {**before, 'allows': allowed or '(nothing yet)'}
        if after == before:
            raise PlanError('that changes nothing')
        return {'name': name, 'allowed': allowed}, [_change(conn, f'site:{name}', after)], f'change what site {name} allows'
    if kind == 'site-retire':
        name = _need(p.get('name'), 'the site name', tokens.NAME)
        edgesites.check_retire(conn, name)
        changes = [_change(conn, f'site:{name}', {'state': 'retired'})]
        changes += [_change(conn, _target_obj(t), None) for t in edgesites.targets(conn, name)]
        if current(conn, f'node:{name}'):
            changes.append(_change(conn, f'node:{name}', None))
        return {'name': name}, changes, f'retire site {name}: its targets, its connector and its place on the edge network'
    if kind == 'target-add':
        t = edgesites.check_target(conn, p.get('resource'), p.get('site'), p.get('address'), p.get('port'))
        obj = _target_obj(t)
        if current(conn, obj):
            raise PlanError(f'{t["resource"]} has that target already')
        exits = [e for e in (current(conn, f'route:{t["resource"]}') or {}).values() if e != '(none)']
        after = {'listens on': 'a port of the site\'s edge network address, picked when this plan is applied',
                 'exits that may reach it': exits or '(none yet)'}
        return ({k: t[k] for k in ('resource', 'site', 'address', 'port')}, [_change(conn, obj, after)],
                f'{t["resource"]} forwards to {edgesites.target_text(t["address"], t["port"], t["proto"])} on site {t["site"]}')
    if kind == 'target-remove':
        t = edgesites.check_target(conn, p.get('resource'), p.get('site'), p.get('address'), p.get('port'))
        obj = _target_obj(t)
        if not current(conn, obj):
            raise PlanError(f'{t["resource"]} has no such target', 404)
        return ({k: t[k] for k in ('resource', 'site', 'address', 'port')}, [_change(conn, obj, None)],
                f'{t["resource"]} no longer forwards to {edgesites.target_text(t["address"], t["port"], t["proto"])} on site {t["site"]}')
    if kind == 'resource-exit':
        name = _need(p.get('name'), 'the resource name', RESOURCE_NAME)
        before = current(conn, f'route:{name}')
        if not before:
            raise PlanError(f'no resource {name}', 404)
        kept, after = {'name': name}, dict(before)
        for what in ('exit', 'standby'):
            if p.get(what) is None:
                continue
            value = p[what] or None
            if value is not None:
                _need(value, f'the {what} exit\'s name', tokens.NAME)
                if not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (value,)).fetchone():
                    raise PlanError(f'{value} is not an enrolled exit')
            kept[what] = value
            after[what] = value or '(none)'
        if after['standby'] != '(none)' and after['standby'] == after['exit']:
            raise PlanError('the standby is another exit than the exit')
        if after['standby'] != '(none)' and after['exit'] == '(none)':
            raise PlanError('a standby goes with an exit')
        if after == before:
            raise PlanError('that changes nothing')
        return kept, [_change(conn, f'route:{name}', after)], f'{name} is served from {after["exit"]}' + \
            (f', standby {after["standby"]}' if after['standby'] != '(none)' else '')
    raise PlanError(f'no such kind of plan: {kind}')        # pragma: no cover


def _row(r) -> dict:
    return {'id': r[0], 'kind': r[1], 'params': json.loads(r[2]), 'changes': json.loads(r[3]), 'summary': r[4], 'state': r[5],
            'created_at': r[6], 'created_by': r[7], 'decided_at': r[8], 'decided_by': r[9],
            'result': json.loads(r[10]) if r[10] else None}


_SELECT = ('SELECT plan_id, kind, params_json, changes_json, summary, state, created_at, created_by, decided_at, decided_by, result_json '
           'FROM edge_plans')


def get(conn: sqlite3.Connection, plan_id: int) -> dict | None:
    row = conn.execute(_SELECT + ' WHERE plan_id = ?', (plan_id,)).fetchone()
    return _row(row) if row else None


def listing(conn: sqlite3.Connection, limit: int = 50) -> list[dict]:
    return [_row(r) for r in conn.execute(_SELECT + ' ORDER BY plan_id DESC LIMIT ?', (limit,)).fetchall()]


def make(ctl, conn: sqlite3.Connection, kind, params, actor: str, permissions, now: int | None = None) -> dict:
    """A new plan, stored and audited. Nothing else changes."""
    now = int(now or time.time())
    if kind not in KINDS:
        raise PlanError(f'no such kind of plan: {str(kind)[:40]}')
    if PERMISSION[kind] not in permissions:
        raise PlanError(f'your account may not plan {kind}', 403)
    if not isinstance(params, dict):
        raise PlanError('params is an object')
    with store.tx(conn):
        kept, changes, summary = _plan(conn, kind, params, now)
        cur = conn.execute('INSERT INTO edge_plans (kind, params_json, changes_json, summary, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?)',
                           (kind, json.dumps(kept, sort_keys=True), json.dumps(changes, sort_keys=True), summary, now, actor))
        ctl.audit(conn, actor, 'plan-new', 'ok', f'plan:{cur.lastrowid}', {'kind': kind, 'objects': [c['object'] for c in changes]})
    return get(conn, cur.lastrowid)


def discard(ctl, conn: sqlite3.Connection, plan_id: int, actor: str, permissions, now: int | None = None) -> dict:
    now = int(now or time.time())
    with store.tx(conn):
        plan = get(conn, plan_id)
        if not plan:
            raise PlanError('no such plan', 404)
        if PERMISSION[plan['kind']] not in permissions:
            raise PlanError(f'your account may not decide on {plan["kind"]}', 403)
        if plan['state'] != 'planned':
            raise PlanError(f'that plan is {plan["state"]} already', 409)
        conn.execute("UPDATE edge_plans SET state = 'discarded', decided_at = ?, decided_by = ? WHERE plan_id = ?", (now, actor, plan_id))
        ctl.audit(conn, actor, 'plan-discard', 'ok', f'plan:{plan_id}', {'kind': plan['kind']})
    return get(conn, plan_id)


def deny(ctl, conn: sqlite3.Connection, plan_id: int, actor: str, method: str) -> None:
    """A second factor the sign-in service did not take at apply: written down, the plan left as it is."""
    with store.tx(conn):
        plan = get(conn, plan_id)
        ctl.audit(conn, actor, 'plan-apply', 'denied', f'plan:{plan_id}',
                  {'kind': plan['kind'] if plan else None, 'why': 'the re-confirm was not taken', 'reconfirm': method})


def apply(ctl, conn: sqlite3.Connection, plan_id: int, actor: str, permissions, now: int | None = None, reconfirm: str = 'cli') -> dict:
    """Applies a plan the caller has had re-confirmed (reconfirm names how: authelia-totp, authelia-webauthn, or cli for the
    host's break-glass). Returns {plan, shown_once}: shown_once holds what is made now and never kept (a token), for the answer to
    this request only."""
    now = int(now or time.time())
    shown: dict = {}
    with store.tx(conn):
        plan = get(conn, plan_id)
        if not plan:
            raise PlanError('no such plan', 404)
        if PERMISSION[plan['kind']] not in permissions:
            raise PlanError(f'your account may not apply {plan["kind"]}', 403)
        if plan['state'] != 'planned':
            raise PlanError(f'that plan is {plan["state"]}: make a new one', 409)
        why = None
        if now - plan['created_at'] > GOOD_FOR:
            why = 'it was made more than 24 hours ago'
        else:
            for c in plan['changes']:
                if current(conn, c['object']) != c['before']:
                    why = f'{c["object"]} has changed since the plan was made'
                    break
        if why:
            conn.execute("UPDATE edge_plans SET state = 'stale', decided_at = ?, decided_by = ?, result_json = ? WHERE plan_id = ?",
                         (now, actor, json.dumps({'why': why}), plan_id))
            ctl.audit(conn, actor, 'plan-apply', 'refused', f'plan:{plan_id}', {'kind': plan['kind'], 'why': why})
    if why:      # the refusal is kept: outside the block, so its transaction commits before the error goes back
        raise PlanError(f'the plan is stale: {why}. Make it again to see the diff as things are now.', 409)
    try:
        with store.tx(conn):
            result = _do(ctl, conn, plan, actor, now, shown)
            conn.execute("UPDATE edge_plans SET state = 'applied', decided_at = ?, decided_by = ?, result_json = ? WHERE plan_id = ?",
                         (now, actor, json.dumps(result, sort_keys=True), plan_id))
            ctl.audit(conn, actor, 'plan-apply', 'ok', f'plan:{plan_id}', {'kind': plan['kind'], 'reconfirm': reconfirm, **result})
    except (brand.BrandError, tokens.TokenError, edgenet.NetError, edgesites.SiteError, sqlite3.IntegrityError) as exc:
        with store.tx(conn):
            conn.execute("UPDATE edge_plans SET state = 'failed', decided_at = ?, decided_by = ?, result_json = ? WHERE plan_id = ?",
                         (now, actor, json.dumps({'why': str(exc)[:300]}), plan_id))
            ctl.audit(conn, actor, 'plan-apply', 'failed', f'plan:{plan_id}', {'kind': plan['kind'], 'why': str(exc)[:300]})
        raise PlanError(f'the plan could not be applied: {exc}', 409) from None
    published = ctl.publish(conn, actor, quiet=True) if plan['kind'] in PUBLISHES else None
    return {'plan': get(conn, plan_id), 'shown_once': shown, 'published': published}


def _do(ctl, conn, plan: dict, actor: str, now: int, shown: dict) -> dict:
    """The change itself, inside apply's transaction, each with its own audit entry. Returns what the plan's result keeps."""
    kind, p = plan['kind'], plan['params']
    if kind == 'token-new':
        shown['token'] = tokens.make(conn, p['name'], p['kind'], ctl.fingerprint, actor, now, replace=p['replace'])
        ctl.audit(conn, actor, 'token-new', 'ok', p['name'], {'kind': p['kind'], 'replace': p['replace'], 'plan': plan['id'],
                                                               'expires_at': now + tokens.HOURS * 3600})
        return {'expires_at': now + tokens.HOURS * 3600}
    if kind == 'node-remove':
        bundles = conn.execute('DELETE FROM edge_bundles WHERE node = ?', (p['name'],)).rowcount
        conn.execute('DELETE FROM edge_tokens WHERE name = ? AND used_at IS NULL', (p['name'],))
        conn.execute('DELETE FROM edge_nonces WHERE node = ?', (p['name'],))
        conn.execute('DELETE FROM edge_nodes WHERE name = ?', (p['name'],))
        ctl.audit(conn, actor, 'node-remove', 'ok', p['name'], {'bundles': bundles, 'plan': plan['id']})
        network = edgenet.load(conn)
        if network and edgenet.remove(network, p['name']):
            edgenet.save(conn, network)
            ctl.audit(conn, actor, 'net-leave', 'ok', p['name'], {'plan': plan['id']})
        return {'bundles_removed': bundles}
    if kind == 'resource-add':
        waf = 'block' if p['protocol'] in ('http', 'https') else 'none'
        conn.execute("INSERT INTO edge_resources (name, domain, protocol, waf_mode, login, state, created_at, created_by) "
                     "VALUES (?, ?, ?, ?, 'none', 'new', ?, ?)", (p['name'], p['domain'], p['protocol'], waf, now, actor))
        ctl.audit(conn, actor, 'resource-add', 'ok', p['name'], {'domain': p['domain'], 'protocol': p['protocol'], 'waf': waf, 'plan': plan['id']})
        return {}
    if kind == 'resource-change':
        sets, args = ['updated_at = ?', 'updated_by = ?'], [now, actor]
        if 'waf_mode' in p:
            sets += ['waf_mode = ?', 'detect_until = ?']
            args += [p['waf_mode'], now + p['detect_days'] * 86400 if p['waf_mode'] == 'detect' else None]
        if 'login' in p:
            sets.append('login = ?')
            args.append(p['login'])
        conn.execute(f'UPDATE edge_resources SET {", ".join(sets)} WHERE name = ?', (*args, p['name']))
        ctl.audit(conn, actor, 'resource-change', 'ok', p['name'], {k: v for k, v in p.items() if k != 'name'} | {'plan': plan['id']})
        return {}
    if kind == 'resource-remove':
        conn.execute('DELETE FROM edge_targets WHERE resource = ?', (p['name'],))
        conn.execute('DELETE FROM edge_resources WHERE name = ?', (p['name'],))
        ctl.audit(conn, actor, 'resource-remove', 'ok', p['name'], {'plan': plan['id']})
        return {}
    if kind == 'exit-endpoint':
        network = edgenet.load(conn)
        m = edgenet.set_endpoint(network, p['name'], p['endpoint'])
        edgenet.save(conn, network)
        ctl.audit(conn, actor, 'net-endpoint', 'ok', p['name'], {'endpoint': m['endpoint'], 'port': m.get('endpoint_port'), 'plan': plan['id']})
        return {}
    if kind == 'net-renew':
        network = edgenet.load(conn)
        renewed = edgenet.renew(conn, network, edgenet.links(conn), p.get('node'))
        ctl.audit(conn, actor, 'net-renew', 'ok', p.get('node'), {'pairs': [x.split('\n') for x in renewed], 'plan': plan['id']})
        return {'pairs': len(renewed)}
    if kind == 'site-add':
        enrolled = edgesites.add(conn, p['name'], p['host'], p['allowed'], actor, now)
        ctl.audit(conn, actor, 'site-add', 'ok', p['name'], {'host': p['host'], 'allowed': p['allowed'], 'plan': plan['id']})
        if enrolled:
            return {'enrolment': 'enrolled already'}
        shown['token'] = tokens.make(conn, p['name'], 'site', ctl.fingerprint, actor, now)
        ctl.audit(conn, actor, 'token-new', 'ok', p['name'], {'kind': 'site', 'replace': False, 'plan': plan['id'],
                                                               'expires_at': now + tokens.HOURS * 3600})
        return {'enrolment': 'one-time code shown once', 'expires_at': now + tokens.HOURS * 3600}
    if kind == 'site-allow':
        conn.execute('UPDATE edge_sites SET allowed_targets_json = ?, updated_at = ?, updated_by = ? WHERE name = ?',
                     (json.dumps(p['allowed']), now, actor, p['name']))
        ctl.audit(conn, actor, 'site-allow', 'ok', p['name'], {'allowed': p['allowed'], 'plan': plan['id']})
        return {}
    if kind == 'site-retire':
        targets = edgesites.retire(conn, p['name'], now)
        bundles = conn.execute('DELETE FROM edge_bundles WHERE node = ?', (p['name'],)).rowcount
        conn.execute('DELETE FROM edge_tokens WHERE name = ? AND used_at IS NULL', (p['name'],))
        conn.execute('DELETE FROM edge_nonces WHERE node = ?', (p['name'],))
        node = conn.execute("DELETE FROM edge_nodes WHERE name = ? AND kind = 'site'", (p['name'],)).rowcount
        network = edgenet.load(conn)
        left = bool(network and edgenet.remove(network, p['name']))
        if left:
            edgenet.save(conn, network)
        ctl.audit(conn, actor, 'site-retire', 'ok', p['name'], {'targets': targets, 'node_removed': bool(node), 'bundles': bundles,
                                                                 'left_network': left, 'plan': plan['id']})
        return {'targets_removed': targets}
    if kind == 'target-add':
        listen = edgesites.free_listen_port(conn, p['site'])
        conn.execute('INSERT INTO edge_targets (resource, site, address, port, listen_port) VALUES (?, ?, ?, ?, ?)',
                     (p['resource'], p['site'], p['address'], p['port'], listen))
        ctl.audit(conn, actor, 'target-add', 'ok', p['resource'], {'site': p['site'], 'address': p['address'], 'port': p['port'],
                                                                    'listen_port': listen, 'plan': plan['id']})
        return {'listen_port': listen}
    if kind == 'target-remove':
        conn.execute('DELETE FROM edge_targets WHERE resource = ? AND site = ? AND address = ? AND port = ?',
                     (p['resource'], p['site'], p['address'], p['port']))
        ctl.audit(conn, actor, 'target-remove', 'ok', p['resource'], {'site': p['site'], 'address': p['address'], 'port': p['port'],
                                                                       'plan': plan['id']})
        return {}
    if kind == 'resource-exit':
        sets, args = ['updated_at = ?', 'updated_by = ?'], [now, actor]
        for what, col in (('exit', 'exit_host'), ('standby', 'standby_host')):
            if what in p:
                sets.append(f'{col} = ?')
                args.append(p[what])
        conn.execute(f'UPDATE edge_resources SET {", ".join(sets)} WHERE name = ?', (*args, p['name']))
        ctl.audit(conn, actor, 'resource-exit', 'ok', p['name'], {k: v for k, v in p.items() if k != 'name'} | {'plan': plan['id']})
        return {}
    if kind == 'brand-change':
        brand.set_(conn, p.get('display_name'), *(base64.b64decode(p[w]) if w in p else None for w in ('logo', 'favicon')))
        ctl.after_brand(conn)
        ctl.audit(conn, actor, 'brand-change', 'ok', 'settings:brand', {'changed': sorted(p), 'plan': plan['id']})
        return {}
    raise PlanError(f'no such kind of plan: {kind}')        # pragma: no cover - make() checks the kind
