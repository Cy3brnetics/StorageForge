"""Web routes for access rules (accessrules.py): rule lists, each scope's ordered rules, a what-if against them, and for the StorageForge
network the table a member would load, the plan that loads it, and the Traffic tab. Rules say how to get in, so reading them takes
security.view, as the firewall view does. Changing a list or a scope's rules takes security.manage and the password again, and is in the
audit log; nothing here reaches a host: a plan does, run like any other, with its rollback timer."""
from __future__ import annotations

from flask import jsonify, request
from flask_login import login_required

from . import accessrules, sfnetwork


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    def scope_arg(value: str | None) -> str:
        scope = (value or 'sfnet').strip()
        if not accessrules.SCOPE.fullmatch(scope):
            raise ValueError('a scope is sfnet, or edge:<resource>')
        return scope

    @web.get('/api/access-rules')
    @login_required
    def api_accessrules():
        """{scope, rules, lists, findings, members, scopes}: one scope's rules in order (sfnet unless ?scope= says), every list, and
        what wants a look, with the counters' word on rules that matched nothing for 30 days."""
        c = conn()
        scope = scope_arg(request.args.get('scope'))
        rules, lists = accessrules.rules_of(c, scope), accessrules.lists_of(c)
        entries = {k: v['entries'] for k, v in lists.items()}
        for r in rules:
            r['key'] = accessrules.rule_key(r)
        network = sfnetwork.load(c) or {}
        return jsonify(scope=scope, kind=accessrules.kind_of(scope), rules=rules, lists=sorted(lists.values(), key=lambda x: x['name']),
                       findings=accessrules.findings(scope, rules, entries, accessrules.hits(c, scope)), scopes=accessrules.scopes_of(c),
                       members=sorted(accessrules._members(network)), plan_hosts=accessrules.plan_hosts(c) if network else [],
                       fields=list(accessrules.FIELDS), actions=list(accessrules.ACTIONS), days=list(accessrules.DAYS), protocols=list(accessrules.PROTOCOLS))

    @web.put('/api/access-rules/lists/<name>')
    @login_required
    @password_confirmed
    def api_accessrules_list_save(name):
        body = json_body()
        rec = accessrules.save_list(conn(), name, body.get('entries') or [], body.get('comment') or '', actor())
        core.audit(conn(), actor(), 'access.list', 'ok', name, {'entries': len(rec['entries']), 'used_by': accessrules.used_by(conn(), name)})
        return jsonify(rec)

    @web.delete('/api/access-rules/lists/<name>')
    @login_required
    @password_confirmed
    def api_accessrules_list_delete(name):
        if not accessrules.delete_list(conn(), name):
            return jsonify(error=f'there is no list named {name}'), 404
        core.audit(conn(), actor(), 'access.list.delete', 'ok', name, {})
        return jsonify(name=name, deleted=True)

    @web.put('/api/access-rules/rules/<scope>')
    @login_required
    @password_confirmed
    def api_accessrules_rules_save(scope):
        """{rules: [...]}: the scope's rules replaced whole, in this order. A plan loads them."""
        scope = scope_arg(scope)
        body = json_body()
        clean = accessrules.save_rules(conn(), scope, body.get('rules'), actor(), body.get('protocol'))
        public = [f['rule'] for f in accessrules.findings(scope, clean, accessrules.entries_of(conn())) if f['code'] == 'public']
        core.audit(conn(), actor(), 'access.rules', 'ok', scope, {'rules': len(clean), 'keys': [accessrules.rule_key(r) for r in clean], 'public': public})
        return jsonify(scope=scope, rules=clean, findings=accessrules.findings(scope, clean, accessrules.entries_of(conn()), accessrules.hits(conn(), scope)))

    @web.post('/api/access-rules/evaluate')
    @login_required
    def api_accessrules_evaluate():
        """{scope, packet, rules?}: which rule decides for this packet or request, first match and default deny. Rules being edited can
        be given; else the saved ones. For sfnet, packet.to names the member, and the rules the network needs for itself come first."""
        c = conn()
        body = json_body()
        scope = scope_arg(body.get('scope'))
        lists = accessrules.entries_of(c)
        kind = accessrules.kind_of(scope, body.get('protocol'))
        rules = accessrules.validate_rules(body['rules'], kind, lists) if isinstance(body.get('rules'), list) else accessrules.rules_of(c, scope)
        packet = body.get('packet') if isinstance(body.get('packet'), dict) else {}
        if 'port' in packet:
            try:
                packet['port'] = int(packet['port'])
            except (TypeError, ValueError):
                raise ValueError('the port is a number') from None
        if scope == 'sfnet':
            network = sfnetwork.load(c)
            if not network:
                raise ValueError('there is no storage network yet')
            to = str(packet.get('to') or '')
            if to not in accessrules._members(network):
                raise ValueError('packet.to names a member of the storage network')
            port = c.scalar('SELECT ssh_port FROM hosts WHERE hostname = :h', {'h': to}) or 22
            got = accessrules.sfnet_evaluate(network, to, rules, packet, lists, ssh_port=int(port))
        else:
            got = accessrules.evaluate(rules, packet, lists)
        r = got['rule'] or {}
        return jsonify({'action': got['action'], 'default': got['default'], 'self': r.get('self'), 'name': r.get('name'),
                        'rule': (rules.index(r) + 1) if r in rules and not r.get('self') else None})

    @web.get('/api/sfnet/rules/preview')
    @login_required
    def api_sfnet_rules_preview():
        """The nftables table a member would load with the next plan, as text."""
        host = core.canonical(conn(), request.args.get('host') or '')
        text, n = accessrules.member_ruleset(conn(), host)
        return jsonify(host=host, rules=n, table=accessrules.TABLE, text=text)

    @web.post('/api/sfnet/rules/plan')
    @login_required
    def api_sfnet_rules_plan():
        """{rollback: minutes, state?}: save a plan with one sfnet-rules step per member, each with this rollback timer. Runs nothing."""
        body = json_body()
        made = accessrules.plan(conn(), actor(), body.get('rollback'), str(body.get('state') or 'present'))
        core.audit(conn(), actor(), 'sfnet.rules.plan', 'ok', str(made['plan_id']), {'tasks': made['tasks'], 'rollback': body.get('rollback')})
        return jsonify(made)

    @web.get('/api/sfnet/traffic')
    @login_required
    def api_sfnet_traffic():
        """Who talks to whom and on which port, what was dropped and from where, and rules unmatched for 30 days."""
        days = ctx.arg_num('days', 7, 1, 30)
        return jsonify(accessrules.traffic(conn(), days=days))
