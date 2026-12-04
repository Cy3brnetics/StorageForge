"""Web routes: the optional agent (sfagent.py, docs/agent.md). Reading takes keys.view. Everything else takes keys.manage and a fresh
password, because enrolling an agent pins a key and gives a host a new way to speak to the controller: switching the agent on for
a host, setting it up there (and again, in place), starting and stopping it, checking it from outside, choosing its plugins, and
removing it. A plugin that declares privileges on the host (choosing it, or applying it again when the agent is set up again), a
receiver key that changed, an agent's ML-DSA-87 key that changed, and enrolling an agent again where one was wiped (roadmap 11.3)
need agent.privilege as well. Each is in the audit log. What an agent reported is read
with hosts.view, every row labelled as the agent's claim.

Nothing here is a GET that reaches a host: asking a host for its agent's status is a POST."""
from __future__ import annotations

import json

from flask import jsonify, request
from flask_login import current_user, login_required

from . import agentaction, agentconsole, agentdisks, agentfiles, agentguard, agentmonitor, agentnetwork, agentscan, agentwatch, deploy, sfagent


def register(web, ctx):
    core, db, conn, actor, json_body, password_confirmed = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed

    def refused(exc):
        return jsonify(error=str(exc), code=getattr(exc, 'code', None)), 404 if isinstance(exc, LookupError) else 409

    @web.get('/api/agents')
    @login_required
    def api_agents():
        image = None
        try:
            image = sfagent.agent_image()
        except sfagent.AgentError:
            pass
        return jsonify(agents=sfagent.view(conn()), image=image, manager=sfagent.MANAGER, agent_user=sfagent.AGENT_USER, plugins=sfagent.release_plugins(),
                       old_tunnels=agentwatch.old_tunnels(conn()), batch_signatures=agentwatch.batch_signatures(conn()))

    @web.put('/api/agents/<host>')
    @login_required
    @password_confirmed
    def api_agent_switch(host):
        on = json_body().get('enabled') is True
        try:
            got = sfagent.switch(conn(), host, on, actor())
        except (LookupError, sfagent.AgentError) as exc:
            return refused(exc)
        core.audit(conn(), actor(), 'agent.switch', 'ok', got['host'], {'enabled': on})
        return jsonify(got | {'public_key': None, 'hint': sfagent.runtime_hint(conn(), got['host']) if on else None})

    @web.post('/api/agents/<host>/install')
    @login_required
    @password_confirmed
    def api_agent_install(host):
        b = json_body()
        name = deploy.canonical(conn(), host)
        try:      # what can be refused without touching the host is refused here, where the answer is seen at once
            sfagent.install_precheck(conn(), name, after_wipe_ok='agent.privilege' in current_user.permissions)
        except sfagent.AgentError as exc:
            if exc.code == 'privilege':
                # only an admin enrolls an agent again where one was wiped (roadmap 11.3)
                core.audit(conn(), actor(), 'agent.install', 'denied', name, {'after_wipe': True})
                return jsonify(error=str(exc), code='privilege'), 403
            return refused(exc)
        gid = sfagent.start_install(db, name, actor(), install_podman=b.get('install_podman') is True, accept_new_key=b.get('accept_new_key') is True)
        return jsonify(host=name, group_id=gid), 202

    @web.post('/api/agents/<host>/<any("start", "stop", "restart", "status", "check"):verb>')
    @login_required
    @password_confirmed
    def api_agent_lifecycle(host, verb):
        json_body()
        if verb == 'check':
            # the check from outside, now rather than on the timer; any finding wipes the agent (roadmap 11.3)
            got = agentguard.check(db, host, actor())
            core.audit(conn(), actor(), 'agent.check', 'ok' if got.get('checked') else 'failed', got['host'],
                       {'clean': got.get('clean'), 'findings': len(got.get('findings') or []), 'why': got.get('why')})
            return jsonify(got)
        try:
            got = sfagent.lifecycle(db, host, verb, actor())
        except (LookupError, sfagent.AgentError) as exc:
            core.audit(conn(), actor(), f'agent.{verb}', 'failed', host, {'error': str(exc)[:300]})
            return refused(exc)
        if verb == 'status':
            core.audit(conn(), actor(), 'agent.status', 'ok', got['host'], {'running': got['running'], 'key_matches': got['key_matches']})
        return jsonify(got)

    @web.post('/api/agents/monitoring')
    @login_required
    @password_confirmed
    def api_agent_monitoring():
        """A monitoring-only host (roadmap 11.5): the controller has no SSH scan key and no deploy access there, and storageforge-agentctl
        is the only way in. Registers it, with its agent switched on; the setup is run on the host by hand."""
        b = json_body()
        try:
            got = agentmonitor.register(conn(), str(b.get('host') or ''), str(b.get('address') or ''), int(b.get('port') or 22), str(b.get('arch') or ''), actor(), os_family=str(b.get('os') or 'linux'))
        except (ValueError, LookupError, agentmonitor.MonitoringError, sfagent.AgentError) as exc:
            core.audit(conn(), actor(), 'agent.monitoring', 'failed', str(b.get('host') or '')[:100], {'error': str(exc)[:300]})
            return refused(exc)
        core.audit(conn(), actor(), 'agent.monitoring', 'ok', got['host'], {'address': str(b.get('address'))[:100], 'mode': 'monitoring'})
        return jsonify(got | {'public_key': None}), 201

    @web.get('/api/agents/<host>/setup')
    @login_required
    def api_agent_setup(host):
        """The setup script for a monitoring-only host, run there by hand, and the program it installs: public keys, and for an enrolled
        agent the manifest the host runs, this controller's own copy, signed again with both keys (audited as agent.manifest-resign)."""
        if 'keys.manage' not in current_user.permissions:
            return jsonify(error='this takes keys.manage'), 403
        try:
            return jsonify(agentmonitor.setup(db, host, actor()))
        except (agentmonitor.MonitoringError, sfagent.AgentError) as exc:
            return refused(exc)

    @web.get('/api/agents/program/<arch>')
    @login_required
    def api_agent_program(arch):
        """storageforge-agentctl for a kind of machine, for a setup run by hand."""
        if 'keys.manage' not in current_user.permissions:
            return jsonify(error='this takes keys.manage'), 403
        from flask import Response
        try:
            data = sfagent.agentctl_program(arch)
        except sfagent.AgentError as exc:
            return refused(exc)
        return Response(data, mimetype='application/octet-stream', headers={'Content-Disposition': 'attachment; filename=storageforge-agentctl'})

    @web.post('/api/agents/<host>/adopt')
    @login_required
    @password_confirmed
    def api_agent_adopt(host):
        """The line the setup printed on a monitoring-only host: its machine id and SSH host key. Pinning a host key and enrolling the only
        way into a host take an admin (agent.privilege), as a person who compared the key with the host's own."""
        b = json_body()
        name = deploy.canonical(conn(), host)
        if 'agent.privilege' not in current_user.permissions:
            core.audit(conn(), actor(), 'agent.adopt', 'denied', name, {})
            return jsonify(error='adopting a monitoring-only host pins its host key: that takes agent.privilege, which admins hold', code='privilege'), 403
        try:
            got = agentmonitor.adopt(db, name, str(b.get('line') or '')[:2000], actor(), install_podman=b.get('install_podman') is True)
        except (LookupError, agentmonitor.MonitoringError, sfagent.AgentError) as exc:
            core.audit(conn(), actor(), 'agent.adopt', 'failed', name, {'error': str(exc)[:300]})
            return refused(exc)
        core.audit(conn(), actor(), 'agent.adopt', 'ok', name, {'host_key': got.get('host_key'), 'state': got.get('state')})
        return jsonify(got)

    @web.get('/api/agents/<host>/records')
    @login_required
    def api_agent_records(host):
        """What the host's agent reported, each row labelled as its claim, and the receiver's own count of what came."""
        name = deploy.canonical(conn(), host)
        plugin = request.args.get('plugin') or None
        return jsonify(host=name, label=agentwatch.LABEL, peer=agentwatch.peer(conn(), name),
                       records=agentwatch.records(conn(), name, plugin=plugin, limit=request.args.get('limit', 100, type=int)),
                       actions=agentaction.recent(conn(), name, 20), disks=agentdisks.disks(conn(), name), files=agentfiles.recent(conn(), name, 100),
                       files_state=agentfiles.state(conn(), name), inventory=agentscan.view(conn(), name),
                       health=agentwatch.health(conn(), name), shares=agentnetwork.view(conn(), name),
                       console_grants=agentconsole.recent(conn(), name))

    @web.post('/api/agents/<host>/plugins')
    @login_required
    @password_confirmed
    def api_agent_plugins(host):
        """Which signed plugins of the release the host's agent runs. A plugin that declares any privilege (a mount, a capability, a
        device, the host's network or process table, a host group), and taking a receiver key that changed, need agent.privilege
        as well, which only admins hold: privilege needs a person (roadmap 11.2)."""
        b = json_body()
        names = b.get('plugins') if isinstance(b.get('plugins'), list) else []
        accept = b.get('accept_new_key') is True
        name = deploy.canonical(conn(), host)
        try:
            chosen = [sfagent.release_plugin(sfagent.host_arch(conn(), name), str(n)) for n in names[:32]]
        except (LookupError, sfagent.AgentError) as exc:
            return refused(exc)
        privileged = sorted(json.loads(d)['name'] for d, _s, _k in chosen if json.loads(d).get('needs'))
        if (privileged or accept) and 'agent.privilege' not in current_user.permissions:
            core.audit(conn(), actor(), 'agent.plugins', 'denied', name, {'privileged': privileged, 'accept_new_key': accept})
            why = (f'{", ".join(privileged)} declares privileges on the host' if privileged else 'taking a new receiver key') + ': that takes agent.privilege, which admins hold'
            if any(n in sfagent.ROOT_IN_EFFECT for n in privileged):
                why += '. The files plugin is root on the host in effect'
            return jsonify(error=why, code='privilege'), 403
        try:
            got = sfagent.apply(db, name, chosen, actor=actor(), accept_new_key=accept)
        except (LookupError, sfagent.AgentError) as exc:
            core.audit(conn(), actor(), 'agent.plugins', 'failed', name, {'plugins': names[:32], 'error': str(exc)[:300]})
            return refused(exc)
        core.audit(conn(), actor(), 'agent.plugins', 'ok', name, {'plugins': [json.loads(d)['name'] for d, _s, _k in chosen], 'privileged': privileged,
                                                                   'root_in_effect': [n for n in privileged if n in sfagent.ROOT_IN_EFFECT], 'accept_new_key': accept})
        if any(n in sfagent.ROOT_IN_EFFECT for n in privileged):
            # beside what the apply warned of itself (an ML-DSA-87 key it could not pin), never in its place
            got = got | {'warning': ' '.join(w for w in (got.get('warning'), sfagent.PLUGIN_NOTES['files']) if w)}
        return jsonify(got)

    @web.post('/api/agents/<host>/setup-again')
    @login_required
    @password_confirmed
    def api_agent_setup_again(host):
        """Set an enrolled agent up again in place, keeping its identity: through deploy access as a background job (202 with a group
        id, as an install), or, on a monitoring-only host, from the line the setup printed when an admin ran it there by hand. Its
        plugins are applied again, so a plugin that declares privileges takes agent.privilege here as it does under Plugins."""
        b = json_body()
        name = deploy.canonical(conn(), host)
        try:
            name = sfagent.setup_again_precheck(conn(), name)
            chosen, _gone = sfagent.again_plugins(conn(), name)
        except (LookupError, sfagent.AgentError) as exc:
            core.audit(conn(), actor(), 'agent.setup-again', 'failed', name, {'error': str(exc)[:300]})
            return refused(exc)
        privileged = sorted(json.loads(d)['name'] for d, _s, _k in chosen if json.loads(d).get('needs'))
        if privileged and 'agent.privilege' not in current_user.permissions:
            core.audit(conn(), actor(), 'agent.setup-again', 'denied', name, {'privileged': privileged})
            return jsonify(error=f'{", ".join(privileged)} declares privileges on the host, and setting the agent up again applies its plugins '
                                 'again: that takes agent.privilege, which admins hold', code='privilege'), 403
        if (sfagent.get(conn(), name) or {}).get('mode') == 'monitoring':
            line = str(b.get('line') or '')[:2000]
            if not line.strip():
                return jsonify(error=f'{name} is monitoring only: run the setup on it by hand (Get setup instructions) and send the line it prints '
                                     'beginning storageforge-agent-adopt', code='line'), 400
            try:
                return jsonify(agentmonitor.adopt_again(db, name, line, actor()))
            except (LookupError, agentmonitor.MonitoringError, sfagent.AgentError) as exc:
                return refused(exc)
        gid, detail = sfagent.start_setup_again(db, name, actor())
        return jsonify(host=name, group_id=gid, detail=detail), 202

    @web.post('/api/agents/<host>/mldsa/accept')
    @login_required
    @password_confirmed
    def api_agent_mldsa_accept(host):
        """Take the ML-DSA-87 key the host's agent came back with, other than the pinned one: its batches signed with it are refused
        until then. Like a receiver key that changed, it takes agent.privilege, which admins hold. expect is the fingerprint the admin
        was shown: a key that changed since is refused (409, code pending-changed), so the page asks again."""
        b = json_body()
        name = deploy.canonical(conn(), host)
        if 'agent.privilege' not in current_user.permissions:
            core.audit(conn(), actor(), 'agent.mldsa-accept', 'denied', name, {})
            return jsonify(error='taking an agent\'s new ML-DSA-87 key takes agent.privilege, which admins hold', code='privilege'), 403
        expect = b.get('expect')
        if not isinstance(expect, str) or not expect.strip() or len(expect) > 200:
            return jsonify(error='name the fingerprint of the key you accept (expect), as the page showed it', code='expect'), 400
        try:
            return jsonify(sfagent.accept_mldsa(db, name, actor(), expect=expect.strip()))
        except (LookupError, sfagent.AgentError) as exc:
            return refused(exc)

    @web.delete('/api/agents/<host>')
    @login_required
    @password_confirmed
    def api_agent_remove(host):
        try:
            return jsonify(sfagent.remove(db, host, actor()))
        except (LookupError, sfagent.AgentError) as exc:
            return refused(exc)
