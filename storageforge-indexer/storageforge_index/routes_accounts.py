"""Web routes: the people who have used the web UI, roles, and which sign-in groups give which role. See permissions.py for who may
reach them. Accounts themselves (names, passwords, second factors) are the sign-in service's (authelia.py; `storageforge-index authelia
user ...` on the machine): there is no account to make, no password to set and no invite link here any more. What stays is what the web UI
decides: a person can be turned off here whatever the sign-in service says, and roles and the groups that give them."""
from __future__ import annotations

from flask import abort, jsonify, request
from flask_login import current_user, login_required

from . import authelia, identity, permissions, users


def register(web, ctx):
    core, conn, actor, json_body = ctx.core, ctx.conn, ctx.actor, ctx.json_body
    password_stale, password_confirmed, may_hand_out = ctx.password_stale, ctx.password_confirmed, ctx.may_hand_out

    def account_rows():
        return jsonify(users=[u for u in users.listing(conn()) if not u['username'].startswith('~')], managed_by='sign-in service')

    # Reading the list needs no fresh confirmation: opening Audit read it, and Cancel still showed the panel, so the prompt guarded nothing.
    @web.get('/api/users')
    @login_required
    def api_users():
        return account_rows()

    @web.route('/api/users/<name>', methods=['PUT', 'DELETE'])
    @login_required
    @password_confirmed
    def api_user(name):
        may_hand_out(users.role_of(conn(), name) or '')
        if request.method == 'DELETE':
            users.keep_an_admin(conn(), name)
            users.remove(conn(), name)
            core.audit(conn(), actor(), 'user.remove', 'ok', None, {'username': name})
            return jsonify(removed=name)
        body = json_body()
        if 'role' in body:
            abort(400, description='a role comes from the person\'s groups in the sign-in service: change their groups there, '
                                   'or which group gives which role (Roles)')
        if body.get('disabled'):
            users.keep_an_admin(conn(), name)
        if 'disabled' in body:
            users.set_disabled(conn(), name, bool(body['disabled']))
        core.audit(conn(), actor(), 'user.update', 'ok', None, {'username': name, **{k: body[k] for k in ('disabled',) if k in body}})
        return account_rows()

    @web.route('/api/roles', methods=['GET', 'POST'])
    @login_required
    def api_roles():
        if request.method == 'POST':
            stale = password_stale()
            if stale:
                return stale
            save_role(str(json_body().get('name') or ''), new=True)
        catalog = [dict(group=g, permissions=[dict(name=n, text=t, high_risk=r) for n, t, r in ps]) for g, ps in permissions.CATALOG]
        return jsonify(roles=users.list_roles(conn()), catalog=catalog, groups=identity.describe(conn())['groups'])

    def save_role(name: str, new: bool):
        body = json_body()
        wanted = body.get('permissions')
        if isinstance(wanted, list) and not ({str(p) for p in wanted} & permissions.ALL) <= current_user.permissions:
            abort(403, description='a role cannot allow what your account cannot do')
        if not new:
            may_hand_out(name)
        users.save_role(conn(), name, str(body.get('description') or ''), wanted, current_user.username, new)
        core.audit(conn(), actor(), 'role.add' if new else 'role.update', 'ok', None, {'role': name, 'permissions': wanted})

    @web.put('/api/roles/groups')
    @login_required
    @password_confirmed
    def api_role_groups():
        """Which sign-in groups give which role. Nobody maps a group to a role that can do more than they can, and the sign-in service's
        own access control is written again to let exactly these groups through."""
        groups = json_body().get('groups')
        if not isinstance(groups, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in groups.items()):
            raise ValueError('groups is {"group": "role"}')
        before = identity.mapping(conn())
        for g in set(before) | set(groups):          # what changes: the role a group gave, and the one it gives now
            if before.get(g) != groups.get(g):
                for role in {before.get(g), groups.get(g)} - {None}:
                    if users.role_exists(conn(), role):
                        may_hand_out(role)
        try:
            got = identity.set_mapping(conn(), groups, actor())
        except identity.IdentityError as exc:
            raise ValueError(str(exc)) from None
        written = rewrite_sign_in(got)
        core.audit(conn(), actor(), 'role.groups', 'ok', None, {'groups': got, 'sign_in_config': written})
        return jsonify(groups=identity.describe(conn())['groups'], sign_in_config=written)

    def rewrite_sign_in(groups_to_roles: dict) -> bool:
        from . import branding
        try:
            return authelia.rewrite(authelia.folder(), groups_to_roles, branding.name(conn()) or '')
        except (OSError, authelia.AutheliaError):
            return False

    @web.route('/api/roles/<name>', methods=['PUT', 'DELETE'])
    @login_required
    @password_confirmed
    def api_role(name):
        if request.method == 'PUT':
            save_role(name, new=False)
            return jsonify(saved=name)
        may_hand_out(name)
        if name not in identity.BUILTIN and name in identity.mapping(conn()).values():
            abort(409, description=f'a sign-in group gives the role {name}: map that group to another role first')
        users.remove_role(conn(), name)
        core.audit(conn(), actor(), 'role.remove', 'ok', None, {'role': name})
        return jsonify(removed=name)
