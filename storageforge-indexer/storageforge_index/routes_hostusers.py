"""Web routes: host accounts in bulk (hostusers.py). Every route takes hostusers.manage (permissions.py); one that runs on hosts also
takes deploy.report or deploy.apply, a privileged group in the list (adding one, or changing or setting the password of an account in
one) takes hosts.command, as does removing an account in one or adopting an account that was on a host before StorageForge, and
deleting a home folder takes deploy.destructive. A run started by someone without hosts.command carries every row as if saved without
it (hostusers.deploy_items), so it applies nothing that needs it.
Privilege is also judged on each host: a row saved (or given a password) by someone without hosts.command carries host_command 0, and
the sync script then makes or changes an account on a host only where the host shows it, as asked for (name, UID, primary group and
the groups added), unprivileged (privileged_want in hostusers.SYNC_BODY). need_groups below is only a first gate: its fixed list
cannot see a host's own sudo, doas or polkit groups, which the host checks.
A password is in one answer only, the one that set it, as a CSV; it is in no audit row, run output or stored script."""
from __future__ import annotations

import time

from flask import jsonify, request
from flask_login import current_user, login_required

from . import deploy, hostusers


def register(web, ctx):
    core, db, conn, actor, need, json_body, password_confirmed = ctx.core, ctx.db, ctx.conn, ctx.actor, ctx.need, ctx.json_body, ctx.password_confirmed

    def need_groups(groups):
        if hostusers.privileged(groups):
            need('hosts.command')      # sudo, wheel, docker and the like are root by another name

    def has_host_command() -> bool:
        return 'hosts.command' in current_user.permissions

    def start(c, mode: str, title: str, passwords: dict | None = None) -> str | None:
        need('deploy.apply' if mode == 'apply' else 'deploy.report')
        items = hostusers.deploy_items(c, mode, passwords, has_host_command())
        if not items:
            return None
        who = actor()
        return deploy.start_group(db, items, who, title=title, kind=hostusers.KIND, ref='all', mode=mode,
                                  options={'passwords': bool(passwords)}, stop_on_failure=False)

    def answer(c, gid, sent=True, **extra):
        note = {'note': 'no host is set up for deploys yet: saved, nothing sent'} if sent and not gid else {}
        return jsonify(users=hostusers.listing(c), group=gid, **note, **extra)

    def password_csv(c, passwords: dict, rows=None) -> dict:
        rows = rows if rows is not None else hostusers.listing(c)
        now = int(time.time())
        return {'csv': hostusers.csv_text(rows, passwords, hostusers.targets(c, rows), now),
                'filename': time.strftime('host-passwords-%Y%m%d-%H%M%S.csv', time.gmtime(now))}

    @web.get('/api/hostusers')
    @login_required
    def api_hostusers():
        c = conn()
        return jsonify(users=hostusers.listing(c), removed=[u for u in hostusers.listing(c, removed=True) if u['removed_at']],
                       hosts=hostusers.enrolled_hosts(c), shells=list(hostusers.SHELLS),
                       privileged_groups=sorted(hostusers.PRIVILEGED_GROUPS), min_password=hostusers.MIN_PASSWORD)

    @web.post('/api/hostusers')
    @login_required
    @password_confirmed
    def api_hostusers_create():
        body = json_body()
        c = conn()
        need_groups(hostusers._groups(body.get('groups')))
        given = str(body.get('password') or '')
        password = hostusers.check_password(given) if given else hostusers.generate_password()
        need('deploy.apply')                   # the check before anything is saved: a create is always applied
        u = hostusers.create(c, body, actor(), has_host_command())
        gid = start(c, 'apply', f'host users: add {u["username"]}', {u['username']: password})
        if gid:
            hostusers.mark_passwords(c, [u['username']])
        core.audit(c, actor(), 'hostusers.add', 'ok', None, {k: u[k] for k in ('username', 'uid', 'groups', 'hosts', 'samba')}
                   | {'group': gid, 'password': 'given' if given else 'generated'})
        extra = password_csv(c, {u['username']: password}, [hostusers.get(c, u['username'])]) if gid and not given else {}
        password = given = None
        return answer(c, gid, user=u, **extra)

    @web.route('/api/hostusers/<name>', methods=['PUT', 'DELETE'])
    @login_required
    @password_confirmed
    def api_hostuser(name):
        c = conn()
        body = json_body()
        need('deploy.apply')
        if request.method == 'DELETE':
            remove_home = bool(body.get('remove_home'))
            need_groups(hostusers.get(c, name)['groups'])     # taking a sudo account away is a lock-out of an admin: hosts.command
            if remove_home:
                need('deploy.destructive')
            hostusers.remove(c, name, remove_home, actor(), has_host_command())
            gid = start(c, 'apply', f'host users: remove {name}')
            core.audit(c, actor(), 'hostusers.remove', 'ok', None, {'username': name, 'remove_home': remove_home, 'group': gid})
            return answer(c, gid, removed=name)
        cur = hostusers.get(c, name)
        # any change to an account in a privileged group (unlocking it, putting it on more hosts) is as good as root: hosts.command
        need_groups(cur['groups'] + (hostusers._groups(body['groups']) if 'groups' in body else []))
        u = hostusers.update(c, name, body, actor(), has_host_command())
        gid = start(c, 'apply', f'host users: change {name}')
        core.audit(c, actor(), 'hostusers.update', 'ok', None, {'username': name, 'group': gid,
                   **{k: u[k] for k in ('uid', 'full_name', 'shell', 'groups', 'hosts', 'samba', 'locked') if k in body}})
        return answer(c, gid, user=u)

    @web.post('/api/hostusers/<name>/adopt')
    @login_required
    @password_confirmed
    def api_hostuser_adopt(name):
        """An account of this name and UID that was on a host before StorageForge is taken over there: its password, groups, shell,
        full name, lock and Samba entry become the list's. Without this such an account is a conflict and left alone."""
        c = conn()
        need('hosts.command')
        need('deploy.apply')
        u = hostusers.adopt(c, name, actor())
        gid = start(c, 'apply', f'host users: adopt {name}')
        core.audit(c, actor(), 'hostusers.adopt', 'ok', None, {'username': name, 'uid': u['uid'], 'hosts': u['hosts'], 'group': gid})
        return answer(c, gid, user=u)

    @web.post('/api/hostusers/<name>/forget')
    @login_required
    @password_confirmed
    def api_hostuser_forget(name):
        c = conn()
        hostusers.forget(c, name)
        core.audit(c, actor(), 'hostusers.forget', 'ok', None, {'username': name})
        return answer(c, None, sent=False, forgotten=name)

    @web.post('/api/hostusers/sync')
    @login_required
    @password_confirmed
    def api_hostusers_sync():
        """Every host made to match the list again, or a dry run of it: what a host that was down, or newly enrolled, has missed."""
        mode = json_body().get('mode', 'report')
        if mode not in ('report', 'apply'):
            raise ValueError('mode is report or apply')
        c = conn()
        gid = start(c, mode, f'host users: {"sync" if mode == "apply" else "dry run"}')
        core.audit(c, actor(), 'hostusers.sync', 'ok', None, {'mode': mode, 'group': gid})
        return answer(c, gid)

    @web.post('/api/hostusers/passwords')
    @login_required
    @password_confirmed
    def api_hostusers_passwords():
        """New passwords for every account in the list (or those named), set on each host it is on, Samba too, and given back once as a
        CSV. A password typed by a person is taken for one account only."""
        body = json_body()
        c = conn()
        rows = hostusers.listing(c)
        where = hostusers.targets(c, rows)
        names = body.get('users') or [r['username'] for r in rows]
        if not isinstance(names, list):
            raise ValueError('users is a list of usernames')
        known = {r['username'] for r in rows}
        unknown = [n for n in names if n not in known]
        if unknown:
            raise LookupError(f'not in the list: {", ".join(map(str, unknown))}')
        skipped = [n for n in names if not where.get(n)]
        names = [n for n in names if where.get(n)]
        if not names:
            raise ValueError('none of these accounts is on a host set up for deploys')
        groups_of = {r['username']: r['groups'] for r in rows}
        need_groups([g for n in names for g in groups_of[n]])     # whoever sets the password of a sudo account can sign in as root
        given = str(body.get('password') or '')
        if given and len(names) != 1:
            raise ValueError('a password you type is for one account; leave it empty to make a new one for each')
        passwords = {n: hostusers.check_password(given) if given else hostusers.generate_password() for n in names}
        hostusers.judge(c, names, has_host_command())     # before the script is made: it carries who may change a privileged account
        gid = start(c, 'apply', f'host users: new passwords for {names[0] if len(names) == 1 else f"{len(names)} accounts"}', passwords)
        hostusers.mark_passwords(c, names)
        core.audit(c, actor(), 'hostusers.passwords', 'ok', None, {'users': names, 'skipped': skipped, 'group': gid,
                                                                    'password': 'given' if given else 'generated'})
        extra = {} if given else password_csv(c, passwords)
        passwords = given = None
        return answer(c, gid, changed=names, skipped=skipped, **extra)
