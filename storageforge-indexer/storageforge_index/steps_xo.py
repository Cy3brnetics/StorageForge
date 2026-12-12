"""A VM made on Xen Orchestra (XCP-ng) from a VM template, with its cloud-init, through the API connection (CT-09): StorageForge's first
write through a platform's API, and the first plan step that runs in the controller rather than in a signed script on a host.

    plan step xo-vm, host api:CONNECTION
        check (plan save, the check route)   the connection, its action list, its last read, the template's rendering: reads the index only
        report (a dry run)                   GET the pool, the VM template and the VMs: what an apply would make. Writes nothing
        apply                                the same reads, then one POST /pools/POOL/actions/create_vm?sync=true, unless a VM made by this
                                             step is already there (found by its marker), and an audit row platform.write

Every place this write is gated:
    the action list   create-vm must be turned on for the connection (PUT /api/keys/platforms/ID/actions, keys.manage and a fresh
                      password, audited platform.actions). apiconn.Client.act refuses the POST otherwise, before anything is sent
    the platform      the token's own RBAC role must hold vm create, narrowed to a pool (the guide shows it when the action is turned on)
    the plan          saved (plans.edit), its check shows what it makes, and applied as any plan is (deploy.apply and a fresh password),
                      with the dry run's digest checked when the apply names the dry run it follows
    the audit         deploy.changes for the run and platform.write for the POST itself, naming the connection, the pool, the template,
                      the VM and the sha256 of the cloud config: never its text, and never the token

A secret is refused (CT-04): Xen Orchestra keeps the cloud config on a config-drive disk that anyone who may read or export the VM reads.
The VM made this way depends on nothing of the controller: its cloud-init is on its own config drive, and nothing on it calls back.
"""
from __future__ import annotations

import hashlib
import re

from . import apiconn, apiread, apixo, changes, cloudinit, cloudinit_store
from .changes import F

KIND = 'xo-vm'
ACTION = 'create-vm'
PREFIX = 'api:'                    # a step that runs in the controller names the connection it goes through as its host: api:NAME
TARGET = 'xo'
UUID = re.compile(r'[0-9A-Za-z_-]{1,64}')     # what apixo._uuid takes as an object id

changes.CHECKS['xouuid'] = UUID

FIELDS = [
    F('name', 'vmname', 'VM name, and its host name', required=True, placeholder='web-01'),
    F('pool', 'xouuid', 'Pool (its UUID)', required=True, placeholder='b7569d99-30f8-178a-7d94-801de3e29b5b'),
    F('template', 'xouuid', 'VM template (its UUID, in that pool)', required=True),
    F('user', 'user', 'Login account', placeholder='admin'),
    F('ssh_key', 'pubkey', 'Its SSH public key', placeholder='ssh-ed25519 AAAA… you@laptop'),
    F('sudo', 'choice', 'sudo for that account', options=['', 'nopasswd', 'none'], default=''),
    F('boot', 'bool', 'Start it once it is made (cloud-init runs at its first start)', default=True),
    F('cloudinit', 'cloudinit', 'Cloud-init template (empty: the login account only)', placeholder='web-base'),
    F('cloudinit_values', 'tvalues', "The template's parameters", placeholder='address=10.0.4.21%2F24'),
]


def connection_name(host: str) -> str | None:
    h = str(host or '')
    return h[len(PREFIX):] if h.startswith(PREFIX) and apiconn.NAME.fullmatch(h[len(PREFIX):]) else None


def marker(plan_id, step_id: str, p: dict) -> str:
    """What finds the VM this step made, kept in the VM's description: Xen Orchestra accepts two VMs of one name, so a retry looks for it
    before it makes anything."""
    text = '\0'.join(str(x) for x in (plan_id or 0, step_id, p.get('name'), p.get('pool'), p.get('template')))
    return 'storageforge-step-' + hashlib.sha256(text.encode()).hexdigest()[:16]


def description(mark: str) -> str:
    return f'made by StorageForge ({mark})'


def readonly_text(name: str) -> str:
    return (f'This connection only reads. To make VMs here, allow "create VMs" on Connections > {name}, and give the controller\'s role '
            'vm:create narrowed to a pool (the guide shows the commands)')


def _row(conn, host: str, say) -> dict | None:
    name = connection_name(host)
    if not name:
        say('crit', f'a Xen Orchestra VM is made through a platform connection: its host is api:CONNECTION, not {host}')
        return None
    row = apiconn.by_name(conn, name)
    if not row:
        say('crit', f'there is no platform connection named {name}')
        return None
    if row['kind'] != 'xo':
        say('crit', f'{name} is a {row["title"]} connection: this step makes VMs on Xen Orchestra only')
        return None
    if row['state'] in ('certificate-unaccepted', 'certificate-changed'):
        say('crit', f'the certificate of {name} is not accepted: accept it under Keys, Platform connections')
        return None
    return row


def title(p: dict) -> str:
    return f'Xen Orchestra VM {p["name"]} from template {p["template"][:13]}'


def check_xo(conn, c, h, p, say):
    """Reads the index only: the connection, whether it may make VMs, what its last read saw, and the template's rendering for Xen
    Orchestra. h is {'name': the task's host} for a step that runs in the controller."""
    row = _row(conn, (h or {}).get('name'), say)
    if not row:
        return
    if ACTION not in row['actions']:
        say('crit', readonly_text(row['name']))
    seen: dict[str, list] = {}
    for o in apiread.objects(conn, row['conn_id']):
        seen.setdefault(o['kind'], []).append(o)
    pools = {o['ref']: o for o in seen.get('xo-pool', [])}
    if not row.get('read_at'):
        say('note', f'{row["name"]} has not been read yet: the pool and the template are looked for when the step runs')
    elif p['pool'] not in pools:
        say('crit', f'pool {p["pool"]} is not one {row["name"]} read: read the connection again, or name a pool it sees')
    else:
        same = [o for o in seen.get('vm', []) if o.get('name') == p['name'] and o.get('pool') == p['pool']]
        if same:
            say('warn', f'pool {pools[p["pool"]].get("name") or p["pool"]} already has a VM named {p["name"]}: Xen Orchestra accepts two of one name, '
                        'so this makes a second one unless it is the one this step made (found by its description)')
    say('note', f'runs in the controller, not on a host: one request to Xen Orchestra through {row["name"]}, recorded in the audit log. '
                'The VM keeps its cloud-init on its own config drive and depends on nothing of the controller')
    login = p['user'] or 'admin'
    if not p['ssh_key']:
        say('warn', f'no SSH key for {login}: nobody can log in to the new VM')
    tmpl = cloudinit_store.say_step(conn, p, TARGET, say, login=login, host=row['name'], step=KIND)
    if tmpl is None and not str(p.get('cloudinit') or '').strip():
        say('note', f'first boot: the login account {login} only (no cloud-init template)')
    if (p['sudo'] or 'nopasswd') == 'nopasswd':
        say('note', f'{login} gets sudo without a password' + (': its SSH key is root on the VM' if p['ssh_key'] else ''))
    if not p['boot']:
        say('note', 'the VM is made and not started: its cloud-init runs when it is first started')


def _say(out: list, level: str, text: str) -> None:
    out.append(f'  {level:<9} {text}\n')


def run(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    """changes.CONTROLLER's hook: the step in a report (reads only) or an apply (the reads, then one POST). Returns 0, or 1 with a
    conflict line. Nothing of the token, and no cloud config text, goes into out."""
    from .vault import AuditLog, Vault
    p = t['params']
    out.append(f'\n{title(p)}\n')
    problems = []
    row = _row(conn, t['host'], lambda lv, text: problems.append(text))
    if not row:
        _say(out, 'conflict', problems[0])
        return 1
    name = row['name']
    try:
        r, pinned = cloudinit_store.render_step(conn, p, TARGET)
    except cloudinit.TemplateError as e:
        _say(out, 'conflict', '; '.join(e.problems))
        return 1
    except (LookupError, ValueError) as e:
        _say(out, 'conflict', str(e))
        return 1
    seed = f'{pinned["name"]} v{pinned["version"]}' if pinned else 'the login account only'
    ud = r.files['user-data']
    _say(out, '', f'cloud config: {seed}, {cloudinit_store.size_text(len(ud))}, sha256 {r.sha256["user-data"]}'
         + (f'; network config, sha256 {r.sha256["network-config"]}' if r.files.get('network-config') else ''))
    mark = marker(plan.get('id'), t['id'], p)
    try:
        with apiconn.open_client(db, conn, row) as client:
            pool = apixo.parse_pool(client.get(f'/pools/{client.seg(p["pool"])}', fields='id,name_label'))
            if not pool.get('id'):
                _say(out, 'conflict', f'{name} does not show pool {p["pool"]}: the token may not read it')
                return 1
            tpl = apixo.parse_vm_template(client.get(f'/vm-templates/{client.seg(p["template"])}', fields='id,name_label,$pool'))
            if not tpl.get('id'):
                _say(out, 'conflict', f'{name} does not show VM template {p["template"]}')
                return 1
            if tpl.get('pool') and tpl['pool'] != pool['id']:
                _say(out, 'conflict', f'VM template {tpl.get("name") or p["template"]} is in another pool than {pool.get("name") or p["pool"]}')
                return 1
            _say(out, 'ok', f'pool {pool.get("name") or pool["id"]} and VM template {tpl.get("name") or tpl["id"]} are there')
            made = [v for v in apixo.parse_made(client.get('/vms', fields='id,name_label,name_description,tags'))['vms']
                    if mark in (v.get('description') or '') or mark in v.get('tags', [])]
            if made:
                _say(out, 'ok', f'VM {made[0].get("name") or p["name"]} ({made[0]["id"]}) is there: this step made it, so nothing is made again')
                return 0
            if ACTION not in row['actions']:
                _say(out, 'conflict', readonly_text(name))
                return 1
            if mode != 'apply':
                _say(out, 'missing', f'would: make VM {p["name"]} from {tpl.get("name") or tpl["id"]} in pool {pool.get("name") or pool["id"]}, with its cloud config'
                                     + (', and start it' if p['boot'] else ', not started'))
                return 0
            # the hash of nothing for each account, made here once for this VM: no host runs Bash for this step
            values = {s: cloudinit.random_hash() for s in r.slots if s.startswith('randhash:')}
            cloud = cloudinit.fill(ud, values).decode()
            body = {'name_label': p['name'], 'name_description': description(mark), 'template': tpl['id'], 'boot': bool(p['boot']), 'cloud_config': cloud}
            if r.files.get('network-config') is not None:
                body['network_config'] = r.files['network-config'].decode()
            path = f'/pools/{client.seg(pool["id"])}/actions/create_vm'
            detail = {'connection': name, 'action': ACTION, 'path': path, 'pool': pool['id'], 'template': tpl['id'], 'vm_name': p['name'], 'marker': mark,
                      'cloud_config_sha256': hashlib.sha256(cloud.encode()).hexdigest(), 'cloudinit': seed, 'plan': plan.get('id'), 'step': t['id']}
            try:
                got = apixo.parse_created(client.act(path, body, ACTION, query={'sync': 'true'}))
            except apiconn.ApiError as e:
                with Vault(db, conn).unlock() as v:
                    AuditLog(db, conn, v.audit_key).append(actor, 'platform.write', 'denied' if isinstance(e, (apiconn.Refused, apiconn.ReadOnly)) else 'failed',
                                                           t['host'], row['cert_sha256'], {**detail, 'error': client.clean(str(e))[:300]})
                raise
            finally:
                body = cloud = None
            with Vault(db, conn).unlock() as v:
                AuditLog(db, conn, v.audit_key).append(actor, 'platform.write', 'ok', t['host'], row['cert_sha256'], {**detail, 'vm': got.get('id')})
            _say(out, '->', f'made VM {p["name"]}' + (f' ({got["id"]})' if got.get('id') else '') + (' and started it' if p['boot'] else ''))
            return 0
    except (apiconn.CertificateChanged, apiconn.NotPinned) as e:
        apiconn.record_failure(conn, row, e)
        _say(out, 'conflict', apiconn._clean(str(e)))
        return 1
    except apiconn.ApiError as e:
        _say(out, 'conflict', apiconn._clean(str(e)))
        return 1


def makers(conn) -> list[dict]:
    """The Xen Orchestra connections a VM can be made through, for the Workloads page: each with whether its action list allows it and,
    when not, what to do. A connection that only reads is listed too, so the page can say why its button is off."""
    out = []
    for row in apiconn.listing(conn):
        if row['kind'] != 'xo':
            continue
        pools = [{'id': o['ref'], 'name': o.get('name') or o['ref']} for o in apiread.objects(conn, row['conn_id'], 'xo-pool')]
        ok = ACTION in row['actions'] and row['state'] not in ('certificate-unaccepted', 'certificate-changed')
        why = '' if ok else readonly_text(row['name']) if ACTION not in row['actions'] else f'Accept the certificate of {row["name"]} first, under Keys, Platform connections'
        out.append({'connection': row['name'], 'host': PREFIX + row['name'], 'title': row['title'], 'create': ok, 'why': why, 'pools': pools})
    return out


def ansible_of(t):
    raise ValueError('a Xen Orchestra VM is made by the controller itself, through the API: not in a playbook')


changes.register(KIND, {'group': 'Workloads', 'label': 'Make a VM on Xen Orchestra', 'fields': FIELDS,
                        'help': 'From a VM template, through a Xen Orchestra platform connection whose action list allows creating VMs. '
                                'The controller makes it itself, with one request to the API: nothing runs on a host. The VM keeps its cloud-init '
                                'on its own config drive. A template that names a vault secret is refused, since anyone who may read the VM reads that drive.'},
                 (), title, check_xo, ansible_of)
changes.CONTROLLER[KIND] = run
