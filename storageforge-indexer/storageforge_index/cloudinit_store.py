"""Cloud-init templates kept in the database (design 2026-11-26-cloud-init-templates, CT-02).

A template is a name and its versions. Every save checks the body as cloudinit.check reads it and writes a new version, 1, 2, 3, which
is never changed afterwards (the database refuses an UPDATE): its canonical JSON and the sha256 of it. A version is never pruned by
itself, unlike design_versions._make_room, since a saved plan pins one; at MAX_VERSIONS the save is refused instead. A version no saved
plan names may be deleted, and the plans are read as JSON, not matched with LIKE. Removing a template sets removed_at: it leaves the
list and can't be chosen for a new step, and its versions stay, so every plan that pins one keeps rendering. load() checks a version
against its hash, so a body changed in the database by hand is refused rather than rendered.

Login only, the built-in template that is what each writer wrote before templates, has no row: its name is reserved, it is listed
first, and it cannot be saved, removed or compared.

The API (routes_cloudinit.py) and the CLI (`storageforge-index cloudinit`) go through these functions. root_parts() says what in a body
runs as root on every VM made from it, which the API's save asks hosts.command for. preview() renders a saved version, a body being
edited or Login only, with the vault keys' public halves read from ssh_keys: it opens no vault and saves nothing.

A VM step names a template in its cloudinit field (CT-05). pin_steps, a changes.PREPARE hook, pins it to NAME@VERSION:SHA when its plan
is checked or saved; resolve() renders only a pinned name whose hash still matches, and say_step() gives the step check's items.
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from . import cloudinit

MAX_TEMPLATES = 200         # removed ones count too: their versions stay
MAX_VERSIONS = 100          # per template
MAX_NOTE = 200              # what changed in a version, one line
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')     # the secret name rule (secretstore.NAME): never @ or :, which a step's field uses
LOGIN_ONLY = 'login-only'
LOGIN_ONLY_NOTE = 'built in: what each system wrote before templates'
FIELD = cloudinit.FIELD_RE     # a step's cloudinit field: NAME, NAME@VERSION, or NAME@VERSION:SHA once its plan is saved
VM_FIELDS = ('name', 'user', 'ssh_key', 'sudo', 'image', 'host_keys', 'carry', 'network', 'storage')     # a VM step's values a preview takes


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _name(name) -> str:
    name = str(name or '').strip()
    if name.lower() == LOGIN_ONLY:
        raise ValueError('login-only is built in: copy it under a name of your own to change it')
    if not NAME.fullmatch(name):
        raise ValueError(f'{name!r} is not a template name: a letter or digit, then letters, digits, . _ or -, at most 64')
    return name


def _note(note) -> str:
    note = str(note or '').strip()
    if len(note) > MAX_NOTE or re.search(r'[\x00-\x1f\x7f]', note):
        raise ValueError(f'the note of a version is one line of at most {MAX_NOTE} characters')
    return note


def _row(conn, name: str, lock: bool = False) -> dict:
    row = conn.one('SELECT id, name, note, current_version, created_by, created_at, updated_at, removed_at FROM cloudinit_templates '
                   'WHERE lower(name) = lower(:n)' + (' FOR UPDATE' if lock and conn.dialect != 'sqlite' else ''), {'n': str(name or '')})
    if not row:
        raise LookupError(f'there is no cloud-init template {name}')
    return row


def _versions(conn, tid: int) -> list[dict]:
    return conn.dicts('SELECT version, sha256, size_bytes, author, note, created_at FROM cloudinit_template_versions '
                      'WHERE template_id = :t ORDER BY version DESC', {'t': tid})


def vault_key_names(conn) -> set[str]:
    # an ML-DSA-87 key (pqsign.py) signs StorageForge's own signatures and logs in nowhere: no VM is given it as a login key
    return {r[0] for r in conn.all("SELECT name FROM ssh_keys WHERE key_type <> 'mldsa87'")}


def public_keys(conn, names) -> dict:
    """The public half of each vault key named, without its comment (which may hold characters a key field refuses). Public keys are
    read without unlocking the vault."""
    out = {}
    for n in sorted(set(names)):
        pub = conn.scalar("SELECT public_key FROM ssh_keys WHERE name = :n AND key_type <> 'mldsa87'", {'n': n})
        if pub:
            out[n] = ' '.join(pub.split()[:2])
    return out


def _vault_keys_of(body: dict) -> list[str]:
    return [k['vault_key'] for u in body.get('users') or [] for k in u.get('ssh_keys') or [] if 'vault_key' in k]


def used_by(conn) -> dict:
    """Every saved change plan that names a template in a step's cloudinit field: lower-case name -> [{plan_id, plan, version}],
    version None for a name not pinned to one. The bodies are parsed as JSON, so text elsewhere in a plan is not a use."""
    out = {}
    for pid, pname, body in conn.all('SELECT plan_id, name, body_json FROM change_plans ORDER BY plan_id'):
        try:
            tasks = json.loads(body).get('tasks') or []
        except (ValueError, AttributeError):
            continue
        seen = set()
        for t in tasks:
            v = ((t or {}).get('params') or {}).get('cloudinit') if isinstance(t, dict) else None
            m = FIELD.fullmatch(v) if isinstance(v, str) else None
            if not m:
                continue
            key = (m['name'].lower(), int(m['version']) if m['version'] else None)
            if key not in seen:
                seen.add(key)
                out.setdefault(key[0], []).append({'plan_id': pid, 'plan': pname, 'version': key[1]})
    return out


def listing(conn, removed: bool = False) -> list[dict]:
    """Login only first, then each template by name with its newest version, what it does in one line, the systems it fits and the
    saved plans that use it."""
    uses = used_by(conn)
    out = [{'name': LOGIN_ONLY, 'builtin': True, 'note': LOGIN_ONLY_NOTE, 'flavours': list(cloudinit.LOGIN_ONLY), 'used_by': None,
            'summary': LOGIN_ONLY_SUMMARY, 'fits': fits(None)}]
    rows = conn.dicts('SELECT t.id, t.name, t.note, t.current_version, t.created_by, t.created_at, t.updated_at, t.removed_at, '
                      'v.author, v.created_at AS saved_at, v.sha256, v.body_json FROM cloudinit_templates t JOIN cloudinit_template_versions v '
                      'ON v.template_id = t.id AND v.version = t.current_version' + ('' if removed else ' WHERE t.removed_at IS NULL'))
    for r in sorted(rows, key=lambda r: r['name'].lower()):
        plans = uses.get(r['name'].lower(), [])
        try:
            body = json.loads(r['body_json']) if sha(r['body_json']) == r['sha256'] else None
        except ValueError:
            body = None
        out.append({'name': r['name'], 'builtin': False, 'note': r['note'], 'current_version': r['current_version'],
                    'newest': {'version': r['current_version'], 'author': r['author'], 'created_at': r['saved_at'], 'sha256': r['sha256']},
                    'created_by': r['created_by'], 'created_at': r['created_at'], 'updated_at': r['updated_at'], 'removed_at': r['removed_at'],
                    'used_by': len({p['plan_id'] for p in plans}), 'plans': plans,
                    'summary': summary(body) if body is not None else 'its body does not match its hash: it was changed in the database',
                    'fits': fits(body) if body is not None else []})
    return out


LOGIN_ONLY_SUMMARY = 'the login account each VM step names, and nothing else'
# the systems a template is delivered on, by the step that delivers it; each item that delivers a template adds its own (CT-06, CT-07, CT-09)
SYSTEMS = (('vm-create', 'libvirt'), ('incus', 'Incus'), ('pve-vm', 'Proxmox VE'), ('os-install', 'OS install'), ('xo-vm', 'Xen Orchestra'),
           ('truenas-seed', 'TrueNAS'))
TARGET_OF = {'pve-vm': 'pve-snippet', 'xo-vm': 'xo', 'truenas-seed': 'truenas'}      # the target a step renders for, where it is not the step's own name: both of Proxmox's refuse a secret


def _list_text(xs: list, most: int = 3) -> str:
    return ', '.join(xs[:most]) + (f' and {len(xs) - most} more' if len(xs) > most else '')


def summary(body: dict) -> str:
    """What a checked body does, in one line, for the list of templates: "3 users · nginx, chrony · 3 files · fixed address"."""
    parts = []
    if body.get('users'):
        parts.append(_plural(len(body['users']), 'user'))
    if body.get('packages'):
        parts.append(_list_text(body['packages']))
    if body.get('write_files'):
        parts.append(_plural(len(body['write_files']), 'file'))
    commands = len(body.get('runcmd') or []) + len(body.get('bootcmd') or [])
    if commands:
        parts.append(_plural(commands, 'command'))
    if body.get('mounts'):
        parts.append(_plural(len(body['mounts']), 'mount'))
    if body.get('swap'):
        parts.append(f'swap {body["swap"]["size"]}')
    mode = (body.get('network') or {}).get('mode')
    if mode == 'dhcp':
        parts.append('DHCP')
    elif mode == 'static':
        n = sum(len(i['addresses']) for i in body['network']['interfaces'])
        parts.append('fixed address' if n == 1 else 'fixed addresses')
    if body.get('timezone'):
        parts.append(body['timezone'])
    power = (body.get('power_state') or {}).get('mode')
    if power in ('poweroff', 'reboot'):
        parts.append('power off when done' if power == 'poweroff' else 'reboot when done')
    if body.get('params'):
        parts.append(_plural(len(body['params']), 'parameter'))
    if body.get('extra'):
        parts.append('extra cloud-config')
    return ' · '.join(parts) or 'nothing beyond the login account'


def fits(body: dict | None) -> list[dict]:
    """The systems a template (None: Login only) is delivered on, each with ok and, when it cannot go there, the reason: a secret it
    names that the system refuses (CT-04)."""
    out = []
    for step, system in SYSTEMS:
        refused = cloudinit.secrets_refused(body, TARGET_OF.get(step, step)) if body is not None else []
        out.append({'system': system, 'step': step, 'ok': not refused, 'reason': f'secret: {refused[0]}' if refused else ''})
    return out


def _truthy(v) -> bool:
    return v is True or str(v).strip().lower() in ('true', '1', 'yes', 'on')


def from_step(kind: str, params: dict) -> dict:
    """Make a template from this VM: a body of what a filled VM step says beyond its login, which is never copied (the login stays in
    each step). vm-create's guest agent becomes its package and start command, pve-vm's network DHCP on the first card, os-install's
    network dhcp DHCP, and its same and fixed the image's own, since those are copied on the host. No step holds an address, so no
    address parameter is ever made. Saves nothing."""
    if kind not in ('vm-create', 'pve-vm', 'os-install', 'incus', 'xo-vm', 'truenas-seed'):
        raise ValueError(f'a template is made from a vm-create, pve-vm, os-install, incus, xo-vm or truenas-seed step, not {kind}')
    if not isinstance(params, dict):
        raise ValueError('params is an object of the step\'s values')
    vm = re.sub(r'[^A-Za-z0-9._-]', '-', str(params.get('name') or '').strip()).lstrip('._-')[:59] or 'new-vm'
    body = {'note': f'made from the {kind} step {vm}'}
    if kind == 'vm-create' and _truthy(params.get('guest_agent')):
        body['packages'] = ['qemu-guest-agent']
        body['runcmd'] = [['sh', '-c', cloudinit.AGENT_START]]
    elif kind == 'pve-vm' or (kind == 'os-install' and params.get('network') == 'dhcp'):
        body['network'] = {'mode': 'dhcp'}
    return {'name': f'{vm}-base', 'template': body}


def load(conn, name: str, version: int) -> dict:
    """The body of one version, as it was saved. A body that no longer matches its hash is refused."""
    row = _row(conn, name)
    v = conn.one('SELECT body_json, sha256 FROM cloudinit_template_versions WHERE template_id = :t AND version = :v',
                 {'t': row['id'], 'v': int(version)})
    if not v:
        raise LookupError(f'{row["name"]} has no v{version}')
    if sha(v['body_json']) != v['sha256']:
        raise ValueError(f'{row["name"]} v{version} does not match its hash: its body was changed in the database')
    return json.loads(v['body_json'])


def get(conn, name: str, version: int | None = None) -> dict:
    """A template, one version's body (the newest by default) and the list of its versions, newest first."""
    if str(name or '').strip().lower() == LOGIN_ONLY:
        return {'name': LOGIN_ONLY, 'builtin': True, 'note': LOGIN_ONLY_NOTE, 'flavours': list(cloudinit.LOGIN_ONLY), 'versions': []}
    row = _row(conn, name)
    n = int(version) if version else row['current_version']
    body = load(conn, row['name'], n)
    return {**{k: row[k] for k in ('name', 'note', 'current_version', 'created_by', 'created_at', 'updated_at', 'removed_at')},
            'builtin': False, 'version': n, 'template': body, 'versions': _versions(conn, row['id'])}


def save(conn, name: str, body: dict, actor: str, note: str = '') -> dict:
    """Checks body and keeps it as the next version of name, made when there is none. TemplateError lists what is refused."""
    name, note = _name(name), _note(note)
    checked, warns = cloudinit.check(body, vault_key_names(conn))
    text = cloudinit.canonical(checked)
    now = int(time.time())
    with conn.tx():
        try:
            row = _row(conn, name, lock=True)
        except LookupError:
            row = None
        if row is None:
            count = conn.scalar('SELECT count(*) FROM cloudinit_templates')
            if count >= MAX_TEMPLATES:
                raise ValueError(f'there are {count} cloud-init templates, removed ones included, and at most {MAX_TEMPLATES} templates are kept')
            tid = conn.scalar('INSERT INTO cloudinit_templates (name, note, current_version, created_by, created_at, updated_at) '
                              'VALUES (:n, :o, 1, :a, :t, :t) RETURNING id', {'n': name, 'o': checked['note'], 'a': actor, 't': now})
            number = 1
        else:
            if row['removed_at'] is not None:
                raise ValueError(f'{row["name"]} was removed: save under a new name')
            count = conn.scalar('SELECT count(*) FROM cloudinit_template_versions WHERE template_id = :t', {'t': row['id']})
            if count >= MAX_VERSIONS:
                raise ValueError(f'{row["name"]} has {count} versions: delete one that no saved plan uses, or save under a new name')
            tid, name = row['id'], row['name']
            number = row['current_version'] + 1        # the newest is never deleted (delete_version), so this number was never given
            conn.execute('UPDATE cloudinit_templates SET note = :o, current_version = :v, updated_at = :t WHERE id = :i',
                         {'o': checked['note'], 'v': number, 't': now, 'i': tid})
        conn.execute('INSERT INTO cloudinit_template_versions (template_id, version, body_json, sha256, size_bytes, author, note, created_at) '
                     'VALUES (:i, :v, :b, :s, :z, :a, :o, :t)',
                     {'i': tid, 'v': number, 'b': text, 's': sha(text), 'z': len(text.encode()), 'a': actor, 'o': note, 't': now})
    return {'name': name, 'version': number, 'sha256': sha(text), 'size_bytes': len(text.encode()), 'author': actor, 'note': note,
            'warnings': warns}


def _plans_text(plans: list) -> str:
    names = sorted({p['plan'] for p in plans})
    return f'{len(names)} saved plan{"" if len(names) == 1 else "s"}: {", ".join(names)}'


def remove(conn, name: str, actor: str) -> dict:
    """The template leaves the list and can't be chosen for a new step; its versions stay for the plans that pin them."""
    if str(name or '').strip().lower() == LOGIN_ONLY:
        raise ValueError('login-only is built in: it cannot be removed')
    row = _row(conn, name)
    if row['removed_at'] is not None:
        raise ValueError(f'{row["name"]} was already removed')
    conn.execute('UPDATE cloudinit_templates SET removed_at = :t, updated_at = :t WHERE id = :i', {'t': int(time.time()), 'i': row['id']})
    n = len({p['plan_id'] for p in used_by(conn).get(row['name'].lower(), [])})
    message = (f'{n} saved plan{" uses" if n == 1 else "s use"} {row["name"]} and keep{"s" if n == 1 else ""} working; it can no longer be chosen for new steps'
               if n else f'no saved plan uses {row["name"]}; it can no longer be chosen for new steps')
    return {'name': row['name'], 'used_by': n, 'message': message}


def delete_version(conn, name: str, version: int) -> dict:
    """Deletes one version no saved plan names. The newest version is not deleted, so a number is never given to two bodies, and
    so neither is the only one left: remove the template instead."""
    version = int(version)
    with conn.tx():
        row = _row(conn, name, lock=True)
        have = [v['version'] for v in _versions(conn, row['id'])]
        if version not in have:
            raise LookupError(f'{row["name"]} has no v{version}')
        if have == [version]:
            raise ValueError(f'v{version} is the only version of {row["name"]}: remove the template instead')
        if version == row['current_version']:      # so a number is never given twice: the next save is always current + 1
            raise ValueError(f'v{version} is the newest version of {row["name"]}: save a new one first, then delete it')
        pins = [p for p in used_by(conn).get(row['name'].lower(), []) if p['version'] == version]
        if pins:
            raise ValueError(f'{row["name"]} v{version} is pinned by {_plans_text(pins)}: it stays while a plan names it')
        conn.execute('DELETE FROM cloudinit_template_versions WHERE template_id = :t AND version = :v', {'t': row['id'], 'v': version})
    return {'name': row['name'], 'version': version}


# ── comparing two versions in sentences, as design_versions.compare does ──
def _list_change(label: str, a: list, b: list) -> list[str]:
    added, gone = [x for x in b if x not in a], [x for x in a if x not in b]
    parts = ([f'{", ".join(added)} added'] if added else []) + ([f'{", ".join(gone)} removed'] if gone else [])
    return [f'{label}: {"; ".join(parts)}.'] if parts else []


def _by(items: list, key: str) -> dict:
    return {x[key]: x for x in items}


def compare_bodies(a: dict, b: dict, va: str, vb: str) -> list[str]:
    """What differs between two bodies, in plain sentences, a and b named va and vb."""
    out = []

    def said(v):
        return v if v not in ('', None) else "the image's own"

    def onoff(v):
        return 'on' if v else 'off'
    if a.get('note') != b.get('note'):
        out.append('Note changed.')
    if a.get('hostname') != b.get('hostname'):
        out.append(f'Host name is {a.get("hostname")} in {va} and {b.get("hostname")} in {vb}.')
    ua, ub = _by(a.get('users') or [], 'name'), _by(b.get('users') or [], 'name')
    out += _list_change('Users', list(ua), list(ub))
    out += [f'User {n} changed.' for n in ua if n in ub and ua[n] != ub[n]]
    out += _list_change('Packages', a.get('packages') or [], b.get('packages') or [])
    for k, label in (('package_update', 'Update packages first'), ('package_upgrade', 'Upgrade packages first'), ('growpart', 'Grow the root partition')):
        if a.get(k) != b.get(k):
            out.append(f'{label}: {onoff(a.get(k))} in {va}, {onoff(b.get(k))} in {vb}.')
    for k, label in (('timezone', 'Time zone'), ('locale', 'Locale')):
        if a.get(k) != b.get(k):
            out.append(f'{label} is {said(a.get(k))} in {va} and {said(b.get(k))} in {vb}.')
    out += _list_change('NTP servers', a.get('ntp_servers') or [], b.get('ntp_servers') or [])
    fa, fb = _by(a.get('write_files') or [], 'path'), _by(b.get('write_files') or [], 'path')
    for side, other, v in ((fa, fb, va), (fb, fa, vb)):
        only = [p for p in side if p not in other]
        if only:
            out.append(f'{len(only)} file{"" if len(only) == 1 else "s"} only in {v}: {", ".join(only)}.')
    out += [f'File {p} changed.' for p in fa if p in fb and fa[p] != fb[p]]
    for k in ('runcmd', 'bootcmd'):
        ca, cb = a.get(k) or [], b.get(k) or []
        if ca != cb:
            out.append(f'{cloudinit.NAMES[k]}: {len(ca)} in {va}, {len(cb)} in {vb}.' if len(ca) != len(cb) else f'{cloudinit.NAMES[k]} changed.')
    ma, mb = _by(a.get('mounts') or [], 'path'), _by(b.get('mounts') or [], 'path')
    out += _list_change('Mounts', list(ma), list(mb))
    out += [f'Mount {p} changed.' for p in ma if p in mb and ma[p] != mb[p]]
    if a.get('swap') != b.get('swap'):
        out.append('Swap changed.')
    na, nb = a.get('network') or {}, b.get('network') or {}
    if na.get('mode') != nb.get('mode'):
        out.append(f'Network is {na.get("mode")} in {va} and {nb.get("mode")} in {vb}.')
    elif na != nb:
        out.append('Network changed.')
    if a.get('power_state') != b.get('power_state'):
        out.append('When done changed.')
    pa, pb = _by(a.get('params') or [], 'name'), _by(b.get('params') or [], 'name')
    out += _list_change('Parameters', list(pa), list(pb))
    out += [f'Parameter {n} changed.' for n in pa if n in pb and pa[n] != pb[n]]
    if (a.get('extra') or '') != (b.get('extra') or ''):
        out.append('Extra changed.')
    return out or [f'{va} and {vb} are the same.']


def compare(conn, name: str, a: int, b: int) -> dict:
    row = _row(conn, name)
    va, vb = load(conn, row['name'], a), load(conn, row['name'], b)
    return {'name': row['name'], 'a': int(a), 'b': int(b), 'changes': compare_bodies(va, vb, f'v{int(a)}', f'v{int(b)}')}


# ── what needs hosts.command ──────────────────────────────────────
def root_parts(body: dict) -> list[str]:
    """What in a checked body runs as root on every VM made from it (the owner's answer 8): commands, files, the extra block, and a user
    whose key has sudo, since its owner then has a root login on each of them. Saving any of these takes hosts.command too."""
    out = []
    if body.get('runcmd') or body.get('bootcmd'):
        out.append('commands')
    if body.get('write_files'):
        out.append('files')
    if str(body.get('extra') or '').strip():
        out.append('the extra block')
    out += [f'user {u["name"]}, whose key has sudo' for u in body.get('users') or []
            if u.get('ssh_keys') and u.get('sudo') in ('nopasswd', 'password')]
    return out


# ── a preview ─────────────────────────────────────────────────────
def preview(conn, *, name: str | None = None, version: int | None = None, template: dict | None = None, target: str = 'vm-create',
            values: dict | None = None, vm: dict | None = None) -> dict:
    """The files a step would deliver for target: a saved version (the newest by default), a body being edited (template), or Login only
    (no name, or login-only). The slots stay as markers. Opens no vault and saves nothing."""
    if values is not None and (not isinstance(values, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in values.items())):
        raise ValueError('values is an object of parameter names and their text')
    if vm is not None and not isinstance(vm, dict):
        raise ValueError('vm is an object of the VM step\'s values')
    vm = vm or {}
    params = {k: str(vm[k]) for k in VM_FIELDS if vm.get(k) not in (None, '')}
    params['guest_agent'] = vm.get('guest_agent') is True
    params.setdefault('name', 'new-vm')
    warns, label, number = [], None, None
    if template is not None:
        body, warns = cloudinit.check(template, vault_key_names(conn))
    elif name and str(name).strip().lower() != LOGIN_ONLY:
        row = _row(conn, name)
        label, number = row['name'], int(version) if version else row['current_version']
        body, warns = cloudinit.check(load(conn, label, number), vault_key_names(conn))
    else:
        body, label = None, LOGIN_ONLY
    if body is not None:
        params['values'] = values or {}
        params['keys'] = public_keys(conn, _vault_keys_of(body))
    r = cloudinit.render(body, params, str(target or ''))
    return {'template': label, 'version': number, 'target': target,
            'files': {k: (v.decode() if v is not None else None) for k, v in r.files.items()}, 'sha256': r.sha256, 'qm': r.qm,
            'slots': r.slots, 'items': [{'level': 'warn', 'text': w} for w in warns] + [{'level': lv, 'text': t} for lv, t in r.notes]}


# ── a VM step's template: the pin, and what the step renders and checks (CT-05, CT-12's controller half) ──
# A step names a template in its cloudinit field. When its plan is checked or saved, pin_steps (a changes.PREPARE hook, after the VM
# spec's expand) writes NAME@VERSION:SHA: the version, the newest for a bare name, and the hash of that version's canonical body and of the
# public half of every vault key it names, as ssh_keys holds them now. The field is hashed into plan_hash, so editing the template or
# rotating a key never changes what an approved plan deploys: the script renders the pinned version, computes the hash again and refuses
# a mismatch, and refuses a name that was never pinned rather than take the newest version.
STEPS = {'vm-create', 'incus', 'pve-vm', 'os-install', 'xo-vm', 'truenas-seed'}       # the step types whose cloudinit field is pinned; each item that delivers a template adds its own


def pin_sha(text: str, keys: dict) -> str:
    """The pin's hash: a version's canonical body, then each vault key it names with its public half ('' for one not in the vault)."""
    h = hashlib.sha256(text.encode())
    for name in sorted(keys):
        h.update(f'\n{name} {keys[name]}'.encode())
    return h.hexdigest()


def _pinned(conn, row: dict, version: int) -> tuple[dict, str, dict]:
    """A version's body, its pin hash now, and the public half of each vault key it names (absent: not in the vault)."""
    v = conn.one('SELECT body_json, sha256 FROM cloudinit_template_versions WHERE template_id = :t AND version = :v',
                 {'t': row['id'], 'v': int(version)})
    if not v:
        raise LookupError(f'{row["name"]} has no v{version}')
    if sha(v['body_json']) != v['sha256']:
        raise ValueError(f'{row["name"]} v{version} does not match its hash: its body was changed in the database')
    body = json.loads(v['body_json'])
    names = set(_vault_keys_of(body))
    keys = public_keys(conn, names)
    return body, pin_sha(v['body_json'], {n: keys.get(n, '') for n in names}), keys


def _problems(e: Exception) -> str:
    return '; '.join(e.problems) if isinstance(e, cloudinit.TemplateError) else str(e)


def pin(conn, value: str, vm_name, values_text) -> str:
    """value as the pinned field: '' for Login only, else NAME@VERSION:SHA with a fresh hash. A bare name takes the newest version; the
    version number given is never changed. A removed template is refused unless the value is already pinned (carries a hash), so a
    saved plan that pins it can be saved again or cloned, and a new step cannot choose it by name or by NAME@VERSION. The values are
    checked against the version's parameters, and the filled fields checked again. LookupError or ValueError refuses."""
    v = str(value or '').strip()
    if not v or v.lower() == LOGIN_ONLY:
        return ''
    m = FIELD.fullmatch(v)
    if not m:
        raise ValueError(f'cloud-init {v!r} is not a template name, NAME@VERSION or NAME@VERSION:SHA')
    row = _row(conn, m['name'])
    if row['removed_at'] is not None and not m['sha']:
        raise ValueError(f'{row["name"]} was removed: it can no longer be chosen for new steps')
    number = row['current_version'] if m['version'] is None else int(m['version'])
    body, pinned, _ = _pinned(conn, row, number)
    checked, _ = cloudinit.check(body)
    cloudinit.fill_values(checked, vm_name, cloudinit.decode_values(values_text))
    return f'{row["name"]}@{number}:{pinned}'


def pin_steps(conn, body: dict) -> dict:
    """The changes.PREPARE hook: each step of STEPS has its template pinned, before the plan is checked or saved."""
    for i, t in enumerate(body.get('tasks') or [], 1):
        if not isinstance(t, dict) or t.get('type') not in STEPS or not isinstance(t.get('params'), dict):
            continue
        p = t['params']
        if p.get('cloudinit') in (None, ''):
            continue
        try:
            p['cloudinit'] = pin(conn, p['cloudinit'], p.get('name'), p.get('cloudinit_values'))
        except (LookupError, ValueError) as e:
            raise ValueError(f'task {i}: {_problems(e)}') from e
    return body


def lock_plan_versions(conn, plan: dict) -> None:
    """Keep pinned versions available through the plan write, under the same template lock as deletion."""
    versions: dict[str, set[int]] = {}
    for task in plan['tasks']:
        if task['type'] in STEPS:
            match = FIELD.fullmatch(task['params'].get('cloudinit') or '')
            if match and match['version']:
                versions.setdefault(match['name'].lower(), set()).add(int(match['version']))
    # Lock in the same order for plans containing more than one template.
    for name in sorted(versions):
        try:
            row = _row(conn, name, lock=True)
        except LookupError as exc:
            raise ValueError(str(exc)) from exc
        present = {v['version'] for v in _versions(conn, row['id'])}
        if missing := versions[name] - present:
            raise ValueError(f'{row["name"]} has no v{min(missing)}: choose a version and save the plan again')


def resolve(conn, value) -> dict | None:
    """A step's pinned template as the script renders it: None for Login only, else name, version, body and the vault keys' public
    halves. A name never pinned, or a hash that no longer matches (a vault key it names changed), is refused with ValueError."""
    v = str(value or '').strip()
    if not v or v.lower() == LOGIN_ONLY:
        return None
    m = FIELD.fullmatch(v)
    if not m:
        raise ValueError(f'cloud-init {v!r} is not a pinned template')
    if not m['sha']:
        raise ValueError(f'save the plan to pin {m["name"]}: a step renders the version of its template its plan was saved with')
    if conn is None:
        raise ValueError(f'the template {m["name"]} is read from the database, and none was given')
    row = _row(conn, m['name'])
    number = int(m['version'])
    body, now, keys = _pinned(conn, row, number)
    if now != m['sha']:
        raise ValueError(f'a vault key named by {row["name"]} v{number} changed since the plan was saved: save the plan again to use it')
    return {'name': row['name'], 'version': number, 'body': body, 'keys': keys, 'row': row}


def vm_of(p: dict, pinned: dict) -> dict:
    """What render takes for a step with a template: its fields, the parameter values and the vault keys of the pin."""
    return {**p, 'values': cloudinit.decode_values(p.get('cloudinit_values')), 'keys': pinned['keys']}


def render_step(conn, p: dict, target: str):
    """A step's cloud-init for target: (Rendered, the pin or None for Login only). Login only needs no database."""
    pinned = resolve(conn, p.get('cloudinit'))
    if pinned is None:
        return cloudinit.render(None, p, target), None
    return cloudinit.render(pinned['body'], vm_of(p, pinned), target), pinned


def step_secrets(conn, p: dict, target: str) -> list[tuple[str, str]]:
    """(vault secret, how) for each secret a step's pinned template needs on target, for changes.SECRETS_OF: none for Login only."""
    if not str(p.get('cloudinit') or '').strip():
        return []
    return render_step(conn, p, target)[0].secrets


def secrets_text(r) -> str:
    """The secrets a rendered template takes at deploy, by name, for the step's report: never a value."""
    return ' and '.join(f'{n} ({"a password, as its hash" if how == "pwhash" else "a file"})' for n, how in r.secrets)


def size_text(n: int) -> str:
    return f'{n / 1024:.1f} KiB'


def label(pinned: dict, r) -> str:
    """The words a step's report names its seed by: the template, its version and the size of its user-data."""
    return f'{pinned["name"]} v{pinned["version"]}, {size_text(len(r.files["user-data"]))}'


def _say_secrets(conn, filled: dict, r, tv: str, name: str, host: str, step: str, say) -> bool:
    """The step check's items for the vault secrets a template names: each is in the vault, and what an apply releases. False when one
    is missing, so the step does not pass and find nothing on the host."""
    from . import secretstore
    if not r.secrets:
        return True
    uses = {(n, how): what for n, how, what in cloudinit.secret_uses(filled)}
    missing = [n for n, _ in r.secrets if secretstore.meta(conn, n) is None]
    for n in dict.fromkeys(missing):
        say('crit', f'vault secret {n}, named by {tv}, is not in the vault: add it under Keys > Secrets, or save {name} without it')
    if missing:
        return False
    for n, how in r.secrets:
        what = uses[(n, how)]
        if how == 'pwhash':
            say('note', f"at deploy: vault secret {n} for {what.removeprefix('the password of ')}'s password, released for {host} and step {step}, "
                        'and sent as its hash only')
        else:
            mode = what + ' (mode 0600)'
            say('note', f'at deploy: vault secret {n} for {mode}, released for {host} and step {step}')
    say('note', f'the seed holds what the vault secrets of {name} give it (a password as its hash), readable by root on {host} only, and '
                "in the new VM's /var/lib/cloud (root only). To run this step's script on its own (downloaded, or the Ansible export), "
                f'send each first: vault send-secret NAME --host {host} --step {step}')
    for n in dict.fromkeys(n for n, _ in r.secrets):
        policy = (secretstore.meta(conn, n) or {}).get('policy') or {}
        if not policy.get('hosts'):
            say('note', f'vault secret {n} has no policy that names a host, so any {step} step on any host may have it released: '
                        f'give it a policy that names {host}')
    return True


def _plural(n: int, word: str) -> str:
    return f'{n} {word}{"" if n == 1 else "s"}'


def say_step(conn, p: dict, target: str, say, login: str | None = None, host: str | None = None, step: str | None = None) -> dict | None:
    """The step check's items for its template (CT-12, the controller half): the pin, the version, the values, the rendered files and
    their keys against the vendored list, the vault secrets it names (CT-04), and what runs as root. login is the step's login account,
    host the host it runs on and step its type, which a secret is released for. Gives the filled template when it renders, for the
    step's own notes (its image), else None."""
    v = str(p.get('cloudinit') or '').strip()
    if not v or v.lower() == LOGIN_ONLY:
        return None
    m = FIELD.fullmatch(v)
    if not m:
        say('crit', f'cloud-init {v!r} is not a template name')
        return None
    try:
        row = _row(conn, m['name'])
    except LookupError as e:
        say('crit', str(e))
        return None
    name = row['name']
    if m['version'] is None:
        say('crit', f'{name} was removed: it can no longer be chosen for new steps' if row['removed_at'] is not None
            else f'save the plan to pin {name}: a step renders the version of its template its plan was saved with')
        return None
    number = int(m['version'])
    try:
        body, now, keys = _pinned(conn, row, number)
    except (LookupError, ValueError) as e:
        say('crit', str(e))
        return None
    tv = f'{name} v{number}'
    if not m['sha']:
        say('crit', f'{name} was removed: it can no longer be chosen for new steps' if row['removed_at'] is not None
            else f'save the plan to pin {name}: a step renders the version of its template its plan was saved with')
    elif now != m['sha']:
        say('crit', f'a vault key named by {tv} changed since the plan was saved: save the plan again to use it')
    if row['removed_at'] is not None and m['sha']:
        say('note', f'{name} was removed after this plan was saved; this plan keeps v{number}')
    elif row['current_version'] > number:
        newest = conn.one('SELECT author, created_at FROM cloudinit_template_versions WHERE template_id = :t AND version = :v',
                          {'t': row['id'], 'v': row['current_version']})
        when = time.strftime('%Y-%m-%d', time.gmtime(newest['created_at'])) if newest else '?'
        say('note', f'{name} has a v{row["current_version"]} (saved {when} by {newest["author"] if newest else "?"}): this step keeps v{number}')
    missing = sorted(set(_vault_keys_of(body)) - set(keys))
    for k in missing:
        say('crit', f'vault key {k}, named by {tv}, is not in the vault: add it, or save {name} without it')
    if missing:
        return None
    try:
        checked, _ = cloudinit.check(body)
        values = cloudinit.decode_values(p.get('cloudinit_values'))
        filled = cloudinit.fill_values(checked, p.get('name'), values)
        r = cloudinit.render(checked, {**p, 'values': values, 'keys': keys}, target)
    except cloudinit.TemplateError as e:
        for problem in e.problems:
            say('crit', f'{tv}: {problem}')
        return None
    except ValueError as e:
        say('crit', f'{tv}: {e}')
        return None
    net = filled['network']
    parts = [_plural(len(filled['users']), 'user'), _plural(len(filled['packages']), 'package'), _plural(len(filled['write_files']), 'file')]
    if net['mode'] == 'dhcp':
        parts.append('DHCP')
    elif net['mode'] == 'static':
        parts.append(f'fixed address {net["interfaces"][0]["addresses"][0]}')
    say('ok', f'first boot from {tv}: {", ".join(parts)}')
    for lv, text in r.notes:
        say(lv, text)
    import yaml
    from . import cloudinit_keys
    # os-install's host facts (its SSH host keys, its carried mounts) are JSON put in on the host, and parse without the slot that holds them
    doc = yaml.safe_load(re.sub(r'@@SF:os-(hostkeys|mounts|mounts-more)@@', '', r.files['user-data'].decode()))
    said = f'rendered user-data parses, {size_text(len(r.files["user-data"]))}'
    if r.files['network-config'] not in (None, f'{cloudinit.slot("os-network")}\n'.encode()):      # not the network os-install copies on the host
        nc = yaml.safe_load(r.files['network-config'].decode())
        if not isinstance(nc, dict) or nc.get('version') != 2:
            say('crit', f'the rendered network-config of {tv} is not network-config version 2')
            return None
        said += '; network-config version 2 parses'
    say('ok', said)
    import difflib
    for key in doc:
        if key not in cloudinit_keys.KEYS:
            near = difflib.get_close_matches(key, sorted(cloudinit_keys.KEYS), n=1)
            say('warn', f'cloud-init would ignore {key} in the user-data of {tv}' + (f' (did you mean {near[0]}?)' if near else '') +
                ': a newer cloud-init than the list the controller holds may know it')
    if not _say_secrets(conn, filled, r, tv, name, host or 'the host', step or target, say):
        return None
    if login is not None:
        n = len(filled['users'])
        say('note', f'the login account comes from this step ({login}); {name} adds {f"{n} more" if n else "no other user"}')
    if filled['runcmd']:
        say('note', f'the commands at first boot of {name} run as root on the new VM')
    if filled['write_files']:
        say('note', f'the files of {name} are written as root on the new VM at first boot')
    if filled['extra']:
        say('note', f'the extra block of {name} is applied as root on the new VM at first boot')
    if filled['bootcmd']:
        say('note', f'the commands on every boot of {name} run as root, early, before the network, on every boot of the new VM')
    for u in filled['users']:
        if u['sudo'] == 'nopasswd':
            say('note', f'{u["name"]} gets sudo without a password' + (': its SSH key is root on the VM' if u['ssh_keys'] else ''))
    return filled
