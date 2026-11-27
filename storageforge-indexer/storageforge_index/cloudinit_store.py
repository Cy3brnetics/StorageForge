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
FIELD = re.compile(r'(?P<name>[A-Za-z0-9][A-Za-z0-9._-]{0,63})(@(?P<version>[1-9]\d{0,5})(:[0-9a-f]{64})?)?')     # a step's cloudinit field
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
    return {r[0] for r in conn.all('SELECT name FROM ssh_keys')}


def public_keys(conn, names) -> dict:
    """The public half of each vault key named, without its comment (which may hold characters a key field refuses). Public keys are
    read without unlocking the vault."""
    out = {}
    for n in sorted(set(names)):
        pub = conn.scalar('SELECT public_key FROM ssh_keys WHERE name = :n', {'n': n})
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
    """Login only first, then each template by name with its newest version and the saved plans that use it."""
    uses = used_by(conn)
    out = [{'name': LOGIN_ONLY, 'builtin': True, 'note': LOGIN_ONLY_NOTE, 'flavours': list(cloudinit.LOGIN_ONLY), 'used_by': None}]
    rows = conn.dicts('SELECT t.id, t.name, t.note, t.current_version, t.created_by, t.created_at, t.updated_at, t.removed_at, '
                      'v.author, v.created_at AS saved_at, v.sha256 FROM cloudinit_templates t JOIN cloudinit_template_versions v '
                      'ON v.template_id = t.id AND v.version = t.current_version' + ('' if removed else ' WHERE t.removed_at IS NULL'))
    for r in sorted(rows, key=lambda r: r['name'].lower()):
        plans = uses.get(r['name'].lower(), [])
        out.append({'name': r['name'], 'builtin': False, 'note': r['note'], 'current_version': r['current_version'],
                    'newest': {'version': r['current_version'], 'author': r['author'], 'created_at': r['saved_at'], 'sha256': r['sha256']},
                    'created_by': r['created_by'], 'created_at': r['created_at'], 'updated_at': r['updated_at'], 'removed_at': r['removed_at'],
                    'used_by': len({p['plan_id'] for p in plans}), 'plans': plans})
    return out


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
