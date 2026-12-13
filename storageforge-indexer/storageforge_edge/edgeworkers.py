"""Workers on the exits, the controller's side (the SF Edge design, "Workers on the exits"): the workers and their versions, the
plans that change them, each exit's part of its bundle, the home exit of each resource's Durable Objects, their snapshots, and the
workers' logs. compile_workers.py checks the definitions and compiles; exitworkers.py is the exit's side.

    worker-set     a worker made, or its next version (its whole definition: modules, compatibility date, vars, outbound hosts,
                   Durable Objects). The review shows the unified diff of every module against the current version, and the
                   resources and exits that run it. Every attachment runs the current version; going back is a worker-set with an
                   old version's definition
    worker-remove  a worker no resource runs, with its versions
    worker-attach  a worker on an HTTP resource: fail open or closed, the time and memory limits. The home of its Durable Objects
                   is its first active exit that is up
    worker-detach  the worker off a resource: its Durable Objects' snapshot goes with it (the exits keep their folders 14 days)

All four are admin's (permission settings): a worker is code that runs on every exit of the resource.

**The home exit.** A resource's Durable Objects are kept on one exit, its home; its other exits forward fetch() to it over the edge
network. The home is chosen when the worker is attached and moves only when it is down or no longer an exit of the resource
(follow_homes, on every health tick and after plans that change exits): then the epoch goes up by one, and the new home restores
the last snapshot the controller took from the home before (exitworkers.py). A snapshot is taken only from the home, for the epoch
in use: a late one from a home that has been replaced is refused, so it never overwrites what the new home has.
"""
from __future__ import annotations

import base64
import difflib
import hashlib
import json
import re
import secrets
import time

from . import compile_nginx as cn, compile_workers as cw, edgenet, resourceexits

KINDS = ('worker-set', 'worker-remove', 'worker-attach', 'worker-detach')
PERMISSION = {k: 'settings' for k in KINDS}
PUBLISHES = KINDS
MAX_DIFF_LINES = 400
STATE_PART = 512 * 1024              # a snapshot travels in parts of this many bytes (a request is at most 1 MiB)
MAX_STATE = 8 * 1024 * 1024          # a snapshot, packed: tar.gz
KEEP_LOGS = 2000                     # lines per resource
KEEP_DAYS = 14
MAX_LOG_LINE = 2048


class WorkerPlanError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── what is stored ──────────────────────────────────────────────────
def definition(conn, name: str, version: int | None = None) -> dict | None:
    """{'version', 'sha256', 'definition', 'created_at', 'created_by'} of a worker's version (its current one by default)."""
    if version is None:
        row = conn.execute('SELECT version FROM edge_workers WHERE name = ?', (name,)).fetchone()
        if not row:
            return None
        version = row[0]
    row = conn.execute('SELECT version, sha256, definition_json, created_at, created_by FROM edge_worker_versions WHERE worker = ? AND version = ?',
                       (name, version)).fetchone()
    return {'version': row[0], 'sha256': row[1], 'definition': json.loads(row[2]), 'created_at': row[3], 'created_by': row[4]} if row else None


def names(conn) -> list[str]:
    return [r[0] for r in conn.execute('SELECT name FROM edge_workers ORDER BY name').fetchall()]


def attachment(conn, resource: str) -> dict | None:
    row = conn.execute('SELECT resource, worker, fail, timeout_ms, memory_mb, do_key, home, epoch, home_since, attached_at, attached_by '
                       'FROM edge_worker_attach WHERE resource = ?', (resource,)).fetchone()
    if not row:
        return None
    return dict(zip(('resource', 'worker', 'fail', 'timeout_ms', 'memory_mb', 'do_key', 'home', 'epoch', 'home_since', 'attached_at',
                     'attached_by'), row))


def attachments(conn, worker: str | None = None) -> list[dict]:
    rows = conn.execute('SELECT resource FROM edge_worker_attach' + (' WHERE worker = ?' if worker else '') + ' ORDER BY resource',
                        (worker,) if worker else ()).fetchall()
    return [attachment(conn, r[0]) for r in rows]


def _module_line(m: dict) -> str:
    data = cw.decoded(m)
    return f'{m["name"]} ({m["type"]}, {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()[:16]}…)'


def _runs_on(conn, worker: str) -> list[str] | str:
    out = [f'{a["resource"]} (exits {", ".join(resourceexits.names_of(conn, a["resource"])) or "none yet"}; fail {a["fail"]})'
           for a in attachments(conn, worker)]
    return out or '(no resource yet)'


def summary(d: dict) -> dict:
    """What a review shows of a definition, besides the diff."""
    return {'main module': d['main'], 'modules': [_module_line(m) for m in d['modules']],
            'compatibility date': d['compatibility_date'] + (f' (flags {", ".join(d["compatibility_flags"])})' if d['compatibility_flags'] else ''),
            'vars': [f'{k} = {v[:80]}{"…" if len(v) > 80 else ""}' for k, v in d['vars'].items()] or '(none)',
            'outbound hosts': d['outbound'] or '(none: its fetch() reaches nothing outside)',
            'durable objects': [f'{o["binding"]}: class {o["class"]}' for o in d['durable_objects']] or '(none)'}


def current(conn, obj: str) -> dict | None:
    """The state of worker:<name> or worker-on:<resource> as a plan shows it."""
    what, _, name = obj.partition(':')
    if what == 'worker':
        cur = definition(conn, name)
        if not cur:
            return None
        return {'version': cur['version'], 'sha256': cur['sha256'], **summary(cur['definition']), 'runs on': _runs_on(conn, name)}
    if what == 'worker-on':
        a = attachment(conn, name)
        if not a:
            return None
        return {'worker': a['worker'], 'fail': _fail_text(a['fail']), 'time limit': f'{a["timeout_ms"]} ms',
                'memory limit': f'{a["memory_mb"]} MiB'}
    return None


def _fail_text(fail: str) -> str:
    return ('closed: when the worker fails, a plain "not available" page' if fail == 'closed'
            else 'open: when the worker fails, the request goes to the targets as if there were no worker')


def code_diff(before: dict | None, after: dict) -> list[str]:
    """The unified diff of every module, the old version's against the new (wasm and long lines by their SHA-256)."""
    old = {m['name']: m for m in (before or {}).get('modules') or []}
    new = {m['name']: m for m in after['modules']}
    out = []

    def lines_of(m):
        if m is None:
            return []
        if m['type'] == 'wasm':
            return [f'(WebAssembly, {len(cw.decoded(m))} bytes, sha256 {cw.module_sha256(m)})']
        return m['content'].splitlines()
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name), new.get(name)
        if a is not None and b is not None and a == b:
            continue
        out += list(difflib.unified_diff(lines_of(a), lines_of(b), fromfile=f'a/{name}' if a else '/dev/null',
                                         tofile=f'b/{name}' if b else '/dev/null', lineterm='', n=3))
    if len(out) > MAX_DIFF_LINES:
        out = out[:MAX_DIFF_LINES] + [f'… {len(out) - MAX_DIFF_LINES} more lines of diff (the whole code is on the Workers page)']
    return out


# ── plans ───────────────────────────────────────────────────────────
def _name(v) -> str:
    if not isinstance(v, str) or not cw.NAME.fullmatch(v):
        raise WorkerPlanError('a worker\'s name is lower case letters, digits and -, at most 40')
    return v


def _http_resource(conn, name) -> dict:
    if not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', name):
        raise WorkerPlanError('the resource name is not valid')
    row = conn.execute('SELECT protocol FROM edge_resources WHERE name = ?', (name,)).fetchone()
    if not row:
        raise WorkerPlanError(f'no resource {name}', 404)
    if row[0] not in cn.HTTP_PROTOCOLS:
        raise WorkerPlanError(f'{name} is {row[0].upper()}: a worker answers HTTP, so only an HTTP or HTTPS resource can have one')
    return {'protocol': row[0]}


def _runtime_note(conn, resource: str) -> str | None:
    """Exits of the resource whose status does not say they run workers (an exit set up before workers, whose compose file has
    no worker container): the plan says so, it does not refuse."""
    missing = []
    for x in resourceexits.names_of(conn, resource):
        row = conn.execute('SELECT status_json FROM edge_nodes WHERE name = ?', (x,)).fetchone()
        try:
            st = json.loads(row[0]) if row and row[0] else {}
        except ValueError:
            st = {}
        if not (st.get('workers') or {}).get('runtime'):
            missing.append(x)
    if not missing:
        return None
    return (f'exit(s) {", ".join(missing)} have not said they run workers (their compose file needs the worker container): until they do, '
            'the worker there fails, and its fail setting decides')


def home_for(conn, resource: str, avoid: str | None = None) -> str | None:
    """The first active exit of the resource that is up (else a standby that is up, else its first exit), not avoid."""
    from . import exithealth
    health = exithealth.states(conn)
    ex = [e for e in resourceexits.exits_of(conn, resource) if e['exit'] != avoid]

    def up(x):
        return (health.get((x, resource)) or {}).get('state', 'up') == 'up'
    for role in ('active', 'standby'):
        for e in ex:
            if e['role'] == role and up(e['exit']):
                return e['exit']
    return ex[0]['exit'] if ex else None


def plan(ctl, conn, kind: str, p: dict, now: int) -> tuple[dict, list[dict], str]:
    """(params kept, changes, summary) for a worker plan."""
    if kind == 'worker-set':
        name = _name(p.get('name'))
        try:
            d = cw.check_definition(p.get('definition'))
        except cw.WorkerError as exc:
            raise WorkerPlanError(str(exc)) from None
        sha = cw.version_sha256(d)
        cur = definition(conn, name)
        if cur and cur['sha256'] == sha:
            raise WorkerPlanError('that changes nothing: it is the current version')
        before = current(conn, f'worker:{name}')
        after = {'version': (cur['version'] + 1) if cur else 1, 'sha256': sha, **summary(d), 'runs on': _runs_on(conn, name),
                 'code diff': code_diff(cur['definition'] if cur else None, d)}
        return ({'name': name, 'definition': d, 'sha256': sha}, [{'object': f'worker:{name}', 'before': before, 'after': after}],
                f'{"new version of" if cur else "make"} worker {name}' + (f': runs on {len(attachments(conn, name))} resource(s)' if cur else ''))
    if kind == 'worker-remove':
        name = _name(p.get('name'))
        if not definition(conn, name):
            raise WorkerPlanError(f'no worker {name}', 404)
        on = [a['resource'] for a in attachments(conn, name)]
        if on:
            raise WorkerPlanError(f'worker {name} runs on {", ".join(on)}: detach it first')
        return {'name': name}, [{'object': f'worker:{name}', 'before': current(conn, f'worker:{name}'), 'after': None}], \
            f'remove worker {name} and its versions'
    if kind == 'worker-attach':
        resource = p.get('resource')
        _http_resource(conn, resource)
        name = _name(p.get('worker'))
        cur = definition(conn, name)
        if not cur:
            raise WorkerPlanError(f'no worker {name}', 404)
        try:
            a = cw.check_attachment({k: p[k] for k in ('fail', 'timeout_ms', 'memory_mb') if k in p})
        except cw.WorkerError as exc:
            raise WorkerPlanError(str(exc)) from None
        before = current(conn, f'worker-on:{resource}')
        after = {'worker': name, 'fail': _fail_text(a['fail']), 'time limit': f'{a["timeout_ms"]} ms', 'memory limit': f'{a["memory_mb"]} MiB'}
        if after == before:
            raise WorkerPlanError('that changes nothing')
        d = cur['definition']
        shown = {**after, 'version': f'{cur["version"]} (sha256 {cur["sha256"][:16]}…)',
                 'outbound hosts': d['outbound'] or '(none: its fetch() reaches nothing outside)',
                 'exits': resourceexits.names_of(conn, resource) or '(none yet: it runs once the resource has an exit)',
                 'order': 'firewall, access rules, WAF, sign-in, then the worker; its answer goes back out through nginx, which logs it'}
        if d['durable_objects']:
            had = attachment(conn, resource)
            shown['durable objects'] = [f'{o["binding"]}: class {o["class"]}' for o in d['durable_objects']]
            shown['their home'] = (had['home'] if had and had['home'] else home_for(conn, resource) or '(no exit yet)') \
                + ': the other exits forward fetch() to it; snapshots every 5 minutes to the controller'
        note = _runtime_note(conn, resource)
        if note:
            shown['note'] = note
        kept = {'resource': resource, 'worker': name, **a}
        return kept, [{'object': f'worker-on:{resource}', 'before': before, 'after': shown}], f'worker {name} on {resource}, fail {a["fail"]}'
    if kind == 'worker-detach':
        resource = p.get('resource')
        _http_resource(conn, resource)
        before = current(conn, f'worker-on:{resource}')
        if not before:
            raise WorkerPlanError(f'{resource} has no worker', 404)
        return {'resource': resource}, [{'object': f'worker-on:{resource}', 'before': before, 'after': None}], \
            f'take worker {before["worker"]} off {resource}: its targets answer directly again'
    raise WorkerPlanError(f'no such kind of plan: {kind}')


def do(ctl, conn, plan_: dict, actor: str, now: int) -> dict:
    """The change itself, inside the plan's transaction, with its audit entry (never the code: its SHA-256)."""
    kind, p = plan_['kind'], plan_['params']
    if kind == 'worker-set':
        d = cw.check_definition(p['definition'])
        sha = cw.version_sha256(d)
        cur = definition(conn, p['name'])
        version = (cur['version'] + 1) if cur else 1
        conn.execute('INSERT INTO edge_worker_versions (worker, version, sha256, definition_json, created_at, created_by, plan_id) '
                     'VALUES (?, ?, ?, ?, ?, ?, ?)', (p['name'], version, sha, json.dumps(d, sort_keys=True), now, actor, plan_['id']))
        if cur:
            conn.execute('UPDATE edge_workers SET version = ?, updated_at = ?, updated_by = ? WHERE name = ?', (version, now, actor, p['name']))
        else:
            conn.execute('INSERT INTO edge_workers (name, version, created_at, created_by, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?)',
                         (p['name'], version, now, actor, now, actor))
        ctl.audit(conn, actor, 'worker-set', 'ok', p['name'], {'version': version, 'sha256': sha, 'modules': len(d['modules']),
                                                              'outbound': d['outbound'], 'plan': plan_['id']})
        return {'version': version, 'sha256': sha}
    if kind == 'worker-remove':
        n = conn.execute('DELETE FROM edge_worker_versions WHERE worker = ?', (p['name'],)).rowcount
        conn.execute('DELETE FROM edge_workers WHERE name = ?', (p['name'],))
        ctl.audit(conn, actor, 'worker-remove', 'ok', p['name'], {'versions': n, 'plan': plan_['id']})
        return {}
    if kind == 'worker-attach':
        had = attachment(conn, p['resource'])
        if had:
            conn.execute('UPDATE edge_worker_attach SET worker = ?, fail = ?, timeout_ms = ?, memory_mb = ? WHERE resource = ?',
                         (p['worker'], p['fail'], p['timeout_ms'], p['memory_mb'], p['resource']))
            home = had['home']
        else:
            home = home_for(conn, p['resource'])
            conn.execute('INSERT INTO edge_worker_attach (resource, worker, fail, timeout_ms, memory_mb, do_key, home, epoch, home_since, '
                         'attached_at, attached_by) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)',
                         (p['resource'], p['worker'], p['fail'], p['timeout_ms'], p['memory_mb'], secrets.token_hex(16), home, now, now, actor))
        ctl.audit(conn, actor, 'worker-attach', 'ok', p['resource'], {'worker': p['worker'], 'fail': p['fail'], 'timeout_ms': p['timeout_ms'],
                                                                     'memory_mb': p['memory_mb'], 'home': home, 'plan': plan_['id']})
        return {'home': home}
    if kind == 'worker-detach':
        forget_resource(conn, p['resource'])
        ctl.audit(conn, actor, 'worker-detach', 'ok', p['resource'], {'plan': plan_['id']})
        return {}
    raise WorkerPlanError(f'no such kind of plan: {kind}')


def forget_resource(conn, resource: str) -> None:
    """A resource's attachment and its Durable Objects' snapshots (a resource removed, or its worker detached)."""
    for t in ('edge_worker_attach', 'edge_worker_state', 'edge_worker_state_parts'):
        conn.execute(f'DELETE FROM {t} WHERE resource = ?', (resource,))


# ── the home exit ───────────────────────────────────────────────────
def follow_homes(ctl, conn, now: int | None = None, cause: str = 'health', actor: str = 'system') -> list[dict]:
    """Inside the caller's transaction: each attachment whose home is down, gone from the resource's exits, or not chosen yet gets a
    new home (home_for) and the next epoch. A home that is up stays, even when it is not the first exit any more (sticky).
    Returns [{resource, before, after, epoch}]."""
    from . import exithealth
    now = int(now if now is not None else time.time())
    health = exithealth.states(conn)
    moved = []
    for a in attachments(conn):
        exits = resourceexits.names_of(conn, a['resource'])
        home = a['home']
        down = home is not None and (health.get((home, a['resource'])) or {}).get('state', 'up') == 'down'
        if home is not None and home in exits and not down:
            continue
        new = home_for(conn, a['resource'], avoid=home if down else None)
        if new is None or new == home:
            continue
        epoch = a['epoch'] + 1
        conn.execute('UPDATE edge_worker_attach SET home = ?, epoch = ?, home_since = ? WHERE resource = ?', (new, epoch, now, a['resource']))
        conn.execute('DELETE FROM edge_worker_state_parts WHERE resource = ?', (a['resource'],))
        snap = conn.execute('SELECT exit, epoch, taken_at FROM edge_worker_state WHERE resource = ?', (a['resource'],)).fetchone()
        rec = {'resource': a['resource'], 'before': home, 'after': new, 'epoch': epoch,
               'why': 'its home is down' if down else 'its home is no longer an exit of it' if home else 'it had no home',
               'restores': {'from': snap[0], 'epoch': snap[1], 'taken_at': snap[2]} if snap else None}
        ctl.audit(conn, actor, 'worker-home', 'ok', a['resource'], {k: v for k, v in rec.items() if k != 'resource'}
                  | ({'cause': cause} if cause != 'health' else {'without a plan': 'a reaction to health, as the DNS records follow it'}))
        moved.append(rec)
    return moved


# ── each exit's part of its bundle ──────────────────────────────────
def _members(network) -> dict:
    return {m['host']: m for m in (network or {}).get('members') or []
            if m.get('kind') == 'exit' and m['state'] == 'active' and not m.get('boot')}


def on_exit(conn, network, exit_: str, resources: list[str]) -> dict[str, dict]:
    """{resource: attachment as workers.json has it} for the HTTP resources this exit compiles that have a worker, in name order,
    each with its index (its ports), its first outbound port and its Durable Objects' home."""
    mem = _members(network)
    out, egress = {}, 0
    for res in sorted(r for r in set(resources) if attachment(conn, r)):
        a = attachment(conn, res)
        cur = definition(conn, a['worker'])
        if not cur or len(out) >= cw.MAX_ATTACH:
            continue
        i = len(out)
        d = cur['definition']
        hosts = cw.outbound_of(d)
        do = {}
        if d['durable_objects']:
            home = a['home']
            do = {'key': a['do_key'], 'epoch': a['epoch'], 'home': home == exit_,
                  'home_address': mem[home]['address'] if home and home != exit_ and home in mem else None}
            if home == exit_:
                snap = conn.execute('SELECT sha256, size, epoch, exit FROM edge_worker_state WHERE resource = ?', (res,)).fetchone()
                do['restore'] = {'sha256': snap[0], 'size': snap[1], 'from_epoch': snap[2], 'from': snap[3]} if snap else None
        out[res] = cw.attachment(res, i, a['worker'], cur['version'], d, a['fail'], a['timeout_ms'], a['memory_mb'], do, egress)
        egress += len(hosts)
    return out


def code_path(worker: str, version: int, module: str) -> str:
    return f'workers/{worker}/{int(version)}/{module}'


def exit_files(conn, atts: dict[str, dict], models: list[dict], network, exit_: str) -> dict[str, str]:
    """workers.json, the code of each version in use, and http/_workers.conf, for one exit (atts: on_exit's)."""
    if not atts:
        return {}
    files = {'workers.json': json.dumps({'version': 1, 'attachments': [atts[r] for r in sorted(atts)]}, sort_keys=True)}
    for a in atts.values():
        d = definition(conn, a['worker'], a['version'])['definition']
        for m in d['modules']:
            files[code_path(a['worker'], a['version'], m['name'])] = m['content']
    mem = _members(network)
    peers = [m['address'] for x, m in mem.items() if x != exit_]
    upstream_of = {}
    for m in models:
        if m['name'] in atts:
            public = m['audience'] in ('public', 'both')
            upstream_of[m['name']] = {'scheme': 'https' if m['protocol'] == 'https' else 'http',
                                      'stem': cn.var(m['name']) if m.get('targets') else None,
                                      'sni': m['domain'] if public else cn.private_name(m['name']),
                                      'identity': bool(m.get('forward_identity') and m.get('signin') and public)}
    files['http/_workers.conf'] = cw.workers_conf([a for a in atts.values() if a['resource'] in upstream_of], upstream_of,
                                                  {r: peers for r in atts})
    return files


# ── snapshots of Durable Objects ────────────────────────────────────
def take_state(ctl, conn, node: str, part, now: int | None = None) -> dict:
    """One part of a snapshot from an exit (a signed worker-state request): kept until every part is in, then checked against its
    SHA-256 and kept as the resource's snapshot. Refused from an exit that is not the resource's home, or for an older epoch."""
    now = int(now if now is not None else time.time())
    if not isinstance(part, dict) or set(part) != {'resource', 'epoch', 'sha256', 'size', 'index', 'count', 'data'}:
        raise WorkerPlanError('a snapshot part has exactly resource, epoch, sha256, size, index, count and data')
    res, sha = part['resource'], part['sha256']
    if not isinstance(res, str) or not isinstance(sha, str) or not cw.HEX64.fullmatch(sha):
        raise WorkerPlanError('resource is a name and sha256 64 hex digits')
    for k in ('epoch', 'size', 'index', 'count'):
        if type(part[k]) is not int or part[k] < 0:
            raise WorkerPlanError(f'{k} is a whole number')
    if not 0 < part['size'] <= MAX_STATE or not 1 <= part['count'] <= -(-MAX_STATE // STATE_PART) or not 0 <= part['index'] < part['count']:
        raise WorkerPlanError(f'a snapshot is at most {MAX_STATE // (1024 * 1024)} MiB, in parts of {STATE_PART // 1024} KiB')
    a = attachment(conn, res)
    if not a or a['home'] != node or a['epoch'] != part['epoch']:
        raise WorkerPlanError(f'{node} is not the home of {res}\'s Durable Objects at epoch {part["epoch"]}: refused', 409)
    try:
        data = base64.b64decode(part['data'], validate=True)
    except ValueError:
        raise WorkerPlanError('data is base64') from None
    if len(data) > STATE_PART:
        raise WorkerPlanError(f'a part is at most {STATE_PART} bytes')
    conn.execute('DELETE FROM edge_worker_state_parts WHERE resource = ? AND (sha256 != ? OR at < ?)', (res, sha, now - 3600))
    conn.execute('INSERT OR REPLACE INTO edge_worker_state_parts (resource, exit, sha256, idx, count, epoch, data, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                 (res, node, sha, part['index'], part['count'], part['epoch'], data, now))
    rows = conn.execute('SELECT idx, data FROM edge_worker_state_parts WHERE resource = ? AND sha256 = ? AND count = ? ORDER BY idx',
                        (res, sha, part['count'])).fetchall()
    if [r[0] for r in rows] != list(range(part['count'])):
        return {'ok': True, 'complete': False}
    whole = b''.join(r[1] for r in rows)
    conn.execute('DELETE FROM edge_worker_state_parts WHERE resource = ?', (res,))
    if len(whole) != part['size'] or hashlib.sha256(whole).hexdigest() != sha:
        raise WorkerPlanError('the parts do not make the snapshot their SHA-256 names: send it again')
    conn.execute('INSERT INTO edge_worker_state (resource, exit, epoch, sha256, size, data, taken_at) VALUES (?, ?, ?, ?, ?, ?, ?) '
                 'ON CONFLICT (resource) DO UPDATE SET exit = excluded.exit, epoch = excluded.epoch, sha256 = excluded.sha256, '
                 'size = excluded.size, data = excluded.data, taken_at = excluded.taken_at', (res, node, part['epoch'], sha, len(whole), whole, now))
    return {'ok': True, 'complete': True}


def give_state(conn, node: str, req) -> dict:
    """One part of the snapshot a new home restores (a signed worker-restore request): only to the resource's home, only the
    snapshot whose SHA-256 its bundle names."""
    if not isinstance(req, dict) or set(req) != {'resource', 'sha256', 'index'} or type(req['index']) is not int:
        raise WorkerPlanError('a restore request has exactly resource, sha256 and index')
    a = attachment(conn, str(req['resource']))
    if not a or a['home'] != node:
        raise WorkerPlanError(f'{node} is not the home of {req["resource"]}\'s Durable Objects', 409)
    row = conn.execute('SELECT sha256, data FROM edge_worker_state WHERE resource = ?', (a['resource'],)).fetchone()
    if not row or row[0] != req['sha256']:
        raise WorkerPlanError('no snapshot with that SHA-256: the next bundle names the one there is', 404)
    data = row[1]
    count = max(1, -(-len(data) // STATE_PART))
    if not 0 <= req['index'] < count:
        raise WorkerPlanError('no such part')
    chunk = data[req['index'] * STATE_PART:(req['index'] + 1) * STATE_PART]
    return {'index': req['index'], 'count': count, 'size': len(data), 'data': base64.b64encode(chunk).decode('ascii')}


# ── logs ────────────────────────────────────────────────────────────
def take_logs(conn, node: str, lines, now: int) -> int:
    """An exit's worker lines (logship kind worker), inside the caller's transaction: kept per resource, the last KEEP_LOGS for
    KEEP_DAYS days. Never a body: the lines are what the worker wrote to its console, cut to MAX_LOG_LINE."""
    known = {r[0] for r in conn.execute('SELECT resource FROM edge_worker_attach').fetchall()}
    n = 0
    touched = set()
    for x in lines or []:
        if not isinstance(x, dict) or x.get('resource') not in known:
            continue
        at = x.get('at') if type(x.get('at')) is int and 0 < x['at'] <= now + 300 else now
        level = ''.join(ch for ch in str(x.get('level') or '') if ch.isalnum())[:10] or 'log'
        msg = ''.join(ch if ch.isprintable() or ch == '\n' else '?' for ch in str(x.get('msg') or ''))[:MAX_LOG_LINE]
        conn.execute('INSERT INTO edge_worker_logs (resource, exit, at, level, msg) VALUES (?, ?, ?, ?, ?)', (x['resource'], node, at, level, msg))
        touched.add(x['resource'])
        n += 1
    for r in touched:
        conn.execute('DELETE FROM edge_worker_logs WHERE resource = ? AND id <= (SELECT id FROM edge_worker_logs WHERE resource = ? '
                     'ORDER BY id DESC LIMIT 1 OFFSET ?)', (r, r, KEEP_LOGS))
    conn.execute('DELETE FROM edge_worker_logs WHERE at < ?', (now - KEEP_DAYS * 86400,))
    return n


def logs(conn, resource: str | None = None, exit_: str | None = None, limit: int = 200) -> list[dict]:
    where, args = [], []
    if resource:
        where.append('resource = ?')
        args.append(resource)
    if exit_:
        where.append('exit = ?')
        args.append(exit_)
    rows = conn.execute('SELECT resource, exit, at, level, msg FROM edge_worker_logs' + (' WHERE ' + ' AND '.join(where) if where else '')
                        + ' ORDER BY id DESC LIMIT ?', (*args, min(max(int(limit), 1), 2000))).fetchall()
    return [dict(zip(('resource', 'exit', 'at', 'level', 'msg'), r)) for r in rows]


# ── what the page shows ─────────────────────────────────────────────
def listing(conn) -> list[dict]:
    out = []
    for name in names(conn):
        cur = definition(conn, name)
        row = conn.execute('SELECT updated_at, updated_by FROM edge_workers WHERE name = ?', (name,)).fetchone()
        out.append({'name': name, 'version': cur['version'], 'sha256': cur['sha256'], 'updated_at': row[0], 'updated_by': row[1],
                    'modules': len(cur['definition']['modules']), 'outbound': cur['definition']['outbound'],
                    'durable_objects': [o['binding'] for o in cur['definition']['durable_objects']],
                    'resources': [a['resource'] for a in attachments(conn, name)]})
    return out


def detail(conn, name: str) -> dict | None:
    cur = definition(conn, name)
    if not cur:
        return None
    versions = conn.execute('SELECT version, sha256, created_at, created_by, plan_id FROM edge_worker_versions WHERE worker = ? '
                            'ORDER BY version DESC', (name,)).fetchall()
    atts = []
    for a in attachments(conn, name):
        snap = conn.execute('SELECT exit, epoch, size, taken_at FROM edge_worker_state WHERE resource = ?', (a['resource'],)).fetchone()
        atts.append({**{k: v for k, v in a.items() if k != 'do_key'}, 'exits': resourceexits.names_of(conn, a['resource']),
                     'snapshot': dict(zip(('exit', 'epoch', 'size', 'taken_at'), snap)) if snap else None})
    return {'name': name, 'version': cur['version'], 'sha256': cur['sha256'], 'definition': cur['definition'],
            'versions': [dict(zip(('version', 'sha256', 'created_at', 'created_by', 'plan'), v)) for v in versions], 'attachments': atts}


def runtime(conn) -> dict[str, dict]:
    """{exit: what it last said of its workers (exitworkers.status)}: whether its worker container answers, what runs, what waits."""
    out = {}
    for name, st in conn.execute("SELECT name, status_json FROM edge_nodes WHERE kind = 'exit' ORDER BY name").fetchall():
        try:
            w = (json.loads(st or '{}') or {}).get('workers')
        except ValueError:
            w = None
        if isinstance(w, dict):
            out[name] = {k: w.get(k) for k in ('runtime', 'network', 'attached', 'running', 'generation', 'waiting', 'error', 'at')}
    return out


def version_definition(conn, name: str, version: int) -> dict | None:
    v = definition(conn, name, version)
    return v['definition'] if v else None
