"""Servers in bulk, for the Setup page (routes_setup.py): many hosts connected the way Keys -> Install connects one.

    1. parse_targets: what was pasted (host, user@host:port, an IPv4 range up to /24) becomes at most MAX_TARGETS hosts.
    2. fetch_keys: each host's SSH key, fetched in parallel (hostkeys.offered: nothing sent but the key exchange), and matched against the
       fingerprints the servers print, when those were pasted (parse_fingerprints). A person confirms them in one table: nothing is trusted
       by fetching. What was fetched is remembered for whoever fetched it (remember / refused), so a fingerprint the fetch did not return,
       or one a pasted list contradicts, is refused by the API whatever the page sends.
    3. start / connect: a job thread, so the batch outlives the request. Per host: the key fetched again and compared with the one the
       person confirmed (a changed key fails that host and sends nothing), confirmed (hostkeys.confirm pins it), the vault key installed
       with the password and bound for scans (keyinstall.install_vault_key, the single install's own code), a scan queued; then, when asked,
       the SSH authority made if there is none and a plan saved for the hosts to trust it (sshcerts.plan; deployed from Deploy as any plan,
       which takes deploy access). Bounded workers, a deadline per host: one slow host never holds the others.

Passwords are taken in the request and held in memory for the batch only: never in a batch's rows, the database, an audit row, a log line
or an error; the batch drops them when it ends, and a retry asks for them again. Batches are kept in memory (KEEP seconds) for the page to
poll; what each host went through is in the audit log, one row per host (host.batch.fetch, host.batch.connect, host.batch.trust).
"""
from __future__ import annotations

import concurrent.futures
import csv
import io
import ipaddress
import re
import secrets
import threading
import time

from . import errlog, hostkeys, keyinstall
from .vault import VaultError

MAX_TARGETS = 256
MAX_PREFIX = 24                     # a range is at most a /24: 256 addresses
KEY_WORKERS = 16
CONNECT_WORKERS = 8
FETCH_TIMEOUT = 25                  # one host's key fetch, from when a worker takes it (hostkeys.offered gives up after 15 s itself)
ROW_TIMEOUT = 240                   # one host's connect: fetch, install (60 s at most), two key-login proofs
SCAN_POLL = 2
CA_WAIT = 30 * 60                   # how long the authority's plan waits for the batch's scans to name their hosts
KEEP = 24 * 3600
MAX_BATCHES = 50                    # ended batches kept for the page, the oldest let go first
MAX_RUNNING = 4
BATCH_LIMIT = '6 per hour'          # connect and retry together, per account: a batch of 30 counts once (server.INSTALL_LIMIT is per host)
KEYS_LIMIT = '30 per hour'          # key fetches, per account
DEFAULT_KEY = 'setup-servers'       # the vault key installed when none is named; made on first use
OPTIONS = ('trust_ca', 'scan', 'agent', 'join')
NOT_YET = ('agent', 'join')         # need deploy access on each host first: Deploy -> access, then Agents or the storage network
FP = re.compile(r'SHA256:[A-Za-z0-9+/]{43}')
_TOKEN = re.compile(r'[^\s,;]+')
_FETCH_KEEP = 3600


class BatchError(ValueError):
    pass


# ── what was pasted ─────────────────────────────────────────────────
def _one(token: str, default_user: str) -> tuple[list[dict], str | None]:
    """One pasted item: [targets], or [] and why not."""
    user, _, rest = token.rpartition('@')
    user = user or default_user
    port = 22
    if rest.startswith('['):                                    # [v6]:port
        m = re.fullmatch(r'\[([^\]]+)\](?::(\d+))?', rest)
        if not m:
            return [], 'write an IPv6 address as [address]:port'
        host, port = m[1], int(m[2] or 22)
    elif '/' in rest:
        try:
            net = ipaddress.ip_network(rest, strict=False)
        except ValueError:
            return [], 'not a range: write it as 10.0.0.0/24'
        if net.version == 6:
            return [], 'IPv6 ranges are not expanded: list the addresses'
        if net.prefixlen < MAX_PREFIX:
            return [], f'a range is at most a /{MAX_PREFIX} (256 addresses)'
        hosts = list(net.hosts()) if net.prefixlen <= 30 else list(net)    # /24-/30 without network and broadcast
        out = []
        for a in hosts:
            try:
                keyinstall.validate(str(a), user, port)
            except ValueError as exc:
                return [], str(exc)
            out.append({'host': str(a), 'user': user, 'port': port})
        return out, None
    elif rest.count(':') > 1:                                   # a bare IPv6 address
        host = rest
    elif ':' in rest:
        host, _, p = rest.partition(':')
        if not p.isdigit():
            return [], 'the port is a number'
        port = int(p)
    else:
        host = rest
    try:
        keyinstall.validate(host, user, port)
    except ValueError as exc:
        return [], str(exc)
    return [{'host': host, 'user': user, 'port': port}], None


def parse_targets(text: str, default_user: str = 'root') -> tuple[list[dict], list[dict]]:
    """Pasted hosts -> ([{host, user, port}], [{line, text, reason}]). Items are split by whitespace, commas and semicolons; # starts a
    comment. A range is expanded (at most a /24); the same host and port twice is kept once; more than MAX_TARGETS is refused."""
    targets, errors, seen = [], [], set()
    keyinstall.validate('x', default_user, 22)
    for n, line in enumerate(str(text or '').splitlines(), 1):
        for token in _TOKEN.findall(line.split('#', 1)[0]):
            got, why = _one(token, default_user)
            if why:
                errors.append({'line': n, 'text': token[:200], 'reason': why})
                continue
            for t in got:
                k = (t['host'].lower(), t['port'])
                if k in seen:
                    continue
                if len(targets) >= MAX_TARGETS:
                    errors.append({'line': n, 'text': token[:200], 'reason': f'more than {MAX_TARGETS} servers at once: split the list'})
                    break
                seen.add(k)
                targets.append(t)
    return targets, errors


GLOBAL = '*'


HINT = '@'                          # parse_fingerprints: '@name' holds what ssh-keygen's comment root@name says is name's


def parse_fingerprints(text: str) -> dict[str, set[str]]:
    """What servers printed with ssh-keygen -lf, pasted: {host: {fingerprints}} for a line that starts with its host ('nas-01 256
    SHA256:... root@nas-01 (ED25519)' or 'nas-01: SHA256:...'), else {'*': {...}}. ssh-keygen's own comment (user@name) is kept as a
    hint, {'@name': {...}}: _match takes it for a host typed as that name or whose short name it is."""
    out: dict[str, set[str]] = {}
    for line in str(text or '').splitlines():
        fps = FP.findall(line)
        if not fps:
            continue
        words = line.split()
        first = words[0].rstrip(':,') if words else ''
        key = GLOBAL if (not first or first.isdigit() or FP.fullmatch(first)) else first.lower().strip('[]')
        out.setdefault(key, set()).update(fps)
        if key == GLOBAL:
            after = line.split(fps[-1], 1)[1].split()
            if after and '@' in after[0]:
                name = after[0].rpartition('@')[2].lower().strip('[]')
                if name:
                    out.setdefault(HINT + name, set()).update(fps)
    return out


def parse_passwords(text: str) -> tuple[dict[str, str], list[dict]]:
    """host,password per line, read as CSV: a password with a comma or a quote in it is written in quotes. ({host: password},
    [{line, reason}]); an error never quotes the line, which holds a password."""
    out, errors = {}, []
    try:
        rows = list(csv.reader(io.StringIO(str(text or ''))))
    except csv.Error:
        return {}, [{'line': 0, 'reason': 'not CSV: a password with a comma or a quote in it goes in double quotes'}]
    for n, row in enumerate(rows, 1):
        if not row or (len(row) == 1 and not row[0].strip()):
            continue
        if len(row) != 2:
            errors.append({'line': n, 'reason': 'each line is host,password (a password with a comma in it goes in double quotes)'})
            continue
        host, pw = row[0].strip().strip('[]').lower(), row[1]
        if not host or not pw:
            errors.append({'line': n, 'reason': 'a host and a password'})
            continue
        if host in out:
            errors.append({'line': n, 'reason': f'{host[:100]} is given twice'})
            continue
        out[host] = pw
    return out, errors


# ── host keys ───────────────────────────────────────────────────────
def _bounded(items: list, fn, workers: int, timeout: float, late) -> list:
    """fn(item) for each item on at most workers threads, in the order given. An item still running timeout seconds after it started gets
    late(item) instead, and the rest go on: nothing waits for it (its thread ends when its own subprocess timeout ends it)."""
    started: dict[int, float] = {}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix='hostbatch')

    def run(i, item):
        started[i] = time.monotonic()
        return fn(item)
    try:
        futures = {pool.submit(run, i, item): i for i, item in enumerate(items)}
        out: list = [None] * len(items)
        pending = set(futures)
        while pending:
            done, pending = concurrent.futures.wait(pending, timeout=0.1, return_when=concurrent.futures.FIRST_COMPLETED)
            for f in done:
                i = futures[f]
                try:
                    out[i] = f.result()
                except Exception:           # fn says what went wrong itself; this is a bug, not a host
                    errlog.trace()
                    out[i] = late(items[i], 'failed: see the log')
            now = time.monotonic()
            for f in list(pending):
                i = futures[f]
                if i in started and now - started[i] > timeout:
                    pending.discard(f)
                    out[i] = late(items[i], f'gave no answer within {int(timeout)} s')
        return out
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _short(host: str) -> str:
    try:
        ipaddress.ip_address(host.strip('[]'))
        return host
    except ValueError:
        return host.split('.', 1)[0]


def _match(host: str, keys: list[dict], fingerprints: dict[str, set[str]]) -> str:
    """yes: a pasted fingerprint is the host's. no: the lines for this host (it starts them, or their comment names it or its short name)
    name none of its keys. unlisted: fingerprints were pasted and none of them is the host's, so a key in their place is not confirmable
    (refused). unknown: nothing was pasted; the person compares by eye."""
    h = host.lower().strip('[]')
    own = set().union(*(fingerprints.get(k, set()) for k in {h, HINT + h, HINT + _short(h)}))
    have = {k['fingerprint'] for k in keys}
    if own:
        return 'yes' if have & own else 'no'
    pasted = set().union(*fingerprints.values()) if fingerprints else set()
    if not pasted:
        return 'unknown'
    return 'yes' if have & pasted else 'unlisted'


def fetch_keys(targets: list[dict], workers: int = KEY_WORKERS, timeout: float = FETCH_TIMEOUT,
               fingerprints: dict[str, set[str]] | None = None) -> list[dict]:
    """Each target's host key: [{host, port, user, keys: [{type, fingerprint, match, refused?}], match, error}], in the order given. A
    key's match is 'no' when the pasted lines for its host name other keys, 'unlisted' when fingerprints were pasted and none is its; such
    a key carries refused, why it is never confirmable (REFUSED). The row's match is the best of its keys'."""
    fingerprints = fingerprints or {}

    def one(t):
        try:
            keys = [{'type': k['type'], 'fingerprint': k['fingerprint']} for k in hostkeys.offered(t['host'], t['port'])]
        except ValueError as exc:
            return {**t, 'keys': [], 'match': 'unknown', 'error': str(exc)[:300]}
        for k in keys:
            k['match'] = _match(t['host'], [k], fingerprints)
            if k['match'] in REFUSED:
                k['refused'] = REFUSED[k['match']]
        return {**t, 'keys': keys, 'match': _match(t['host'], keys, fingerprints), 'error': None}
    return _bounded(targets, one, workers, timeout,
                    lambda t, why: {**t, 'keys': [], 'match': 'unknown', 'error': f'{t["host"]}:{t["port"]} {why}'})


# a key's match that is never confirmable, and why: fetch_keys gives it with the key, refused gives it for a row that names that key
REFUSED = {'no': 'this key is not the one the pasted fingerprints name for this host: it cannot be confirmed',
           'unlisted': 'this key is not in the fingerprints you pasted: it cannot be confirmed'}
_fetched: dict[str, dict] = {}          # actor -> {(host, port): {fingerprint: match}}, with when
_fetched_lock = threading.Lock()


def remember(actor: str, results: list[dict]) -> None:
    """What this person was shown, so connect takes only a fingerprint it returned and the pasted list did not contradict."""
    now = time.time()
    with _fetched_lock:
        for a in [a for a, v in _fetched.items() if now - v['at'] > _FETCH_KEEP]:
            del _fetched[a]
        mine = _fetched.setdefault(actor, {'at': now, 'hosts': {}})
        mine['at'] = now
        for r in results:
            if r['keys']:
                mine['hosts'][(r['host'].lower(), r['port'])] = {k['fingerprint']: k['match'] for k in r['keys']}


def refused(actor: str, host: str, port: int, fingerprint: str) -> str | None:
    """Why this row may not be connected, or None: the fingerprint must be one the fetch showed this person for the host, and one no pasted
    fingerprint contradicted."""
    if not FP.fullmatch(fingerprint or ''):
        return 'confirm the host key first: no fingerprint was given for this host'
    with _fetched_lock:
        mine = _fetched.get(actor)
        seen = (mine['hosts'].get((host.lower(), port)) if mine and time.time() - mine['at'] <= _FETCH_KEEP else None) or {}
    if fingerprint not in seen:
        return 'this is not a key fetched for this host: fetch the host keys again and confirm the one shown'
    return REFUSED.get(seen[fingerprint])


# ── batches ─────────────────────────────────────────────────────────
_batches: dict[str, dict] = {}
_batches_lock = threading.Lock()
_key_lock = threading.Lock()


def _row(t: dict) -> dict:
    return {'host': t['host'], 'port': t['port'], 'user': t['user'], 'fingerprint': t['fingerprint'], 'state': 'queued',
            'hostkey_confirmed': False, 'key_installed': False, 'binding_id': None, 'scan_job': None, 'ca_trusted': False,
            'plan_id': None, 'error': None}


def ensure_key(db, conn, name: str) -> dict | None:
    """The vault key a batch installs: DEFAULT_KEY is made on first use ({name, fingerprint} when it was made, for the audit); any other
    name must be a key the vault has (VaultError otherwise)."""
    from .vault import Vault
    v = Vault(db, conn)
    if name != DEFAULT_KEY or conn.scalar('SELECT 1 FROM ssh_keys WHERE name = :n', {'n': name}):
        v.public_key(name)          # a key the vault has, or VaultError saying there is no such key
        return None
    with _key_lock:                 # two first batches at once: one makes it, the other uses it
        if conn.scalar('SELECT 1 FROM ssh_keys WHERE name = :n', {'n': name}):
            return None
        try:
            with v.unlock() as u:
                made = u.generate_key(name, 'ed25519')
        except Exception:
            if conn.scalar('SELECT 1 FROM ssh_keys WHERE name = :n', {'n': name}):     # another process made it first
                return None
            raise
    return {'name': name, 'type': made['type'], 'fingerprint': made['fingerprint']}


def _password_for(passwords, host: str) -> str | None:
    if isinstance(passwords, dict):
        return passwords.get(host.lower().strip('[]'))
    return passwords or None


def start(db, core, rows: list[dict], passwords, options: dict, actor: str, key: str | None = None, batch_id: str | None = None,
          workers: int = CONNECT_WORKERS) -> str:
    """The batch in a thread of its own; returns its id at once. rows: [{host, port, user, fingerprint}], already checked (refused).
    passwords: one for all, or {host: password}; held by the thread until the batch ends. core: enqueue(host, actor) and
    audit(conn, actor, action, outcome, host, detail). batch_id: a retry of those rows of that batch."""
    now = time.time()
    with _batches_lock:
        ended = sorted((v['created_at'], b) for b, v in _batches.items() if v['state'] != 'running')
        for at, b in ended[:max(0, len(ended) - MAX_BATCHES)] + [(at, b) for at, b in ended if now - at > KEEP]:
            _batches.pop(b, None)
        if batch_id:
            batch = _batches.get(batch_id)
            if batch is None:
                raise LookupError('no such batch: it ended more than a day ago, or the server restarted')
            if batch['state'] == 'running':
                raise BatchError('this batch is still running')
            wanted = {(r['host'].lower(), r['port']) for r in rows}
            for r in batch['rows']:
                if (r['host'].lower(), r['port']) in wanted:
                    r.update({**_row(r), 'state': 'queued'})
            batch['state'] = 'running'
            batch['run'] += 1                   # an answer from the run before, given up on, changes nothing of this one
        else:
            if sum(1 for v in _batches.values() if v['state'] == 'running') >= MAX_RUNNING:
                raise BatchError('too many batches are running: wait for one to end')
            batch_id = secrets.token_hex(16)
            batch = _batches[batch_id] = {'batch_id': batch_id, 'actor': actor, 'created_at': now, 'finished_at': None, 'state': 'running',
                                          'key': key or DEFAULT_KEY, 'options': {o: bool(options.get(o)) for o in OPTIONS},
                                          'rows': [_row(r) for r in rows], 'plan_ids': [], 'run': 0}
            wanted = {(r['host'].lower(), r['port']) for r in rows}
        todo = [r for r in batch['rows'] if (r['host'].lower(), r['port']) in wanted]
    holder = [passwords]

    def work():
        try:
            connect(db, core, batch, todo, holder[0], actor, workers=workers)
        except Exception:
            errlog.trace()
        finally:
            if isinstance(holder[0], dict):
                holder[0].clear()
            holder[0] = None
            with _batches_lock:
                for r in todo:
                    if r['state'] in ('queued', 'running'):
                        r.update(state='failed', error=r['error'] or 'the batch stopped: see the log')
                batch['state'], batch['finished_at'] = 'done', time.time()
    threading.Thread(target=work, name=f'hostbatch-{batch_id[:8]}', daemon=True).start()
    return batch_id


def _audit(db, core, actor, action, outcome, host, detail):
    c = db.connect()
    try:
        core.audit(c, actor, action, outcome, host, detail)
    finally:
        c.close()


def _connect_one(db, core, batch: dict, row: dict, password: str | None, actor: str) -> dict:
    """One host: its key compared again, confirmed, the vault key installed and bound for scans, a scan queued. Returns what changed."""
    host, port, user, fp = row['host'], row['port'], row['user'], row['fingerprint']
    got = {'state': 'running'}
    with _batches_lock:
        row.update(got)
    c = db.connect()
    try:
        if not password:
            return {'state': 'failed', 'error': 'no password was given for this host'}
        try:
            now = {k['fingerprint'] for k in hostkeys.offered(host, port)}
        except ValueError as exc:
            return {'state': 'failed', 'error': str(exc)[:300]}
        if fp not in now:
            return {'state': 'failed', 'error': f'{host} now presents another key than the one you confirmed: nothing was sent to it. '
                                                f'Fetch its key again and compare it with the one the server prints'}
        try:
            hostkeys.confirm(c, host, port, fp, actor)
        except ValueError as exc:
            return {'state': 'failed', 'error': str(exc)[:300]}
        got['hostkey_confirmed'] = True
        try:
            res = keyinstall.install_vault_key(db, c, batch['key'], host, user, password, port, bind='scan', actor=actor,
                                               audit=lambda *a: core.audit(c, *a))
        except (keyinstall.InstallError, ValueError, VaultError, hostkeys.HostKeyNeeded) as exc:
            return got | {'state': 'failed', 'error': str(exc)[:300]}
        finally:
            del password
        got.update(key_installed=True, binding_id=res.get('binding_id'))
        if batch['options']['scan']:
            got['scan_job'] = core.enqueue(host, actor)
        return got | {'state': 'done', 'error': None}
    finally:
        c.close()


def connect(db, core, batch: dict, rows: list[dict], passwords, actor: str, workers: int = CONNECT_WORKERS,
            row_timeout: float = ROW_TIMEOUT) -> None:
    """The batch's work, on this thread: rows connected on at most workers threads, each within row_timeout; then the authority's plan
    when trust_ca was asked. Each row's outcome goes into the batch as it ends, and into the audit log (host.batch.connect)."""
    run = batch.get('run', 0)

    def one(row):
        got = _connect_one(db, core, batch, row, _password_for(passwords, row['host']), actor)
        return finish(row, got)

    def finish(row, got):
        with _batches_lock:
            # given up on already, or tried again since: a late answer changes nothing the page shows
            if row['state'] in ('done', 'failed') or batch.get('run', 0) != run:
                return row
            row.update(got)
        _audit(db, core, actor, 'host.batch.connect', 'ok' if got['state'] == 'done' else 'failed', row['host'],
               {'batch': batch['batch_id'], 'port': row['port'], 'user': row['user'], 'fingerprint': row['fingerprint'],
                'key': batch['key'], 'key_installed': row['key_installed'], 'scan_job': row['scan_job'], 'error': row['error']})
        return row
    _bounded(rows, one, workers, row_timeout, lambda row, why: finish(row, {'state': 'failed', 'error': f'{row["host"]} {why}'}))
    if batch['options']['trust_ca']:
        trust(db, core, batch, [r for r in rows if r['state'] == 'done'], actor)


def _set(rows: list[dict], **what) -> None:
    with _batches_lock:
        for r in rows:
            r.update(what)


def _scan_settled(conn, job_id) -> bool:
    return job_id is None or conn.scalar('SELECT status FROM scan_jobs WHERE job_id = :j', {'j': job_id}) not in ('queued', 'running')


def trust(db, core, batch: dict, rows: list[dict], actor: str, wait: float | None = None) -> None:
    """The SSH authority made if there is none, and a plan saved for the batch's hosts to trust it (one plan for each login user: who a
    certificate may log in as). A host is planned once its scan named it (deploy.known); the plan runs nothing until it is deployed, which
    takes deploy access on each host, as every plan does."""
    from . import deploy, sshcerts
    from .vault import Vault
    if not rows:
        return
    c = db.connect()
    try:
        until = time.monotonic() + (CA_WAIT if wait is None else wait)
        while time.monotonic() < until and not all(_scan_settled(c, r['scan_job']) for r in rows):
            time.sleep(SCAN_POLL)
        try:
            with Vault(db, c).unlock() as v:
                made = sshcerts.ensure_ca(v)
            if made['made']:
                core.audit(c, actor, 'sshca.create', 'ok', None, {'fingerprint': made['fingerprint'], 'batch': batch['batch_id']})
        except Exception as exc:
            errlog.trace()
            _set(rows, error=f'the SSH authority could not be made: {str(exc)[:200]}')
            return
        by_user: dict[str, list[tuple[dict, str]]] = {}
        for r in rows:
            name = deploy.known(c, r['host'])
            if name:
                by_user.setdefault(r['user'], []).append((r, name))
            else:
                _set([r], error='the authority is planned once the host is scanned: plan it under Keys, SSH CA, after its scan')
        for user, pairs in by_user.items():
            try:
                plan = sshcerts.plan(c, {'kind': 'trust', 'hosts': [n for _, n in pairs], 'users': user}, actor)
            except (ValueError, LookupError) as exc:
                _set([r for r, _ in pairs], error=f'the authority could not be planned: {str(exc)[:200]}')
                continue
            with _batches_lock:
                batch['plan_ids'].append(plan['plan_id'])
            for r, name in pairs:
                _set([r], ca_trusted='planned', plan_id=plan['plan_id'])
                core.audit(c, actor, 'host.batch.trust', 'ok', name, {'batch': batch['batch_id'], 'plan_id': plan['plan_id'], 'users': user})
    finally:
        c.close()


def view(conn, batch_id: str) -> dict | None:
    """The batch as the page shows it: each row with its scan's state read now (queued, running, ok, partial, failed)."""
    with _batches_lock:
        b = _batches.get(batch_id)
        if b is None:
            return None
        out = {k: b[k] for k in ('batch_id', 'created_at', 'finished_at', 'state', 'key', 'options', 'plan_ids')}
        rows = [dict(r) for r in b['rows']]
    for r in rows:
        r['scanned'] = conn.scalar('SELECT status FROM scan_jobs WHERE job_id = :j', {'j': r['scan_job']}) if r['scan_job'] else None
    return out | {'rows': rows, 'actor': b['actor']}
