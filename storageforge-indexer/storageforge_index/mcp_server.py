"""storageforge-mcp: StorageForge as a Model Context Protocol (MCP) server, so an AI assistant, or any MCP client, reads the whole fleet
through one interface: hosts, disks, mounts, shares, containers, the topology, capacity, jobs, alerts and file search, and asks for a scan
or a plan's report-only script (docs/mcp.md).

    storageforge-mcp stdio --user NAME        a client that starts the server itself, on the controller (docker compose exec -i ...)
    storageforge-mcp http [--listen ADDR]     streamable HTTP for clients elsewhere, 127.0.0.1:8765 unless told otherwise; every
                                              request needs a bearer token
    storageforge-mcp token --user NAME        a bearer token for one account, on the server's shell (--revoke ends one)
    storageforge-mcp tools [--json]           every tool, its group, whether it is on, and the permission it needs

What it never does:

- **No unauthenticated listener.** Over HTTP every request carries a bearer token that is a web session of a StorageForge account
  (users.issue_bearer), made on the server's shell: a row in web_sessions that a disabled account or a changed role ends at once. Over stdio it acts as the
  account named with --user, as trusted as the CLI on the controller is, since whoever can start it can run storageforge-index too.
- **No permission of its own.** Each tool names the API route that does the same thing in the web UI, and permissions.allows decides
  with the account's role, as it does for the route. A tool the account may not use answers so, and the refusal is audited.
- **Nothing that changes a host.** The tools read the index, start a scan (which reads, and is what "Scan now" does), check plans against
  the index and write a plan's script, which only reports until someone runs it with its mode flag. Deploys, applies and the console are
  not here: they need a fresh second factor at the sign-in service (and route codes or a FIDO2 touch where set), which lives in the
  web session, and their checks live in the web app (server.create_app). docs/mcp.md says what bringing them here would take.
- **No secrets in answers.** Every answer goes through redact(): fields named for a secret are blanked and text is scrubbed as host logs
  are (hostlogs.scrub). Nothing here reads the vault's keys or values; only the audit MAC key is kept, as the web app keeps it.

Groups, each on unless switched off with --disable or STORAGEFORGE_MCP_DISABLE: read (the index), scan (asking for a scan), plans
(listing, checking and the report-only scripts).
"""
from __future__ import annotations

import argparse
import contextvars
import functools
import inspect
import ipaddress
import json
import os
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import __version__, errlog, permissions, users
from .db import Database, epoch
from .hostlogs import scrub

DEFAULT_LISTEN = '127.0.0.1:8765'
GROUPS = ('read', 'scan', 'plans')
MAX_ANSWER = 256 << 10          # an answer is cut to this many bytes of JSON: a client's context is not a dump target
MAX_SCRIPT = 512 << 10
MAX_LIMIT = 500
SCANS_AT_ONCE = 2
AUTH_FAILURES_PER_MINUTE = 10
REDACTED = '[redacted]'
# a field whose name says it holds a secret is blanked whatever it holds, unless that is a number, a flag or nothing
SECRET_FIELD = re.compile(r'(?i)(password|passwd|passphrase|secret|token(?!_?id)|private[_-]?key|api[_-]?key|access[_-]?key|authorization|cookie|'
                          r'credential|psk|preshared|vault_?key|seed|recovery)')


class Refused(Exception):
    """What a tool says instead of an answer: no permission, no such host, a group switched off. The message is the client's."""


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    permissions: frozenset
    via: str                   # stdio | http

    @property
    def actor(self) -> str:
        return f'mcp:{self.username}'

    @classmethod
    def of(cls, user: users.User, via: str) -> 'Principal':
        return cls(user.username, user.role, frozenset(user.permissions), via)


def principal_user(conn, username: str) -> users.User | None:
    rows = conn.all('SELECT user_id, session_version FROM users WHERE lower(username) = lower(:n) AND disabled_at IS NULL', {'n': username})
    return users.load(conn, f'{rows[0][0]}:{rows[0][1]}') if rows else None


def principal_for_user(conn, username: str, via: str = 'stdio') -> Principal | None:
    """The account stdio acts as, read again for every call so that a disabled account or a changed role counts at once."""
    user = principal_user(conn, username)
    return Principal.of(user, via) if user else None


def principal_for_token(conn, token: str | None) -> Principal | None:
    user = users.bearer_user(conn, token)
    return Principal.of(user, 'http') if user else None


# ── redaction ───────────────────────────────────────────────────────

def redact(value, depth: int = 0):
    """value with every secret-named field blanked and every string scrubbed; deeper than 64 levels is cut, not walked."""
    if depth > 64:
        return '[cut: nested too deep]'
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and SECRET_FIELD.search(k) and not (v is None or isinstance(v, (bool, int, float)) or v in ('', [], {})):
                out[k] = REDACTED
            else:
                out[k] = redact(v, depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact(v, depth + 1) for v in value]
    if isinstance(value, str):
        return '\n'.join(scrub(line) for line in value.split('\n')) if value else value
    if isinstance(value, bytes):
        return f'[{len(value)} bytes]'
    return value


def _bounded(answer: dict, limit: int = MAX_ANSWER) -> dict:
    text = json.dumps(answer, default=str)
    if len(text) <= limit:
        return json.loads(text)
    return {'truncated': True, 'bytes': len(text), 'note': f'the answer was {len(text)} bytes, over {limit}: ask for one host, or a lower limit',
            'preview': text[:limit // 2]}


def _limit(n, default: int, most: int = MAX_LIMIT) -> int:
    try:
        n = int(default if n is None else n)
    except (TypeError, ValueError):
        raise Refused('limit must be a number') from None
    return max(1, min(n, most))


# ── tools ───────────────────────────────────────────────────────────

@dataclass
class Tool:
    name: str
    group: str
    route: Callable[[dict], tuple[str, str]]       # the API route that does the same: its permission is this tool's
    fn: Callable
    title: str
    read_only: bool = True           # changes nothing anywhere: index, plans, hosts
    open_world: bool = False         # reaches a host

    @property
    def description(self) -> str:
        return inspect.cleandoc(self.fn.__doc__ or self.title)

    def permission(self, args: dict | None = None) -> str | None:
        method, path = self.route(args or {})
        return permissions.required(method, path)


TOOLS: dict[str, Tool] = {}


def tool(group: str, route, title: str, read_only: bool = True, open_world: bool = False):
    """route: (method, path), or a function of the call's arguments that returns one."""
    def wrap(fn):
        TOOLS[fn.__name__] = Tool(fn.__name__, group, route if callable(route) else (lambda _a, r=route: r), fn, title, read_only, open_world)
        return fn
    return wrap


@dataclass
class Ctx:
    db: Database
    conn: Any
    principal: Principal
    server: 'Toolset'

    def may(self, method: str, path: str) -> bool:
        return permissions.allows(self.principal.permissions, method, path)

    def audit(self, action: str, outcome: str, host: str | None, detail: dict):
        self.server.audit(self.conn, self.principal.actor, action, outcome, host, detail)


def _host(ctx: Ctx, name: str) -> str:
    from .server import App
    name = str(name or '').strip()
    if not name or len(name) > 253 or any(c.isspace() for c in name):
        raise Refused('give a host: its name or address as StorageForge knows it')
    return App.canonical(ctx.conn, name)


def _scanned(ctx: Ctx, host: str) -> dict:
    rows = ctx.conn.dicts('SELECT host_id, hostname, ip_address AS ip, os_info AS os, ssh_host, ssh_port, last_scanned_at FROM hosts WHERE hostname = :h',
                          {'h': host})
    if not rows:
        raise Refused(f'{host} has not been scanned')
    return rows[0] | {'last_scanned_at': epoch(rows[0]['last_scanned_at'])}


@tool('read', ('GET', '/api/me'), 'Who this is')
def sf_whoami(ctx: Ctx) -> dict:
    """The StorageForge account these tools act as, its role and permissions, how it is connected, and which tools are on."""
    return {'user': ctx.principal.username, 'role': ctx.principal.role, 'permissions': sorted(ctx.principal.permissions),
            'via': ctx.principal.via, 'version': __version__, 'tools': sorted(ctx.server.enabled)}


@tool('read', ('GET', '/api/hosts'), 'Controller health')
def sf_health(ctx: Ctx) -> dict:
    """The controller's state from its database: version, whether the vault is set up, hosts, open alerts, scans waiting or running,
    and the newest scan. It does not reach any host."""
    c = ctx.conn
    hosts, newest = c.all('SELECT count(*), max(last_scanned_at) FROM hosts')[0]
    return {'status': 'ok', 'version': __version__, 'database': ctx.db.dialect,
            'vault': 'initialised' if c.scalar('SELECT count(*) FROM vault_meta') else 'not initialised',
            'hosts': hosts or 0, 'newest_scan': epoch(newest),
            'open_alerts': c.scalar("SELECT count(*) FROM alerts WHERE state = 'open'") or 0,
            'scans_waiting': c.scalar("SELECT count(*) FROM scan_jobs WHERE status = 'queued'") or 0,
            'scans_running': c.scalar("SELECT count(*) FROM scan_jobs WHERE status = 'running'") or 0}


@tool('read', ('GET', '/api/hosts'), 'List hosts')
def sf_list_hosts(ctx: Ctx) -> dict:
    """Every host StorageForge has indexed (name, address, OS, last scan), and the host names in the topology."""
    rows = ctx.conn.dicts('SELECT hostname, ip_address AS ip, os_info AS os, last_scanned_at FROM hosts ORDER BY hostname')
    graph_hosts = [r[0] for r in ctx.conn.all("SELECT label FROM graph_nodes WHERE kind = 'Host' AND host IS NOT NULL ORDER BY label")]
    return {'hosts': [r | {'last_scanned_at': epoch(r['last_scanned_at'])} for r in rows], 'topology_hosts': graph_hosts}


@tool('read', ('GET', '/api/hosts'), 'Host details')
def sf_host_details(ctx: Ctx, host: str) -> dict:
    """One host as its last scan saw it: mounts with size and use, disks and partitions, the shares it serves or is designed to serve,
    and its containers. Each part needs the permission its web view needs; a part this account may not see is listed under `omitted`."""
    from . import deploy, fsmap
    name = _host(ctx, host)
    h = _scanned(ctx, name)
    mounts = ctx.conn.dicts("""SELECT mount_point, source, filesystem_type AS fstype, total_bytes AS total, used_bytes AS used, scan_state AS state
                               FROM mounts WHERE host_id = :h ORDER BY mount_point""", {'h': h.pop('host_id')})
    out = {'host': h, 'mounts': mounts, 'deploy_access': deploy.ready(ctx.conn, name), 'omitted': []}
    if ctx.may('GET', '/api/disks'):
        from . import steps_storage
        out['disks'] = steps_storage.disks_of(ctx.conn, name)
    else:
        out['omitted'].append('disks')
    if ctx.may('GET', '/api/shares/check'):
        out['shares'] = fsmap.exports_of(ctx.conn, name)
    else:
        out['omitted'].append('shares')
    if ctx.may('GET', '/api/docker'):
        from .runtimes import docker
        out['containers'] = [{'engine': r.get('engine'), 'containers': r.get('containers'), 'stacks': r.get('stacks')}
                             for r in docker.listing(ctx.conn, name)]
    else:
        out['omitted'].append('containers')
    return out


@tool('read', ('GET', '/api/graph'), 'Topology')
def sf_topology(ctx: Ctx, host: str | None = None, limit: int = 300) -> dict:
    """The storage topology: disks, pools, filesystems, mounts, shares and the copies between them, with their health, as nodes and
    edges. Give a host for that host and what it links to. At most `limit` nodes (and the edges between them)."""
    from . import graph
    g = graph.load(ctx.conn, _host(ctx, host) if host else None)
    n = _limit(limit, 300, 2000)
    nodes = g['nodes'][:n]
    keep = {x['id'] for x in nodes}
    return {'nodes': nodes, 'edges': [e for e in g['edges'] if e['src'] in keep and e['dst'] in keep],
            'total_nodes': len(g['nodes']), 'total_edges': len(g['edges'])}


@tool('read', ('GET', '/api/capacity'), 'Capacity')
def sf_capacity(ctx: Ctx, host: str | None = None) -> dict:
    """Each mount's size, use and 30-day trend, with the day it is forecast to fill where the trend says one."""
    from .capacity import trends
    return {'mounts': trends(ctx.conn, _host(ctx, host) if host else None)}


@tool('read', ('GET', '/api/deploy/jobs'), 'Backup and copy jobs')
def sf_backup_jobs(ctx: Ctx, host: str | None = None) -> dict:
    """Every deployed or imported job (mirrors, copies, rsnapshot, snapper, restic, Borg, Kopia, snapshot sends): where it runs, its
    schedule, its state (ok, failed, stale, never-ran, paused, removed) and its last and last good run."""
    from . import jobs
    keep = ('id', 'plan_id', 'name', 'method', 'runner', 'source', 'schedule', 'paused', 'deployed_at', 'state', 'last', 'last_ok', 'verify',
            'period', 'src', 'dst', 'tool', 'imported', 'transport', 'live', 'reports')
    name = _host(ctx, host) if host else None
    rows = [{k: j.get(k) for k in keep} for j in jobs.overview(ctx.conn)]
    return {'jobs': [j for j in rows if not name or name in (j['runner'], j['source'])]}


@tool('read', ('GET', '/api/deploy'), 'Alerts and drift')
def sf_alerts(ctx: Ctx, include_resolved: bool = False, limit: int = 100) -> dict:
    """Open alerts (failed jobs, disk and pool health, full disks, broken fstab, scans that fail), newest first, and drift: what was
    deployed and has since been changed by hand. include_resolved adds the ones that cleared."""
    from . import alerts
    return {'alerts': alerts.list_alerts(ctx.conn, bool(include_resolved), _limit(limit, 100)), 'drift': alerts.drift(ctx.conn)}


@tool('read', ('GET', '/api/jobs'), 'Scan jobs')
def sf_scan_jobs(ctx: Ctx, limit: int = 20) -> dict:
    """The newest scan jobs: host, who asked, status, when it was queued, started and finished, and its result."""
    rows = ctx.conn.dicts("""SELECT job_id, host, requested_by, status, queued_at, started_at, finished_at, result_json AS result
                             FROM scan_jobs ORDER BY job_id DESC LIMIT :n""", {'n': _limit(limit, 20, 100)})
    for r in rows:
        try:
            r['result'] = json.loads(r['result'] or 'null')
        except ValueError:
            r['result'] = None
    return {'jobs': rows}


@tool('read', ('GET', '/api/search'), 'Search files')
def sf_search_files(ctx: Ctx, pattern: str, host: str | None = None, under: str | None = None, limit: int = 100) -> dict:
    """Files and folders by name across every indexed host, from the index: a name, a glob such as *.cr2, or a prefix such as invoice*.
    Narrow it to one host, or to a folder with `under`. At most `limit` (500)."""
    from .search import SearchQuery, run_search
    if not str(pattern or '').strip():
        raise Refused('give a pattern, such as *.iso or backup*')
    q = SearchQuery(pattern=str(pattern).strip(), hosts=[_host(ctx, host)] if host else [], under=under or None, limit=_limit(limit, 100))
    return {'results': run_search(ctx.db, ctx.conn, q)}


@tool('read', ('GET', '/api/deploy/runs'), 'Deploy runs')
def sf_deploy_runs(ctx: Ctx, host: str | None = None, limit: int = 30) -> dict:
    """The newest deploy runs: host, what was deployed, report or apply, status, exit code, who started it and what the host confirmed.
    Not their output."""
    from . import deploy
    return {'runs': deploy.history(ctx.conn, _host(ctx, host) if host else None, _limit(limit, 30))}


@tool('scan', ('POST', '/api/scan'), 'Scan a host', read_only=False, open_world=True)
def sf_request_scan(ctx: Ctx, host: str) -> dict:
    """Ask for a scan of one host now, as "Scan now" does: it logs in with the host's bound vault key and reads; it changes nothing on the
    host. Answers with the scan job's id at once; sf_scan_jobs shows how it went. A host already queued or scanning keeps that job."""
    name = _host(ctx, host)
    jid, started = ctx.server.scans.enqueue(name, ctx.principal.actor)
    ctx.audit('mcp.scan.request', 'info', name, {'job_id': jid, 'started': started})
    return {'job_id': jid, 'host': name, 'started': started}


PLAN_KINDS = ('moves', 'changes', 'tasks', 'shares')


def _kind(kind: str) -> str:
    if kind not in PLAN_KINDS:
        raise Refused(f'kind is one of {", ".join(PLAN_KINDS)}')
    return kind


def _plan_route(a: dict) -> tuple[str, str]:
    kind = a.get('kind')
    return ('GET', '/api/shares/check') if kind == 'shares' else ('GET', f'/api/{kind if kind in PLAN_KINDS else "moves"}/1')


def _script_route(a: dict) -> tuple[str, str]:
    return ('GET', '/api/shares/script') if a.get('kind') == 'shares' else ('GET', f'/api/{a.get("kind") if a.get("kind") in PLAN_KINDS else "moves"}/1/script')


def _load(ctx: Ctx, kind: str, ref: str):
    from . import changes, moves, tasks
    if kind == 'shares':
        return _host(ctx, ref)
    try:
        pid = int(ref)
    except (TypeError, ValueError):
        raise Refused(f'ref is the {kind} plan\'s number (sf_list_plans)') from None
    try:
        return {'moves': moves.get_plan, 'changes': changes.get_plan, 'tasks': tasks.get_task}[kind](ctx.conn, pid)
    except LookupError as exc:
        raise Refused(str(exc)) from None


@tool('plans', lambda a: ('GET', f'/api/{a.get("kind") if a.get("kind") in ("moves", "changes", "tasks") else "moves"}'), 'List plans')
def sf_list_plans(ctx: Ctx, kind: str) -> dict:
    """Saved plans of one kind: moves (copies, mirrors, backups, sends), changes (folders, btrfs, ZFS, LVM, mounts, drives, workloads) or
    tasks (storage task blocks), each with its number, name and when it was changed and deployed."""
    from . import changes, moves, tasks
    if kind not in ('moves', 'changes', 'tasks'):
        raise Refused('kind is moves, changes or tasks (shares are per host: sf_check_plan with kind shares)')
    return {'plans': {'moves': moves.list_plans, 'changes': changes.list_plans, 'tasks': tasks.list_tasks}[kind](ctx.conn)}


@tool('plans', _plan_route, 'Check a plan')
def sf_check_plan(ctx: Ctx, kind: str, ref: str) -> dict:
    """Check a saved plan against the index, as the web UI does while you edit: what is ok, missing or in conflict, and what would block
    a deploy. kind: moves, changes or tasks with ref the plan's number, or shares with ref a host (its share design). Reaches no host."""
    from . import changes, moves, shares, tasks
    kind = _kind(kind)
    plan = _load(ctx, kind, ref)
    if kind == 'shares':
        try:
            return {'host': plan, 'check': shares.check(ctx.conn, plan)}
        except LookupError as exc:
            raise Refused(str(exc)) from None
    return {'plan': plan.get('id'), 'name': plan.get('name'),
            'check': {'moves': moves.check, 'changes': changes.check, 'tasks': tasks.check}[kind](ctx.conn, plan)}


@tool('plans', _script_route, 'Plan script (report-only)', read_only=False)
def sf_plan_script(ctx: Ctx, kind: str, ref: str) -> dict:
    """The Bash script of a saved plan, as the web UI's download gives it: run with no flags it only reports ok, missing or conflict for
    each step, and it changes something only when someone runs it with its mode flag (--apply, --run, --install, --cutover). This tool
    runs nothing. As with the download, what its timers need is added to the post-quantum allow list (pqallow), and the audit log
    records who took it. kind: moves, changes or tasks with ref the plan's number, or shares with ref a host."""
    from . import changes, moves, pqallow, shares, tasks
    kind = _kind(kind)
    plan = _load(ctx, kind, ref)
    allows: dict = {}
    try:
        if kind == 'shares':
            text, detail, host = shares.script(ctx.conn, plan, allows=allows), {}, plan
        else:
            text = {'moves': moves.script, 'changes': changes.script, 'tasks': tasks.script}[kind](ctx.conn, plan, allows=allows)
            detail, host = {'plan': plan['id']}, None
    except LookupError as exc:
        raise Refused(str(exc)) from None
    pqallow.handed_out(ctx.conn, allows)       # it may be run by hand: what its mounts and timers allow is added, never taken away
    ctx.audit(f'{kind}.script', 'ok', host, {**detail, 'via': 'mcp'})
    cut = len(text) > MAX_SCRIPT
    return {'kind': kind, 'ref': str(ref), 'script': text[:MAX_SCRIPT], 'truncated': cut, 'bytes': len(text),
            'runs': 'report-only: nothing changes until it is run with its mode flag'}


# ── resources ───────────────────────────────────────────────────────

def permission_catalog() -> dict:
    return {'groups': [{'group': g, 'permissions': [{'name': p, 'allows': what, 'high_risk': risky} for p, what, risky in perms]}
                       for g, perms in permissions.CATALOG],
            'roles': {name: {'description': d, 'permissions': sorted(p)} for name, (d, p) in permissions.BUILTIN.items()}}


def tool_catalog(enabled=None) -> list[dict]:
    on = set(GROUPS) if enabled is None else set(enabled)
    return [{'name': t.name, 'group': t.group, 'title': t.title, 'enabled': t.group in on, 'default': 'on', 'read_only': t.read_only,
             'reaches_hosts': t.open_world, 'permission': t.permission({'kind': 'moves'})} for t in TOOLS.values()]


# ── scans ───────────────────────────────────────────────────────────

class Scans:
    """Scans asked for over MCP, run in this process as the web app's scan workers run them: a scan_jobs row the web UI and sf_scan_jobs
    show, the host's bound vault key (runner.scan_via_vault), and the alerts evaluated after. A host already queued or scanning, by
    anyone, keeps that job. A restart of the web app marks a job still running here as interrupted, as it does its own."""

    def __init__(self, db: Database):
        self.db, self.lock, self.slots = db, threading.Lock(), threading.BoundedSemaphore(SCANS_AT_ONCE)

    def enqueue(self, host: str, actor: str) -> tuple[int, bool]:
        conn = self.db.connect()
        try:
            with self.lock:
                busy = conn.scalar("""SELECT job_id FROM scan_jobs WHERE status IN ('queued', 'running')
                                      AND (host = :h OR host IN (SELECT ssh_host FROM hosts WHERE hostname = :h))""", {'h': host})
                if busy:
                    return busy, False
                jid = conn.scalar("INSERT INTO scan_jobs (host, requested_by, queued_at) VALUES (:h, :a, :t) RETURNING job_id",
                                  {'h': host, 'a': actor, 't': int(time.time())})
        finally:
            conn.close()
        threading.Thread(target=self._run, args=(jid, host, actor), name=f'mcp-scan-{jid}', daemon=True).start()
        return jid, True

    def _run(self, jid: int, host: str, actor: str):
        from . import alerts
        from .runner import scan_via_vault
        from .scanner import ScanOptions
        with self.slots:
            db = self.db.patient()
            conn = db.connect()
            try:
                conn.execute("UPDATE scan_jobs SET status = 'running', started_at = :t WHERE job_id = :j", {'t': int(time.time()), 'j': jid})
                try:
                    res = scan_via_vault(db, host, ScanOptions(parallel=4, checksum=None), actor=actor, log=lambda m: errlog.say(f'[mcp job {jid}] {m}'))
                    status, result = res['status'], res
                except Exception as exc:          # noqa: BLE001  the job row says what went wrong; nothing is raised into a thread
                    status, result = 'failed', {'error': scrub(str(exc))}
                conn.execute('UPDATE scan_jobs SET status = :s, finished_at = :t, result_json = :r WHERE job_id = :j',
                             {'s': status, 't': int(time.time()), 'r': json.dumps(result, default=str), 'j': jid})
            except Exception:                     # noqa: BLE001
                errlog.trace()
            finally:
                conn.close()
            try:
                alerts.evaluate(db)
            except Exception:                     # noqa: BLE001
                errlog.trace()


# ── the server ──────────────────────────────────────────────────────

PRINCIPAL: contextvars.ContextVar[Principal | None] = contextvars.ContextVar('storageforge_mcp_principal', default=None)


@dataclass
class Toolset:
    """The tools of one server, independent of the MCP SDK: who may call what, the call itself, its audit and its redaction."""
    db: Database
    disabled: frozenset = frozenset()
    stdio_user: str | None = None          # stdio: the account every call acts as. None: HTTP, where PRINCIPAL names it per request
    audit_key: Any = None
    scans: Scans = field(init=False)

    def __post_init__(self):
        unknown = set(self.disabled) - set(GROUPS)
        if unknown:
            raise ValueError(f'no tool group {", ".join(sorted(unknown))}: the groups are {", ".join(GROUPS)}')
        self.scans = Scans(self.db)

    @property
    def enabled(self) -> list[str]:
        return [t.name for t in TOOLS.values() if t.group not in self.disabled]

    def audit(self, conn, actor: str, action: str, outcome: str, host: str | None, detail: dict):
        from .vault import AuditLog
        AuditLog(self.db, conn, self.audit_key).append(actor, action, outcome, host, None, redact(detail))

    def principal(self, conn) -> Principal:
        """Who this call is from. Over HTTP the middleware has checked the token for this very request; with none, nothing runs."""
        if self.stdio_user is None:
            p = PRINCIPAL.get()
            if p is None:
                raise Refused('this request carries no signed-in account')
            return p
        p = principal_for_user(conn, self.stdio_user)
        if p is None:
            raise Refused(f'the account {self.stdio_user} does not exist or is disabled')
        return p

    def call(self, name: str, args: dict | None = None, principal: Principal | None = None) -> dict:
        args = dict(args or {})
        t = TOOLS.get(name)
        if t is None or t.group in self.disabled:
            raise Refused(f'there is no tool {name} on this server' + (f' (the {t.group} group is switched off)' if t else ''))
        conn = self.db.connect()
        try:
            p = principal or self.principal(conn)
            method, path = t.route(args)
            if not permissions.allows(p.permissions, method, path):
                need = permissions.required(method, path)
                self.audit(conn, p.actor, 'mcp.tool', 'denied', None, {'tool': name, 'needs': need})
                raise Refused(f'your account ({p.role}) may not do this: {name} needs {need}')
            started = time.time()
            try:
                answer = t.fn(Ctx(self.db, conn, p, self), **args)
            except Refused:
                raise
            except TypeError as exc:          # arguments the tool does not take
                raise Refused(f'{name}: {exc}') from None
            except (LookupError, ValueError) as exc:
                raise Refused(scrub(str(exc))) from None
            if os.environ.get('STORAGEFORGE_ACCESS_LOG', 'changes') == 'all' or not t.read_only:
                errlog.say(f'mcp {p.actor} {name} {int((time.time() - started) * 1000)}ms')
            return _bounded(redact(answer))
        finally:
            conn.close()


def load_toolset(db: Database, disabled=(), stdio_user: str | None = None) -> Toolset:
    from .server import audit_key_of
    return Toolset(db, frozenset(disabled), stdio_user, audit_key_of(db))


# ── MCP SDK glue: everything above works without it ─────────────────

def _sdk():
    try:
        from mcp.server.mcpserver import MCPServer        # mcp 2.x
        return MCPServer, 2
    except ImportError:
        pass
    try:
        from mcp.server.fastmcp import FastMCP            # mcp 1.x
        return FastMCP, 1
    except ImportError:
        raise SystemExit("storageforge-mcp needs the MCP SDK: pip install 'storageforge-indexer[mcp]'") from None


def _tool_error():
    """The SDK's ToolError, whose message reaches the client (any other exception becomes a bare "Error executing tool")."""
    try:
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError:
        from mcp.server.fastmcp.exceptions import ToolError
    return ToolError


def _wrapper(ts: Toolset, t: Tool):
    """An async function with the tool's own parameters (less ctx), which the SDK reads its input schema from. The account is read here,
    in the request's own context, before the call goes to a worker thread."""
    import anyio
    sig = inspect.signature(t.fn)
    params = [p for p in sig.parameters.values() if p.name != 'ctx']
    tool_error = _tool_error()

    async def run(**kwargs):
        principal = PRINCIPAL.get() if ts.stdio_user is None else None
        try:
            if ts.stdio_user is None and principal is None:
                raise Refused('this request carries no signed-in account')
            return await anyio.to_thread.run_sync(functools.partial(ts.call, t.name, kwargs, principal))
        except Refused as exc:
            raise tool_error(str(exc)) from None
        except Exception:             # noqa: BLE001  the trace stays in the server's log; the client hears no internals
            errlog.trace()
            raise tool_error(f'{t.name} failed inside StorageForge: see the server log') from None

    run.__name__, run.__doc__ = t.name, t.description
    run.__signature__ = sig.replace(parameters=params, return_annotation=dict)
    run.__annotations__ = {k: v for k, v in t.fn.__annotations__.items() if k != 'ctx'} | {'return': dict}
    run.__module__ = t.fn.__module__
    return run


INSTRUCTIONS = ("StorageForge maps and plans the storage of a fleet of Linux machines. These tools read its index (hosts, disks, mounts, shares, "
                "containers, topology, capacity, jobs, alerts, files), ask for a scan, and check plans and write their report-only scripts. "
                "Nothing here changes a host: deploys and applies are done in the StorageForge web UI by a person. Start with sf_whoami and sf_list_hosts.")


def build_server(ts: Toolset):
    """The MCP server object of the installed SDK with every enabled tool and the two catalog resources."""
    from mcp.types import ToolAnnotations
    cls, major = _sdk()
    kwargs = {'instructions': INSTRUCTIONS, 'log_level': 'WARNING'}
    if major == 1:
        kwargs |= {'stateless_http': True, 'json_response': True}
    srv = cls('storageforge', **kwargs)
    for t in TOOLS.values():
        if t.group in ts.disabled:
            continue
        srv.add_tool(_wrapper(ts, t), name=t.name, title=t.title, description=t.description,
                     annotations=ToolAnnotations(title=t.title, readOnlyHint=t.read_only, destructiveHint=False, idempotentHint=t.read_only,
                                                 openWorldHint=t.open_world))

    @srv.resource('storageforge://permissions', name='permissions', mime_type='application/json',
                  description='The permission catalog and the built-in roles: what each tool\'s permission allows')
    def _permissions() -> str:
        return json.dumps(permission_catalog(), indent=1)

    @srv.resource('storageforge://tools', name='tools', mime_type='application/json',
                  description='Every tool of this server, its group, whether it is on, and the permission it needs')
    def _tools() -> str:
        return json.dumps(tool_catalog(set(GROUPS) - ts.disabled), indent=1)
    return srv


class BearerAuth:
    """ASGI middleware in front of the streamable HTTP app: a request without a valid bearer token gets 401 and never reaches MCP. The
    account it names is set for this request alone (PRINCIPAL). Failed tokens are counted per client: past AUTH_FAILURES_PER_MINUTE a
    client gets 429, and the audit log gets one row per client every five minutes, not one per request."""

    def __init__(self, app, ts: Toolset):
        self.app, self.ts = app, ts
        self.failures: dict[str, list[float]] = {}
        self.audited: dict[str, float] = {}
        self.lock = threading.Lock()

    def _verify(self, token: str) -> Principal | None:
        conn = self.ts.db.connect()
        try:
            return principal_for_token(conn, token)
        finally:
            conn.close()

    def _failed(self, client: str) -> bool:
        """Counts a failure; True when the client is over the limit."""
        now = time.time()
        with self.lock:
            recent = [t for t in self.failures.get(client, []) if now - t < 60] + [now]
            self.failures[client] = recent[-(AUTH_FAILURES_PER_MINUTE + 1):]
            audit = now - self.audited.get(client, 0) > 300
            if audit:
                self.audited[client] = now
        if audit:
            conn = self.ts.db.connect()
            try:
                self.ts.audit(conn, f'mcp:{client}', 'mcp.auth', 'denied', None, {'failures_last_minute': len(recent)})
            except Exception:                     # noqa: BLE001
                errlog.trace()
            finally:
                conn.close()
        return len(recent) > AUTH_FAILURES_PER_MINUTE

    def _limited(self, client: str) -> bool:
        now = time.time()
        with self.lock:
            return len([t for t in self.failures.get(client, []) if now - t < 60]) > AUTH_FAILURES_PER_MINUTE

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            return await self.app(scope, receive, send)
        if scope['type'] != 'http':
            return
        import anyio
        client = (scope.get('client') or ('?',))[0]
        if self._limited(client):
            return await _answer(send, 429, 'too many failed tokens: wait a minute', {'retry-after': '60'})
        auth = dict(scope.get('headers') or []).get(b'authorization', b'').decode('latin-1')
        token = auth[7:].strip() if auth[:7].lower() == 'bearer ' else ''
        principal = await anyio.to_thread.run_sync(self._verify, token) if token else None
        if principal is None:
            over = await anyio.to_thread.run_sync(self._failed, client) if token else False
            if over:
                return await _answer(send, 429, 'too many failed tokens: wait a minute', {'retry-after': '60'})
            return await _answer(send, 401, 'a bearer token is required: storageforge-mcp token --user NAME',
                                 {'www-authenticate': 'Bearer realm="storageforge-mcp"'})
        mark = PRINCIPAL.set(principal)
        try:
            await self.app(scope, receive, send)
        finally:
            PRINCIPAL.reset(mark)


async def _answer(send, status: int, error: str, headers: dict):
    body = json.dumps({'error': error}).encode()
    await send({'type': 'http.response.start', 'status': status,
                'headers': [(b'content-type', b'application/json'), (b'content-length', str(len(body)).encode()),
                            *((k.encode(), v.encode()) for k, v in headers.items())]})
    await send({'type': 'http.response.body', 'body': body})


def loopback(host: str) -> bool:
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host.strip('[]')).is_loopback
    except ValueError:
        return False


def listen_address(text: str) -> tuple[str, int]:
    m = re.fullmatch(r'\[?([^\]]*?)\]?:(\d{1,5})', text.strip())
    if not m or not m[1] or not 0 < int(m[2]) < 65536:
        raise ValueError(f'listen on HOST:PORT, such as {DEFAULT_LISTEN}, not {text!r}')
    return m[1], int(m[2])


def http_app(ts: Toolset, host: str, port: int, allowed_hosts=()):
    """The streamable HTTP app, stateless and answering in JSON, behind BearerAuth. allowed_hosts: Host headers taken besides loopback's
    (DNS rebinding protection is on: a page in a browser cannot reach this through a name it controls)."""
    from mcp.server.transport_security import TransportSecuritySettings
    srv = build_server(ts)
    hosts = ['127.0.0.1:*', 'localhost:*', '[::1]:*', *allowed_hosts]
    if not loopback(host) and host not in ('0.0.0.0', '::'):
        hosts.append(f'{host}:*')
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                         allowed_origins=[f'http://{h}' for h in hosts] + [f'https://{h}' for h in hosts])
    if _sdk()[1] == 2:
        app = srv.streamable_http_app(stateless_http=True, json_response=True, transport_security=security, host=host)
    else:
        srv.settings.transport_security = security
        app = srv.streamable_http_app()
    return BearerAuth(app, ts)


# ── command line ────────────────────────────────────────────────────

def _read_password(prompt: str = 'Password: ') -> str:
    if sys.stdin.isatty():
        import getpass
        return getpass.getpass(prompt)
    return sys.stdin.readline().rstrip('\n')


def cmd_token(args, db: Database) -> int:
    conn = db.connect()
    try:
        if args.revoke:
            token = _read_password('Token: ').strip()
            ok = users.revoke_bearer(conn, token)
            print('the token is revoked' if ok else 'no session has that token: it was revoked, expired or never was', file=sys.stderr)
            return 0 if ok else 1
        if not args.user:
            raise SystemExit('name the account: --user NAME (or STORAGEFORGE_MCP_USER)')
        # the server's shell is trusted as the CLI is (stdio acts as any account from it too); the sign-in service guards the web UI only
        user = principal_user(conn, args.user)
        ts = load_toolset(db)
        ts.audit(conn, f'mcp:{args.user}', 'mcp.token', 'ok' if user else 'denied', None, {'username': args.user, 'minutes': args.minutes})
        if user is None:
            print(f'no enabled account {args.user!r}', file=sys.stderr)
            return 1
        try:
            token = users.issue_bearer(conn, user, args.minutes)
        except users.UserError as e:
            raise SystemExit(str(e)) from None
        print(token)
        print(f'a bearer token for {user.username} ({user.role}): it ends {args.minutes} minutes from now, when the account is disabled or '
              'its role changes, or with `storageforge-mcp token --revoke`. Keep it like a password.', file=sys.stderr)
        return 0
    finally:
        conn.close()


def cmd_tools(args, db: Database | None) -> int:
    rows = tool_catalog(set(GROUPS) - set(args.disable))
    if args.json:
        print(json.dumps(rows, indent=1))
        return 0
    for r in rows:
        print(f"{r['name']:<20} {r['group']:<6} {'on ' if r['enabled'] else 'off'} {r['permission'] or '-':<16} {r['title']}")
    return 0


def cmd_stdio(args, db: Database) -> int:
    if not args.user:
        raise SystemExit('name the account the tools act as: --user NAME (or STORAGEFORGE_MCP_USER)')
    conn = db.connect()
    try:
        if principal_for_user(conn, args.user) is None:
            raise SystemExit(f'no enabled account {args.user!r}: storageforge-index user add {args.user}')
    finally:
        conn.close()
    srv = build_server(load_toolset(db, args.disable, stdio_user=args.user))
    srv.run('stdio')
    return 0


def cmd_http(args, db: Database) -> int:
    host, port = listen_address(args.listen)
    if not loopback(host) and not args.allow_remote:
        raise SystemExit(f'{host} is not a loopback address. The endpoint is plain HTTP with bearer tokens: put it behind the TLS proxy, '
                         'or inside the controller container, and say so with --allow-remote (STORAGEFORGE_MCP_ALLOW_REMOTE=1)')
    import uvicorn
    ts = load_toolset(db, args.disable)
    app = http_app(ts, host, port, args.allowed_host)
    print(f'storageforge-mcp: streamable HTTP on http://{args.listen}/mcp, bearer tokens only, tools: {", ".join(ts.enabled)}', file=sys.stderr)
    uvicorn.run(app, host=host, port=port, log_level='warning', server_header=False, proxy_headers=False)
    return 0


def _env_list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, '').split(',') if x.strip()]


def build_parser() -> argparse.ArgumentParser:
    from .cli import DEFAULT_DB
    p = argparse.ArgumentParser(prog='storageforge-mcp', description='StorageForge as an MCP server (docs/mcp.md)')
    p.add_argument('--version', action='version', version=__version__)
    p.add_argument('--db', default=DEFAULT_DB, help='SQLite path or postgresql:// URL (env STORAGEFORGE_DB)')
    sub = p.add_subparsers(dest='cmd', required=True)

    def groups(sp):
        sp.add_argument('--disable', action='append', choices=GROUPS, default=_env_list('STORAGEFORGE_MCP_DISABLE'),
                        help='switch a tool group off (repeat; env STORAGEFORGE_MCP_DISABLE=scan,plans)')
    s = sub.add_parser('stdio', help='serve one client over stdin and stdout, as one account')
    s.add_argument('--user', default=os.environ.get('STORAGEFORGE_MCP_USER'), help='the account the tools act as (env STORAGEFORGE_MCP_USER)')
    groups(s)
    h = sub.add_parser('http', help='serve streamable HTTP at /mcp; every request needs a bearer token')
    h.add_argument('--listen', default=os.environ.get('STORAGEFORGE_MCP_LISTEN') or DEFAULT_LISTEN, help=f'HOST:PORT (default {DEFAULT_LISTEN})')
    h.add_argument('--allow-remote', action='store_true', default=os.environ.get('STORAGEFORGE_MCP_ALLOW_REMOTE') == '1',
                   help='listen on an address that is not loopback (inside the container, or behind the TLS proxy)')
    h.add_argument('--allowed-host', action='append', default=_env_list('STORAGEFORGE_MCP_ALLOWED_HOSTS'),
                   help='a Host header to accept besides loopback, such as sf.lan:443 behind the proxy (repeat)')
    groups(h)
    t = sub.add_parser('token', help="a bearer token for one account, made on the server's shell")
    t.add_argument('--user', default=os.environ.get('STORAGEFORGE_MCP_USER'))
    t.add_argument('--minutes', type=int, default=users.SESSION_MINUTES,
                   help=f'how long it lasts: {users.SESSION_MINUTES} to {users.MAX_SESSION_MINUTES} (default {users.SESSION_MINUTES})')
    t.add_argument('--revoke', action='store_true', help='end the token read from stdin instead')
    ls = sub.add_parser('tools', help='every tool, its group, whether it is on and the permission it needs')
    ls.add_argument('--json', action='store_true')
    groups(ls)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == 'tools':
        return cmd_tools(args, None)
    db = Database(args.db)
    conn = db.connect()
    try:
        db.migrate(conn)
    finally:
        conn.close()
    return {'stdio': cmd_stdio, 'http': cmd_http, 'token': cmd_token}[args.cmd](args, db)


if __name__ == '__main__':
    sys.exit(main())
