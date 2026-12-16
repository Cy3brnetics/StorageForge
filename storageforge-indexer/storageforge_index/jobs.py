"""Jobs: the steps of a Moves plan, deployed to their hosts and run by systemd timers through storageforge-job.

A job runs on its destination host and pulls from its source. Deploying plan N writes, per host:
  runner  /etc/storageforge/jobs/pN-<step>.conf, .key (the job's SSH key for the source), .token (for reports),
          sf-job-pN-<step>.service/.timer (+ -<level> for rsnapshot rotations, + -verify for checksum verifies)
  source  /etc/storageforge/serve/pN-<step>.conf (allowed root, pre/post commands, snapshot) and a forced-command
          line for the job's key in storageforge-deploy's authorized_keys
A backup job (restic, Borg or Kopia, design 2026-11-27-backup-tools-design) runs on the host that holds its folder, and that host is
both its runner and its source. Its repository key comes from the vault: an apply releases it for that host and the step kind backup,
streams it on the signed runner's stdin (secretstore.stream), and the script copies it into /etc/storageforge/jobs/pN-<step>.repokey,
root only, so its timer runs with StorageForge gone. The plan, the conf, the script and the jobs row hold the secret's name only.
A backup job into a repository on another StorageForge host (BK-08) reaches it with its own key (.key), the repository host's key as
StorageForge pinned it (.hostkey) and the step's routes. The repository host gets /etc/storageforge/serve/pN-<step>.conf, which names the
one server the key's forced command starts there (rclone serve restic or sftp, or borg serve), and the key's line in authorized_keys; its
sshd_config is never touched. With append-only, that key cannot delete, and the repository host runs the retention as a second job,
pN-<step>-retain, with the repository key in its own root-only file.
Each deploy only touches its own plan's jobs (the pN- prefix), and removes the ones the plan no longer has.
Keys and tokens are made fresh on every apply and travel only inside the signed request; StorageForge keeps the
public key and the token's SHA-256.

Runs report back (POST /api/jobs/report with the job token) and leave a line in /var/lib/storageforge/jobs/<id>/
runs.jsonl, which scans read as a fallback.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import secrets
import shlex
import threading
import time
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import site
from . import backadopt, backtakeover, backupjobs, backuptools, deploy, errlog, moves, pqpolicy, secretstore, snapjobs
from .confirm import jsonl_dicts
from .db import Conn
from .jobscript import JOB_SCRIPT
from .remote import known_host_entries
from .runner import known_hosts_path
from .scriptkit import HELPERS, PACKAGES, SPACE_KIT, codec_tool, longest_gap, need_line, one_line
from .when import now_text

SCHEDULED = ('mirror', 'rsnapshot', 'git', 'backup')
REPORT_CA = '/etc/storageforge/report-ca.pem'       # the self-signed certificate an https report URL is checked against
LEVELS = ('hourly', 'daily', 'weekly', 'monthly')
LEVEL_CAL = {'hourly': 'hourly', 'daily': '*-*-* 02:30:00', 'weekly': 'Sun *-*-* 02:00:00', 'monthly': '*-*-01 01:30:00'}
VERIFY_CAL = {'weekly': 'Sat *-*-* 04:00:00', 'monthly': '*-*-15 04:00:00'}
DEDUPE_CAL = {'weekly': 'Sun *-*-* 05:00:00', 'monthly': '*-*-20 05:00:00'}
# the retention job of an append-only repository: after the backups of a night (a named schedule's run is at midnight), at most daily
RETAIN_CAL = {'hourly': '*-*-* 05:30:00', 'daily': '*-*-* 05:30:00', 'weekly': 'Mon *-*-* 05:30:00', 'monthly': '*-*-01 05:30:00'}
RETAIN_DEFAULT = '*-*-* 05:30:00'
DAY = 86400
UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
JOB_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')


def job_id(plan_id: int, step_id: str) -> str:
    return f'p{int(plan_id)}-{re.sub(r"[^a-z0-9-]", "", str(step_id).lower())[:40] or "s"}'


WEEKDAYS = {'mon': 0, 'tue': 1, 'wed': 2, 'thu': 3, 'fri': 4, 'sat': 5, 'sun': 6}


def _calendar_values(text: str, low: int, high: int) -> set[int]:
    """One field of a systemd calendar time: *, 5, 1,15, 1..7 or 0/6. ValueError for anything else."""
    out = set()
    for item in text.split(','):
        item = item.split('.')[0] if '.' in item and '..' not in item else item      # seconds' fractions
        base, _, step = item.partition('/')
        lo, _, hi = base.partition('..')
        start = low if lo == '*' else int(lo)
        end = high if lo == '*' or (step and not hi) else int(hi or lo)
        out.update(range(start, end + 1, int(step) if step else 1))
    return {v for v in out if low <= v <= high}


def _calendar_weekdays(word: str) -> set[int] | None:
    """Mon, Mon,Tue or Mon..Fri as weekday numbers; None when word is not one of those (a timezone, say)."""
    out: set[int] = set()
    for item in word.lower().split(','):
        a, _, b = item.partition('..')
        if a[:3] not in WEEKDAYS or (b and b[:3] not in WEEKDAYS):
            return None
        first, last = WEEKDAYS[a[:3]], WEEKDAYS[(b or a)[:3]]
        out.update(range(first, last + 1) if first <= last else [*range(first, 7), *range(0, last + 1)])
    return out


@functools.lru_cache(maxsize=512)
def period(schedule: str | None) -> int:
    """The longest wait between runs, in seconds, from a systemd OnCalendar expression (for staleness, not for scheduling).
    A time it cannot read counts as daily: systemd is what refuses a bad one."""
    s = (schedule or 'daily').strip()
    if s in ('minutely',):
        return 60
    named = {'hourly': 3600, 'daily': DAY, 'weekly': 7 * DAY, 'monthly': 31 * DAY, 'quarterly': 92 * DAY, 'yearly': 366 * DAY}
    if s in named:
        return named[s]
    parts = s.split()
    weekdays = _calendar_weekdays(parts[0]) if parts and parts[0][0].isalpha() else None
    clock = next((p for p in reversed(parts) if ':' in p), '0:0')
    date = next((p for p in parts if '-' in p and ':' not in p), '*-*-*').split('-')
    try:
        hours, mins = clock.split(':')[:2]
        months = _calendar_values(date[-2], 1, 12)
        doms = _calendar_values(date[-1], 1, 31)
        times = [h * 60 + m for h in _calendar_values(hours, 0, 23) for m in _calendar_values(mins, 0, 59)]
    except (ValueError, IndexError):
        return DAY
    gap = longest_gap(lambda d: d.month in months and d.day in doms and (weekdays is None or d.weekday() in weekdays), times)
    return gap or DAY


# ── plan steps → job specs ──────────────────────────────────────────
def specs(conn: Conn, plan: dict, chk: dict | None = None) -> list[dict]:
    """Every step of a saved plan as a job, with the hosts and paths resolved from the index. chk: the plan's check, when the caller
    has just made it (moves.check, for other_job_items), so the index is not compared twice; made here when its steps are not these."""
    norm = moves.normalize(plan)
    if chk is None or [c.get('id') for c in chk.get('steps') or []] != [s['id'] for s in norm['steps']]:
        chk = moves.check(conn, norm, others=False)
    hs = moves.hosts(conn)
    paused = {r[0] for r in conn.all('SELECT job_id FROM jobs WHERE paused = 1')}
    out = []
    for s, c in zip(norm['steps'], chk['steps']):
        sh, dh = moves.find_host(hs, s['src']['host']), moves.find_host(hs, s['dst']['host'])
        if not sh or not dh:
            raise ValueError(f'step {s["id"]}: {s["src"]["host"] if not sh else s["dst"]["host"]} has not been scanned')
        indexed = c.get('src') or {}
        source_bytes = indexed.get('bytes') if indexed.get('entries') else None
        if s['method'] == 'backup':
            bk = _backup_spec(plan, s, c, sh, paused, hs, conn)
            if s['options'].get('takeover'):      # the backup it takes over, as the person took it over into this plan (BK-13)
                try:
                    bk['took_over'] = backtakeover.record(conn, plan['id'], s['id'], sh['name'], s['options']['takeover'])
                except ValueError as exc:
                    raise ValueError(f'step {s["id"]}: {exc}') from None
            bk['source_bytes'] = source_bytes
            out.append(bk)
            if bk['backup']['append_only'] and not backuptools.keeps_all(bk['backup']):
                out.append(_retain_spec(plan, s, c, bk, paused))
            continue
        o = s['options']
        comp_on = (o.get('compress_on') or 'source') if s['method'] == 'archive' else ''
        wh = None
        if s['method'] == 'archive' and comp_on == 'worker':
            wh = moves.find_host(hs, o.get('compress_host') or '')
            if not wh:
                raise ValueError(f'step {s["id"]}: {o.get("compress_host")} has not been scanned')
        remote_worker = wh if (wh and wh['name'] != dh['name']) else None
        keep = [f'{lv}={o["keep"][lv]}' for lv in LEVELS if o['keep'].get(lv)]
        jid = job_id(plan['id'], s['id'])
        dst_resolved = moves.archive_path(s['src']['path'], s['dst']['path'], o.get('archive_codec') or 'zstd-ultra') if s['method'] == 'archive' else s['dst']['path']
        out.append({
            'id': jid, 'plan_id': plan['id'], 'step': s['id'], 'method': s['method'],
            'name': f'{s["method"]} {sh["name"]}:{s["src"]["path"]} -> {dh["name"]}:{dst_resolved}' + (f' (via {remote_worker["name"]})' if remote_worker else ''),
            'runner': dh['name'], 'source': sh['name'], 'local': sh['name'] == dh['name'],
            'src_host': _peer(conn, sh, o, s['id']), 'src_port': sh['ssh_port'] or 22,
            'src': s['src']['path'], 'dst': dst_resolved, 'source_bytes': source_bytes,
            'dst_mount': (c.get('dst') or {}).get('planned_mount') or (c.get('dst') or {}).get('mount') or '/',
            'flags': ' '.join(f for f, on in (('checksum', o['checksum']), ('delete', o['delete']), ('onefs', o['one_fs']),
                                               ('link', o['link_back']), ('dirsonly', o.get('dirs_only')), ('keepold', o.get('keep_replaced'))) if on),
            **({'single_file': True} if s.get('single_file') else {}),
            **({'compress': o['compress']} if o.get('compress') else {}),
            **({'archive_codec': o.get('archive_codec') or 'zstd-ultra',
                'compress_on': 'destination' if (comp_on == 'worker' and not remote_worker) else comp_on} if s['method'] == 'archive' else {}),
            **({'compressor': remote_worker['name'], 'comp_host': remote_worker['ssh_host'],
                'comp_port': remote_worker['ssh_port'] or 22, 'comp_hostkey': pinned_key(remote_worker)} if remote_worker else {}),
            'excludes': s['excludes'], **({'only': s['only']} if s.get('only') else {}), 'schedule': o['schedule'] if s['method'] in SCHEDULED else None,
            'window': o['window'], 'bw_day': o['bwlimit'], 'bw_night': o['bwlimit_night'], 'night': o['night'],
            'pre': o['pre'], 'post': o['post'], 'snapshot': o['snapshot'], 'verify': o['verify'],
            'keep': ' '.join(keep), 'lowest': next((lv for lv in LEVELS if o['keep'].get(lv)), 'daily'),
            'paused': jid in paused,
            'routes': _peer_routes(conn, sh, o) if sh['name'] != dh['name'] else (o.get('routes') or []), 'dedup': bool(o.get('dedup')), 'hash': o.get('hash') or 'sha256',
            'dedup_hardlink': bool(o.get('dedup_hardlink')), 'dedup_min_kb': o.get('dedup_min_kb') or 1024,
            'transport': o.get('transport') or 'rsync', 'preflight': bool(o.get('preflight')),
            'reserve_gb': o.get('reserve_gb', 1), 'extent_dedup': o.get('extent_dedup'),
            'hostkey': pinned_key(sh) if sh['name'] != dh['name'] else '',
        })
    for x in out:          # the key exchange each destination may use, decided now: the conf carries it to storageforge-job (SRC_KEX...)
        decide_kex(conn, x)
    retains = [x['id'] for x in out if x.get('retain_of')]
    for x in out:
        if not x.get('retain_of') and x['id'] in retains:
            raise ValueError(f'step {x["step"]}: its job would be {x["id"]}, the retention job of another backup step: give the step another id')
    return out


# A job's conf names each host its ssh reaches with the mode decided for it and when a prefer ends: (conf line, spec field, spec host field)
KEX_FIELDS = (('SRC_KEX', 'src_kex', 'source'), ('COMP_KEX', 'comp_kex', 'compressor'), ('REPO_KEX', 'repo_kex', 'repo_server'))


def decide_kex(conn: Conn, x: dict) -> dict:
    """The key exchange of each host a job's ssh reaches, decided now (pqpolicy.host_decision): src_kex, comp_kex and repo_kex, each with
    its _until (when a prefer ends; None when it does not). A host the job does not reach is strict. kex_conf marks a spec whose conf
    carries them all, so a job deployed before is told apart (stale_confs)."""
    for _, f, who in KEX_FIELDS:
        host = x.get(who)
        d = pqpolicy.host_decision(conn, subject_type='host', subject=host) if host and not (f == 'src_kex' and x.get('local')) else {}
        x[f] = 'prefer' if d.get('mode') == 'prefer' else 'strict'
        x[f + '_until'] = d.get('until') if x[f] == 'prefer' else None
    if x.get('backup') is not None:
        x['backup']['repo_kex'] = x['repo_kex']
    x['kex_conf'] = 1
    return x


def kex_destinations(spec: dict) -> list[tuple[str, str, int | None]]:
    """What a job's conf allows classical key exchange to: ('host', name, until) for each host it reaches in prefer mode."""
    return [('host', spec[who], spec.get(f + '_until')) for _, f, who in KEX_FIELDS if spec.get(f) == 'prefer' and spec.get(who)]


def other_jobs(conn: Conn, host: str, exclude=(), plan_id=None, report_url: str | None = None) -> list[dict]:
    """The active jobs that run on host and are not deployed by this plan, for a plan that writes storageforge-job there: the new script
    reads every conf on the host, so each is written again from its stored spec with the key exchange decided now, and none goes strict
    or classical by surprise. Each is {'spec' (re-decided), 'conf'} or, when the stored spec cannot make a conf (a spec from an older
    version missing a field the conf needs, or one that no longer reads), {'spec', 'error'}: that job runs strict until its own plan is
    deployed again. Imported jobs are the host's own and have no conf of StorageForge's."""
    out = []
    try:
        rows = conn.all('SELECT job_id, plan_id, spec_json FROM jobs WHERE runner_host = :h AND removed_at IS NULL ORDER BY job_id', {'h': host})
    except Exception:
        return []
    for jid, pid, spec_json in rows:
        if jid in exclude or (plan_id is not None and pid == plan_id):
            continue
        try:
            spec = json.loads(spec_json or '{}')
        except ValueError:
            spec = None
        if isinstance(spec, dict) and (spec.get('imported') or spec.get('missing')):
            continue
        if not isinstance(spec, dict) or spec.get('id') != jid:
            out.append({'spec': {'id': jid, 'plan_id': pid, 'name': jid}, 'error': 'its stored spec does not read'})
            continue
        spec = decide_kex(conn, dict(spec, backup=dict(spec['backup']) if isinstance(spec.get('backup'), dict) else spec.get('backup')))
        try:
            out.append({'spec': spec, 'conf': conf_text(spec, report_url)})
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            out.append({'spec': spec, 'error': f'its stored spec lacks what a conf needs ({type(exc).__name__}: {str(exc)[:80]})'})
    return out


def _other_jobs_section(others: list[dict]) -> str:
    q = shlex.quote
    if not others:
        return ''
    parts = ['section "the other jobs here: their confs again, with the key exchange decided now"\n']
    for o in others:
        s = o['spec']
        if 'conf' in o:
            parts.append(f'info {q("job " + s["id"] + " (plan " + str(s.get("plan_id")) + "): " + str(s.get("name") or ""))}\n')
            parts.append(_heredoc(f'other_conf {q("/etc/storageforge/jobs/" + s["id"] + ".conf")}', o['conf']))
        else:
            parts.append(f'info {q("job " + s["id"] + ": " + o["error"] + ", so its conf stays as it is and it runs post-quantum only (strict) until its plan is deployed again")}\n')
    return ''.join(parts)


def _peer(conn: Conn, h: dict, o: dict, step) -> str:
    """The address a job reaches the other host at first: its storage network address for a step with peer_via sfnet (lockdown.py)
    while it is an active member, else its SSH address (the step's check says so). The host key it checks is the one pinned for the
    host either way."""
    return moves.peer_address(conn, h, o) or h['ssh_host']


def _peer_routes(conn: Conn | None, h: dict | None, o: dict) -> list[dict]:
    """The routes a job tries in turn (storageforge-job's resolve_route). peer_via sfnet with h an active member: its storage network
    address first, then its own, so a job still runs while the storage network is down; the lockdown's observe cuts nothing, and a
    later enforce (require_sfnet) takes the second away. Then the step's own routes."""
    routes = list(o.get('routes') or [])
    a = moves.peer_address(conn, h, o) if conn is not None and h else None
    if not a:
        return routes
    first = [{'via': 'sfnet', 'address': a, 'iface': None}]
    if conn.scalar('SELECT max(require_sfnet) FROM hosts WHERE lower(hostname) = lower(:h)', {'h': h.get('hostname') or h.get('name') or ''}):
        return first + [r for r in routes if r.get('address') not in (a, h['ssh_host'])]      # under lockdown: its LAN address drops SSH
    first.append({'via': 'lan', 'address': h['ssh_host'], 'iface': None})
    return first + [r for r in routes if r.get('address') not in (a, h['ssh_host'])]


def _repo_addr(host: dict, conn: Conn | None = None, o: dict | None = None, step=None) -> str:
    """How a job names the repository host: its SSH address (or its storage network address with peer_via sfnet), an IPv6 one in brackets."""
    a = (_peer(conn, host, o, step) if conn is not None and o else host['ssh_host']) or ''
    return f'[{a}]' if ':' in a and not a.startswith('[') else a


def _backup_spec(plan: dict, s: dict, c: dict, h: dict, paused: set, hs: dict | None = None, conn: Conn | None = None) -> dict:
    """A backup step as a job: it runs on the host that holds the folder, which is its source too, so its pre and post commands and its
    btrfs snapshot go through the serve conf there as a local job's do. 'backup' is the adapter's job (backuptools.validate), with the
    name of the vault secret that is its repository key and, for a backend, the names of the vault secrets its credentials are, never a
    value. A backend has no folder on the host: its dst is empty and nothing waits for a mount. A repository on another host (BK-08)
    names that host (repo_server) and its address, carries its host key as StorageForge pinned it and the step's routes, and nothing on
    the runner waits for a mount either."""
    o, jid = s['options'], job_id(plan['id'], s['id'])
    rh, hostkey = None, ''
    if o['repo_kind'] == 'host':
        rh = moves.find_host(hs, s['dst']['host']) if hs is not None else None
        if not rh:
            raise ValueError(f'step {s["id"]}: {s["dst"]["host"]} has not been scanned')
        hostkey = pinned_key(rh, 'storageforge-repo')
        if not hostkey:
            raise ValueError(f'step {s["id"]}: the controller holds no pinned SSH host key of {rh["name"]}: scan it, so the job reaches that '
                             'host and no other')
    try:
        bk = backuptools.validate({
            'id': jid, 'host': h['name'], 'tool': o['tool'], 'kind': o['repo_kind'], 'src': s['src']['path'], 'repo': s['dst'].get('path'),
            'repo_host': _repo_addr(rh, conn, o, s['id']) if rh else None, 'repo_port': (rh['ssh_port'] or 22) if rh else None,
            'backend': o.get('backend'), 'where': o.get('backend_where'), 'credentials': o.get('credentials') or [], 'key_secret': o['key_secret'], 'keep': o['keep'], 'prune': o['prune'], 'check': o['check'], 'check_data': o['check_data'],
            'compression': o['compression'], 'excludes': s['excludes'], 'one_fs': o['one_fs'], 'append_only': o['append_only'],
            'key_mode': o['key_mode'], 'key_file': o.get('key_file')})
    except ValueError as exc:
        raise ValueError(f'step {s["id"]}: {exc}') from None
    dst = c.get('dst') or {}
    return {
        'id': jid, 'plan_id': plan['id'], 'step': s['id'], 'method': 'backup',
        'name': f'backup {h["name"]}:{s["src"]["path"]} -> {moves.backup_place(s)}',
        'runner': h['name'], 'source': h['name'], 'local': True, 'src_host': h['ssh_host'], 'src_port': h['ssh_port'] or 22,
        'src': s['src']['path'], 'dst': s['dst'].get('path') or '',
        'dst_mount': '/' if rh else dst.get('planned_mount') or dst.get('mount') or '/',
        'flags': 'onefs' if o['one_fs'] else '', 'excludes': s['excludes'], 'schedule': o['schedule'],
        'window': o['window'], 'bw_day': o['bwlimit'], 'bw_night': o['bwlimit_night'], 'night': o['night'],
        'pre': o['pre'], 'post': o['post'], 'snapshot': o['snapshot'], 'verify': None if o['check'] == 'none' else o['check'],
        'keep': '', 'lowest': 'daily', 'paused': jid in paused, 'routes': _peer_routes(conn, rh, o) if rh else [], 'dedup': False, 'hash': 'sha256',
        'dedup_hardlink': False, 'dedup_min_kb': 1024, 'transport': 'rsync', 'preflight': False, 'reserve_gb': 1, 'extent_dedup': None,
        'hostkey': hostkey, 'backup': bk, **({'repo_server': rh['name']} if rh else {}),
        **({'offsite': o.get('offsite', True) is not False} if o['repo_kind'] == 'backend' else {}),
    }


def _retain_spec(plan: dict, s: dict, c: dict, b: dict, paused: set) -> dict:
    """The retention of an append-only repository, as a job of the repository host (BK-08): a local job on the repository folder that
    only applies the step's retention to the snapshots of the backup job it serves (its tag, archive prefix and host name), with the
    repository key in its own root-only file, delivered for that host and the step kind backup, whatever the backup job's key mode: the
    design keeps it there so the retention runs on its own timer (mode file only). Its timer comes after a night's backups;
    it has no pre or post commands, snapshot or check of its own (the backup job checks the repository)."""
    bk, rid = b['backup'], f'{b["id"]}-retain'
    rj = backuptools.validate({**bk, 'id': rid, 'of': b['id'], 'kind': 'local', 'repo_host': None, 'repo_port': None, 'append_only': False,
                               'key_mode': 'file'})
    dst = c.get('dst') or {}
    rh = b['repo_server']
    return {
        **b, 'id': rid, 'name': f'retention of {b["name"]} (append-only: {b["runner"]} cannot delete)', 'runner': rh, 'source': rh,
        'local': True, 'src_host': '', 'src_port': 22, 'dst': bk['repo'], 'dst_mount': dst.get('planned_mount') or dst.get('mount') or '/',
        'flags': '', 'excludes': [], 'schedule': RETAIN_CAL.get(s['options']['schedule'], RETAIN_DEFAULT), 'window': '', 'bw_day': None,
        'bw_night': None, 'night': '', 'pre': [], 'post': [], 'snapshot': False, 'verify': None, 'paused': rid in paused, 'routes': [],
        'hostkey': '', 'backup': rj, 'retain_of': b['id'], 'repo_server': None,
    }


def pinned_key(host: dict, alias: str = 'storageforge-source') -> str:
    """The source's key as StorageForge pinned it, for a job that reaches it at addresses it never scanned. Empty when
    it has none yet (the job then trusts its first connection, as jobs without routes do). alias: the name the job's ssh
    checks it under (a backup job's repository host is storageforge-repo)."""
    return ''.join(f'{alias} {kind} {b64}\n' for kind, b64 in known_host_entries(host['ssh_host'], host['ssh_port'], str(known_hosts_path())))


def report_ca(report_url: str | None) -> str | None:
    """For an https report URL: what hosts then trust for reports and nothing else. The web authority once the signer serves a
    certificate it signed (tlssigner.py: it outlives every reissue), else the certificate StorageForge is served with
    (STORAGEFORGE_REPORT_CA_FILE). None when there is neither: hosts use their system CAs."""
    if not (report_url or '').startswith('https://'):
        return None
    req = os.environ.get('STORAGEFORGE_TLSREQ_DIR')
    if req:
        from . import tlssigner
        if tlssigner.read_state(req).get('mode') == 'authority':
            try:
                pem = open(os.path.join(req, 'public', 'ca.crt')).read().strip()
            except OSError:
                pem = ''
            if pem.startswith('-----BEGIN CERTIFICATE-----'):
                return pem + '\n'
    path = os.environ.get('STORAGEFORGE_REPORT_CA_FILE')
    if not path:
        return None
    try:
        pem = open(path).read().strip()
    except OSError:
        return None
    return pem + '\n' if pem.startswith('-----BEGIN CERTIFICATE-----') else None


def _unit_escape(s: str) -> str:
    return s.replace('%', '%%').replace('\n', ' ')


def conf_text(spec: dict, report_url: str | None) -> str:
    q = shlex.quote
    v = {'ID': spec['id'], 'NAME': spec['name'], 'METHOD': spec['method'], 'SRC_LOCAL': '1' if spec['local'] else '0',
         'SRC_HOST': spec['src_host'], 'SRC_PORT': str(spec['src_port']), 'SRC': spec['src'], 'DST': spec['dst'],
         'DST_MOUNT': spec['dst_mount'], 'FLAGS': spec['flags'], 'KEEP': spec['keep'], 'LOWEST': spec['lowest'],
         'WINDOW': spec['window'] or '', 'BW_DAY': str(spec['bw_day'] or ''), 'BW_NIGHT': str(spec['bw_night'] or ''),
         'NIGHT': spec['night'] or '', 'SNAP': '1' if spec['snapshot'] else '0',
         'HOOKS': '1' if spec['pre'] or spec['post'] else '0', 'REPORT_URL': (report_url or '').rstrip('/'),
         'DEDUP': '1' if spec.get('dedup') else '0', 'DEDUP_HARDLINK': '1' if spec.get('dedup_hardlink') else '0',
         'DEDUP_MIN': str((spec.get('dedup_min_kb') or 1024) * 1024), 'HASH': spec.get('hash') or 'sha256',
         'TRANSPORT': spec.get('transport') or 'rsync', 'PREFLIGHT': '1' if spec.get('preflight') else '0',
         'INDEXED_BYTES': str(spec.get('source_bytes') or 0), 'RESERVE_GB': str(spec.get('reserve_gb', 1))}
    # the key exchange each destination may use (pqpolicy), strict ones too, and when a prefer ends (storageforge-job checks it on the
    # host's clock): a conf with none of these lines is from before the policy, which storageforge-job runs strict and says so
    for k, f, _ in KEX_FIELDS:
        v[k] = 'prefer' if spec.get(f) == 'prefer' else 'strict'
        v[k + '_UNTIL'] = str(int(spec[f + '_until'])) if v[k] == 'prefer' and spec.get(f + '_until') is not None else ''
    routes = [f'{r["via"]}|{r["address"]}|{r["iface"] or ""}' for r in spec.get('routes') or []] if not spec['local'] or spec.get('repo_server') else []
    return ('# StorageForge job: written by deploys, replaced by the next one\n'
            + ''.join(f'{k}={q(val)}\n' for k, val in v.items())
            + ('SINGLE_FILE=1\n' if spec.get('single_file') else '')
            + (f'COMPRESS={q(spec["compress"])}\n' if spec.get('compress') else '')
            + (f'ARCHIVE_CODEC={q(spec["archive_codec"])}\n' if spec.get('archive_codec') else '')
            + (f'COMPRESS_ON={q(spec["compress_on"])}\n' if spec.get('compress_on') else '')
            + (f'COMP_HOST={q(spec["comp_host"])}\nCOMP_PORT={q(str(spec["comp_port"]))}\n' if spec.get('compressor') else '')
            + (backuptools.conf_lines(spec['backup']) if spec.get('backup') else '')
            + 'EXCLUDES=(' + ' '.join(q(x) for x in spec['excludes']) + ')\n'
            + ('ONLY=(' + ' '.join(q(x) for x in moves.only_filters(spec['only'])) + ')\n' if spec.get('only') else '')
            + 'ROUTES=(' + ' '.join(q(x) for x in routes) + ')\n')


def serve_text(spec: dict) -> str:
    q = shlex.quote
    pattern = ''
    if spec.get('single_file'):
        pattern = moves.only_filters([spec['src'].rsplit('/', 1)[1]])[0].removeprefix('--include=')
    return ('# StorageForge: what job ' + spec['id'] + ' may read and run here (its key\'s forced command)\n'
            f'FILE_PATTERN={q(pattern)}\n'
            f'ROOT={q(spec["src"])}\nSNAP={1 if spec["snapshot"] else 0}\n'
            f'DEDUP={1 if spec.get("dedup") else 0}\nHASH={q(spec.get("hash") or "sha256")}\n'
            f'STREAM={q("" if (spec.get("transport") or "rsync") == "rsync" else spec["transport"])}\n'
            + (f'ARCHIVE_CODEC={q(spec["archive_codec"])}\nARCHIVE_ONEFS={1 if "onefs" in (spec.get("flags") or "").split() else 0}\nARCHIVE_EXCLUDES=({" ".join(q(x) for x in spec["excludes"])})\n'
               if spec.get('archive_codec') else '')
            + f'PRE=({" ".join(q(c) for c in spec["pre"])})\nPOST=({" ".join(q(c) for c in spec["post"])})\n')


def repo_serve_text(spec: dict) -> str:
    """The repository host's serve conf of a backup job (BK-08): the one server its key's forced command starts there, and in which folder.
    Written line by line and read that way (storageforge-job's repo_load), never run, so a value is written as it is."""
    bk = spec['backup']
    if '\n' in bk['repo'] or '\r' in bk['repo']:
        raise ValueError('a repository folder is one line')
    return (f'# StorageForge: what job {spec["id"]} may do here (its key\'s forced command), read line by line\n'
            f'REPO_TOOL={bk["tool"]}\nREPO_ROOT={bk["repo"]}\nAPPEND_ONLY={1 if bk["append_only"] else 0}\n')


def compress_serve_text(spec: dict) -> str:
    q = shlex.quote
    return (f'# StorageForge: remote CPU-offloaded compression agent for job {spec["id"]} (stdin -> stdout only, zero filesystem access)\n'
            f'COMPRESS_ONLY=1\n'
            f'ARCHIVE_CODEC={q(spec.get("archive_codec") or "zstd-ultra")}\n')


def run_mode(spec: dict) -> bool:
    """A backup job whose repository key is released at each run (BK-09): StorageForge starts its runs and checks (backupjobs.tick), so
    its host has no timer for them and no key file."""
    return ((spec.get('backup') or {}).get('key_mode') or 'file') == 'run'


def units(spec: dict) -> tuple[dict, list[str]]:
    """{unit file name: content}, and the timers to enable. A job whose key is released at each run has its services, which say on the
    host what it is and refuse to run without the key, and no timer."""
    jid, desc = spec['id'], _unit_escape(spec['name'])
    mounts = f'RequiresMountsFor={_unit_escape(spec["dst_mount"])}\n' if spec['dst_mount'] != '/' else ''

    def service(suffix, what, cmd):
        return (f'[Unit]\nDescription=StorageForge job {jid}{suffix}: {what}\nAfter=network-online.target\n'
                f'Wants=network-online.target\n{mounts}\n[Service]\nType=oneshot\nNice=10\nIOSchedulingClass=idle\n'
                f'ExecStart={deploy.JOBBIN} {cmd}\n')

    def timer(suffix, cal):
        return (f'[Unit]\nDescription=StorageForge job {jid}{suffix} timer\n\n[Timer]\nOnCalendar={cal}\nPersistent=true\n'
                f'RandomizedDelaySec=5min\n\n[Install]\nWantedBy=timers.target\n')

    files, timers = {}, []
    base = f'sf-job-{jid}'
    if spec['method'] == 'rsnapshot':
        low = spec['lowest']
        files[f'{base}.service'] = service('', desc, f'run {jid} {low}')
        cal = LEVEL_CAL[low] if spec['schedule'] in LEVELS else spec['schedule']
        files[f'{base}.timer'] = timer('', cal)
        timers.append(f'{base}.timer')
        for kv in spec['keep'].split():
            lv = kv.split('=')[0]
            if lv != low:
                files[f'{base}-{lv}.service'] = service(f' ({lv})', f'rotate {lv} snapshots', f'run {jid} {lv}')
                files[f'{base}-{lv}.timer'] = timer(f' ({lv})', LEVEL_CAL[lv])
                timers.append(f'{base}-{lv}.timer')
    else:
        files[f'{base}.service'] = service('', desc, f'run {jid}')
        if spec['method'] in SCHEDULED and not run_mode(spec):
            files[f'{base}.timer'] = timer('', spec['schedule'])
            timers.append(f'{base}.timer')
    if spec['method'] != 'git':
        what = f'{spec["backup"]["tool"]} check of the repository of {desc}' if spec.get('backup') else f'checksum verify of {desc}'
        files[f'{base}-verify.service'] = service(' verify', what, f'verify {jid}')
        if spec['verify'] and not run_mode(spec):
            files[f'{base}-verify.timer'] = timer(' verify', VERIFY_CAL[spec['verify']])
            timers.append(f'{base}-verify.timer')
    if spec.get('extent_dedup'):
        files[f'{base}-dedupe.service'] = service(' dedupe', f'duperemove over {_unit_escape(spec["dst"])}', f'dedupe {jid}')
        files[f'{base}-dedupe.timer'] = timer(' dedupe', DEDUPE_CAL[spec['extent_dedup']])
        timers.append(f'{base}-dedupe.timer')
    return files, timers


# ── the deploy script for one host ──────────────────────────────────
HOST_HEAD = r"""#!/usr/bin/env bash
# StorageForge jobs of plan "{name}" on {host}: generated {date}. Report by default, --apply to make it so.
set -uo pipefail
APPLY=0; [[ ${{1:-}} == --apply ]] && APPLY=1
PREFIX={prefix}
"""

HOST_FUNCS = HELPERS + r"""
ETC=/etc/storageforge UNITS=/etc/systemd/system MANAGED=/var/lib/storageforge/managed SELF_BIN=/usr/local/sbin/storageforge-job
WANT=()
want_file() { # path mode, content on stdin -> ok | would write | written
  local p=$1 mode=$2 tmp; tmp=$(mktemp); cat >"$tmp"; WANT+=("$p")
  if [[ $p == "$SELF_BIN" ]]; then JOBSUM=$(sha256sum "$tmp" | cut -d" " -f1); fi     # what this run brings: JOBBIN_RECORDS
  if [[ -f $p ]] && cmp -s "$tmp" "$p"; then ok "$p"; rm -f "$tmp"; return 0; fi
  if ((APPLY)); then install -D -o root -g root -m "$mode" "$tmp" "$p" && durable "$p" && doing "wrote $p" || conflict "could not write $p"
  else
    missing "$( [[ -e $p ]] && echo 'would update' || echo 'would write') $p"
    if [[ -e $p && $p != "$SELF_BIN" ]] && command -v diff >/dev/null; then diff -u "$p" "$tmp" | sed -n '3,40p' | sed 's/^/            /'; fi
  fi
  rm -f "$tmp"
}
other_conf() { # path, content on stdin: the job conf of another plan, written as want_file writes it but left out of the job records
  # of this plan. The records of the plan that owns it name it as it was: once it holds what this signed run brought, they take its new
  # sum, as that is no change by hand (and it never lands in the records of this plan, which would call it removed by hand once its own
  # plan drops it). No apostrophes here: the scripts are checked for values that could end a quoted word
  local p=$1 n=${#WANT[@]} tmp sum f; tmp=$(mktemp); cat >"$tmp"
  want_file "$p" 0644 <"$tmp"; WANT=("${WANT[@]:0:n}")
  if ((APPLY)) && cmp -s "$tmp" "$p"; then
    sum=$(sha256sum "$p" | cut -d" " -f1)
    for f in "$MANAGED"/jobs-*.sha256; do [[ -e $f ]] && sed -i "s|^[0-9a-f]\{64\}  $p\$|$sum  $p|" "$f"; done
  fi
  rm -f "$tmp"; return 0
}
secret_file() { # path, content on stdin (apply only)
  local p=$1 tmp; tmp=$(mktemp); cat >"$tmp"; WANT+=("$p")
  install -D -o root -g root -m 0600 "$tmp" "$p" && durable "$p" && doing "wrote $p (secret)"; rm -f "$tmp"
}
need() { command -v "$1" >/dev/null 2>&1 && ok "$1: $(command -v "$1")" || conflict "$1 is not installed ($2)"; }
""" + PACKAGES

# Only in the script of a plan with a backup job: the secrets an apply brings on stdin (secretstore.BASH, carried whole), and the copy of
# a repository key from there into the job's own root-only file, so its timer finds it with StorageForge gone. The value is never printed.
# A backend's credentials go the same way into the job's env file (NAME=value lines) or its GCS or rclone file (bk_creds_in, bk_cred_file).
# Once every backup job of the host has its key and credentials, bk_keys_drop removes the copies sf_secrets_in left, so one copy stays on
# the host (the owner's BK-05 checkpoint); a key or credential some job of this host could not write stays there for the next apply.
BACKUP_FUNCS = r"""
BK_KEYS_IN=() BK_KEYS_KEEP=()
bk_key_in() { # secret job-key-file: the repository key, from where sf_secrets_in put it, into the job's own file, root only, when it differs
  local d=/run/storageforge/secrets src tmp=; ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}
  src=$d/$1; WANT+=("$2")
  if [[ -r $src ]]; then
    if [[ -f $2 ]] && cmp -s -- "$src" "$2"; then ok "$2 holds the repository key $1 (root only)"; BK_KEYS_IN+=("$src"); return 0; fi
    if tmp=$(mktemp "$2.XXXXXX") && chmod 0600 "$tmp" && cat -- "$src" >"$tmp" && mv -f -- "$tmp" "$2"; then
      durable "$2"; doing "wrote $2 (the repository key $1, root only)"; BK_KEYS_IN+=("$src")
    else rm -f -- "$tmp"; conflict "could not write $2"; BK_KEYS_KEEP+=("$src"); return 1; fi
  elif [[ -s $2 ]]; then info "the repository key $1 did not come this time: $2 stays as it was"
  else conflict "the repository key $1 is not on this host: apply this plan from StorageForge, which brings it from the vault on the runner stdin"; return 1; fi
}
bk_key_file() { # path: a backup taken over keeps its repository key in the host's own password file, where it was. It is never read
  # here, nor printed: only that it is a file of root's that nobody else can read or change
  local u m
  if [[ ! -f $1 ]]; then conflict "the password file $1 is not on this host: it is the host's own file, which StorageForge never brings"; return 1; fi
  u=$(stat -c %u -- "$1") && m=$(stat -c %a -- "$1") || { conflict "cannot tell who owns $1"; return 1; }
  if [[ $u != 0 ]] || (( (8#$m) & 8#077 )); then
    conflict "the password file $1 is not root's alone (owner $u, mode $m): only root may read it, so it was not used"; return 1
  fi
  ok "$1 holds the repository key, root only (this host's own file)"
}
bk_put() { # tmp dst what: tmp (0600, from mktemp) over dst when they differ, root only; tmp never stays. Names, never a value
  if [[ -f $2 ]] && cmp -s -- "$1" "$2"; then rm -f -- "$1"; ok "$2 holds $3 (root only)"; return 0; fi
  if chmod 0600 "$1" && mv -f -- "$1" "$2"; then durable "$2"; doing "wrote $2 ($3, root only)"; return 0; fi
  rm -f -- "$1"; conflict "could not write $2"; return 1
}
bk_creds_in() { # env-file [NAME SECRET]...: a backend's credentials, from where sf_secrets_in put them, as NAME=value lines of the job's
  # own root-only file, which storageforge-job reads line by line and never sources. Rewritten only when it differs
  local dst=$1 d=/run/storageforge/secrets tmp i gone= names=() srcs=(); ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}
  shift; WANT+=("$dst")
  while (($# >= 2)); do names+=("$1"); srcs+=("$d/$2"); [[ -r $d/$2 ]] || gone+=" $2"; shift 2; done
  if [[ -n $gone ]]; then
    if [[ -s $dst ]]; then info "the credential(s)$gone did not come this time: $dst stays as it was"; return 0; fi
    conflict "the credential(s)$gone are not on this host: apply this plan from StorageForge, which brings them from the vault on the runner stdin"; return 1
  fi
  for i in "${!srcs[@]}"; do
    if (($(grep -c '' -- "${srcs[$i]}") > 1)); then
      conflict "the credential ${names[$i]} is more than one line: an environment value is one line, so $dst was not written"
      BK_KEYS_KEEP+=("${srcs[@]}"); return 1
    fi
  done
  tmp=$(mktemp "$dst.XXXXXX") || { conflict "could not write $dst"; BK_KEYS_KEEP+=("${srcs[@]}"); return 1; }
  for i in "${!srcs[@]}"; do   # printf is a builtin and cat reads the file: the value is on no command line
    { printf '%s=' "${names[$i]}"; cat -- "${srcs[$i]}"; [[ -z $(tail -c 1 -- "${srcs[$i]}") ]] || echo; } >>"$tmp" \
      || { rm -f -- "$tmp"; conflict "could not write $dst"; BK_KEYS_KEEP+=("${srcs[@]}"); return 1; }
  done
  if bk_put "$tmp" "$dst" "the credentials ${names[*]}"; then BK_KEYS_IN+=("${srcs[@]}"); else BK_KEYS_KEEP+=("${srcs[@]}"); return 1; fi
}
bk_cred_file() { # secret file name [rclone-remote]: a credential that is a file, into the job's own root-only file when it differs. The
  # GCS file is the secret as it is; the rclone file is the remote of the job's address with the secret's config lines under it
  local d=/run/storageforge/secrets src tmp; ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}
  src=$d/$1; WANT+=("$2")
  if [[ ! -r $src ]]; then
    if [[ -s $2 ]]; then info "the credential $3 ($1) did not come this time: $2 stays as it was"; return 0; fi
    conflict "the credential $3 ($1) is not on this host: apply this plan from StorageForge, which brings it from the vault on the runner stdin"; return 1
  fi
  if [[ -n ${4:-} ]] && ! grep -Eq '^[[:space:]]*type[[:space:]]*=' -- "$src"; then
    conflict "the vault secret $1 has no type = line: an rclone remote needs its type, so $2 was not written"; BK_KEYS_KEEP+=("$src"); return 1
  fi
  tmp=$(mktemp "$2.XXXXXX") || { conflict "could not write $2"; BK_KEYS_KEEP+=("$src"); return 1; }
  if [[ -n ${4:-} ]]; then { printf '[%s]\n' "$4"; grep -Ev '^[[:space:]]*\[' -- "$src" || true; } >"$tmp"; else cat -- "$src" >"$tmp"; fi \
    || { rm -f -- "$tmp"; conflict "could not write $2"; BK_KEYS_KEEP+=("$src"); return 1; }
  if bk_put "$tmp" "$2" "the credential $3 ($1)"; then BK_KEYS_IN+=("$src"); else BK_KEYS_KEEP+=("$src"); return 1; fi
}
bk_cred_gone() { # file...: credential files this job no longer takes go, so no old secret stays on the host
  local f
  for f in "$@"; do
    [[ -e $f ]] || continue
    rm -f -- "$f" && doing "removed $f: the job no longer takes those credentials" || conflict "could not remove $f"
  done
  return 0
}
bk_keys_drop() { # after every backup job of this host: each key and credential copied into its job's files leaves /run, so one copy
  # stays on the host
  local f
  for f in ${BK_KEYS_IN[@]+"${BK_KEYS_IN[@]}"}; do
    [[ -e $f ]] || continue
    if grep -Fxq -- "$f" < <(printf '%s\n' ${BK_KEYS_KEEP[@]+"${BK_KEYS_KEEP[@]}"}); then info "$f stays: a backup job here could not write its key or credential file"; continue; fi
    rm -f -- "$f" && doing "removed $f: it stays only in its backup job's files, root only" || conflict "could not remove $f"
  done
}
"""
BACKUP_HEAD = 'SECRETS_STDIN=0; [[ ${2:-} == --secrets-stdin ]] && SECRETS_STDIN=1\n' + secretstore.BASH + BACKUP_FUNCS

# A removed backup job's key file, credentials, Kopia connection and caches go with its conf. Its repository never does. Only in the
# script of a plan that has or had a backup job, so every other plan's script stays as it was.
BACKUP_STALE = r"""    if [[ $f == *.conf && $f == "$ETC"/jobs/* ]]; then
      rm -f -- "${f%.conf}.repokey" "${f%.conf}.env" "${f%.conf}.gcs.json" "${f%.conf}.rclone.conf"
      rm -rf -- "${f%.conf}.kopia" "/var/cache/storageforge/restic/$(basename "$f" .conf)" "/var/cache/storageforge/kopia/$(basename "$f" .conf)" "/var/lib/storageforge/borg/$(basename "$f" .conf)"
    fi
"""

# The records of the other plans on a host (jobs-*.sha256) name storageforge-job as it was. Once it holds what this signed run brought (the
# sum want_file noted), they take that sum, as a newer copy from a signed run is no change by hand. A copy that is not what the run brought
# (it could not be written, or was changed after) keeps the drift showing. In the apply block at the end of a job plan and a receiving setup.
JOBBIN_RECORDS = r"""  if [[ -n ${JOBSUM-} && $(sha256sum "$SELF_BIN" 2>/dev/null | cut -d" " -f1) == "$JOBSUM" ]]; then
    for f in "$MANAGED"/jobs-*.sha256; do [[ -e $f ]] && sed -i "s|^[0-9a-f]\{64\}  $SELF_BIN\$|$JOBSUM  $SELF_BIN|" "$f"; done
  fi
"""

HOST_TAIL = r"""
section "stale jobs of this plan"
stale=0
for f in "$ETC"/jobs/"$PREFIX"*.conf "$ETC"/serve/"$PREFIX"*.conf "$UNITS"/sf-job-"$PREFIX"*.service "$UNITS"/sf-job-"$PREFIX"*.timer; do
  [[ -e $f ]] || continue
  printf '%s\n' "${WANT[@]}" | grep -Fx -- "$f" >/dev/null && continue
  stale=1
  if ((APPLY)); then
    [[ $f == *.timer ]] && systemctl disable --now "$(basename "$f")" >/dev/null 2>&1
    # a removed job's stream snapshots would pin their disk space on the source for good
    [[ $f == "$ETC"/serve/*.conf && -x $SELF_BIN ]] && grep -q '^STREAM=[a-z]' "$f" && "$SELF_BIN" --serve "$(basename "$f" .conf)" stream-clean >/dev/null 2>&1
    rm -f -- "$f"; [[ $f == *.conf && $f == "$ETC"/jobs/* ]] && rm -f -- "${f%.conf}.key" "${f%.conf}.token" "${f%.conf}.hostkey" "${f%.conf}.compress.key" "${f%.conf}.compress.hostkey"
@@BACKUP_STALE@@    [[ $f == *.conf ]] && rm -f -- "/var/lib/storageforge/index/$(basename "$f" .conf)".*
    doing "removed $f"
  else missing "would remove $f"; fi
done
((stale)) || ok "nothing to remove"
if ((APPLY)) && [[ -n $KEYLINES_SET ]]; then
  section "job keys allowed in (storageforge-deploy's authorized_keys)"
  keys=/var/lib/storageforge/deploy/.ssh/authorized_keys
  if [[ -f $keys ]]; then
    { grep -v -- "storageforge-job --serve $PREFIX" "$keys" || true; [[ -n $KEYLINES ]] && printf '%s\n' "$KEYLINES"; } >"$keys.new"
    chown root:root "$keys.new"; chmod 0644 "$keys.new"; mv "$keys.new" "$keys"
    ok "$(printf '%s' "$KEYLINES" | grep -c . || true) job key(s) for this plan"
  else conflict "$keys is missing: set up deploy access on this host again"; fi
fi
if command -v systemctl >/dev/null; then
  section "timers"
  if ((APPLY)) && ! reload_systemd; then info "timers left as they were"; TIMERS=() PAUSED=(); fi
  for t in "${TIMERS[@]}"; do
    if ((APPLY)); then systemctl enable --now "$t" >/dev/null 2>&1 && ok "$t enabled" || conflict "could not enable $t"
    else [[ $(systemctl is-enabled "$t" 2>/dev/null) == enabled ]] && ok "$t enabled" || missing "would enable $t"; fi
  done
  for t in "${PAUSED[@]}"; do
    ((APPLY)) && systemctl disable --now "$t" >/dev/null 2>&1; info "$t paused"
  done
  for t in "${TIMERS[@]}" "${PAUSED[@]}"; do
    systemd-analyze calendar "$(sed -n 's/^OnCalendar=//p' "$UNITS/$t" 2>/dev/null || true)" >/dev/null 2>&1 || [[ ! -e $UNITS/$t ]] || conflict "$t: systemd does not understand its OnCalendar time"
  done
fi
if ((APPLY)); then
  mkdir -p "$MANAGED"; chmod 0755 "$MANAGED"
@@JOBBIN_RECORDS@@  sums=(); for f in "${WANT[@]}"; do [[ -r $f && $(stat -c %a "$f") != 600 ]] && sums+=("$f"); done
  if ((${#sums[@]})); then sha256sum "${sums[@]}" >"$MANAGED/jobs-$PREFIX.sha256"; else rm -f "$MANAGED/jobs-$PREFIX.sha256"; fi
  chmod 0644 "$MANAGED/jobs-$PREFIX.sha256" 2>/dev/null
fi
echo
if ((PROBLEMS)); then echo "$PROBLEMS problem(s)"; exit 1; fi
echo "done"
"""


def _heredoc(cmd: str, body: str) -> str:
    tag = 'SF_' + secrets.token_hex(6).upper()
    if tag in body:
        tag += 'X'
    return f"{cmd} <<'{tag}'\n{body}{'' if body.endswith(chr(10)) else chr(10)}{tag}\n"


def host_script(plan: dict, host: str, runner_specs: list[dict], source_specs: list[dict], report_url: str | None,
                secrets_: dict | None = None, compressor_specs: list[dict] | None = None, backups: bool = False,
                repo_specs: list[dict] | None = None, others: list[dict] | None = None) -> str:
    """The deploy script for one host and one plan. secrets_ (apply only): {job id: {'key': private, 'pub': public,
    'token': token, ...}}. backups: the plan has or had a backup job, so a removed one's key file goes with it. A backup job's
    repository key is not in secrets_: it comes on stdin, after the signed request (deploy_items). repo_specs: the backup jobs whose
    repository this host holds (BK-08): their serve confs and their keys' lines, nothing else of theirs. others: the other jobs that run
    here (other_jobs), whose confs are written again with storageforge-job."""
    compressor_specs = list(compressor_specs or ())
    repo_specs = list(repo_specs or ())
    q = shlex.quote
    prefix = f'p{int(plan["id"])}-'
    bks = [s for s in runner_specs if s.get('backup')]
    parts = [HOST_HEAD.format(name=one_line(plan['name']), host=one_line(host), date=now_text(),
                              prefix=q(prefix)), HOST_FUNCS, SPACE_KIT] + ([BACKUP_HEAD] if bks else [])
    methods = {s['method'] for s in runner_specs}
    parts.append('section "tools"\n')
    def _runner_compresses(s: dict) -> bool:
        return s['method'] == 'archive' and not s.get('compressor') and (s['local'] or s.get('compress_on') == 'destination')
    def _source_compresses(s: dict) -> bool:
        return s['method'] == 'archive' and not s.get('compressor') and (s['local'] or s.get('compress_on', 'source') == 'source')
    if runner_specs:
        parts.append('need systemctl "systemd runs the timers"\n')
        if methods & {'copy', 'move', 'mirror', 'rsnapshot'}:
            parts.append(need_line('rsync'))
        if 'rsnapshot' in methods:
            parts.append(need_line('rsnapshot'))
        if 'git' in methods:
            parts.append(need_line('git'))
        if any(s.get('compress') or (_runner_compresses(s) and codec_tool(s.get('archive_codec')) == 'zstd') for s in runner_specs):
            parts.append(need_line('zstd'))
        if any(_runner_compresses(s) and codec_tool(s.get('archive_codec')) == 'xz' for s in runner_specs):
            parts.append(need_line('xz'))
        if any(s.get('dedup') for s in runner_specs):
            parts.append(need_line('python3'))
        if any(s.get('hash') == 'blake3' and s.get('dedup') for s in runner_specs + source_specs):
            parts.append('need b3sum "blake3 hashes"\n')
        if any(s.get('extent_dedup') for s in runner_specs):
            parts.append(need_line('duperemove'))
        if any(s.get('transport') == 'btrfs' for s in runner_specs):
            parts.append(need_line('btrfs-progs'))
        if any(s.get('transport') == 'zfs' for s in runner_specs):
            parts.append('need zfs "ZFS snapshot streams"\n')
        for tool in sorted({s['backup']['tool'] for s in bks}):     # never installed by the deploy: the Toolbox records what it installs
            parts.append(f'need {tool} {q(f"backup jobs run it: install {moves.TOOL_LABEL[tool]} from the Toolbox")}\n')
        if any(s['backup'].get('backend') == 'rclone' for s in bks):   # restic and Kopia start rclone for an rclone remote
            parts.append(need_line('rclone'))
        if any(r.get('iface') for s in runner_specs for r in s.get('routes') or []):
            parts.append('ssh -G -o BindInterface=lo localhost >/dev/null 2>&1 && ok "ssh can bind to an interface" '
                         '|| conflict "this OpenSSH has no BindInterface: update it, or leave the interface out of the routes"\n')
        if report_url:
            parts.append(f'cacert=(); [[ -r {REPORT_CA} ]] && cacert=(--cacert {REPORT_CA})\n'
                         f'code=$(curl -s -m 5 ${{cacert[@]+"${{cacert[@]}}"}} -o /dev/null -w "%{{http_code}}" {q(report_url.rstrip("/") + "/healthz")} 2>/dev/null || true)\n'
                         f'[[ $code == 200 ]] && ok {q("reports reach " + report_url)} || info {q("cannot reach " + report_url)}'
                         f'" from here (HTTP ${{code:-none}}): runs are still picked up by scans"\n')
        else:
            parts.append('info "no report URL set in StorageForge: runs are picked up by scans only"\n')
    repo_tools = {s['backup']['tool'] for s in repo_specs}
    if repo_tools & {'restic', 'kopia'}:      # the forced command serves restic's REST protocol or Kopia's SFTP through rclone
        parts.append(need_line('rclone'))
    if 'borg' in repo_tools and not any(s['backup']['tool'] == 'borg' for s in bks):    # never installed by the deploy, as on a runner
        parts.append(f'need borg {q("backup jobs keep Borg repositories here through borg serve: install Borg from the Toolbox")}\n')
    if any(s['snapshot'] or s.get('transport') == 'btrfs' for s in source_specs):
        parts.append(need_line('btrfs-progs'))
    if any(s.get('transport') == 'zfs' for s in source_specs):
        parts.append('need zfs "ZFS snapshot streams"\n')
    if any(s.get('dedup') for s in source_specs):
        parts.append(need_line('python3'))
    remote_sources = [s for s in source_specs if not s['local']]
    if any(s['method'] not in ('git', 'archive') for s in remote_sources):
        parts.append(need_line('rsync'))
    if any(s['method'] == 'git' for s in remote_sources):
        parts.append(need_line('git'))
    if any(s.get('compress') or (_source_compresses(s) and codec_tool(s.get('archive_codec')) == 'zstd') for s in source_specs) or any(codec_tool(s.get('archive_codec')) == 'zstd' for s in compressor_specs):
        parts.append(need_line('zstd'))
    if any(_source_compresses(s) and codec_tool(s.get('archive_codec')) == 'xz' for s in source_specs) or any(codec_tool(s.get('archive_codec')) == 'xz' for s in compressor_specs):
        parts.append(need_line('xz'))
    if runner_specs or source_specs or compressor_specs or repo_specs:
        parts.append('section "storageforge-job"\n' + _heredoc(f'want_file {deploy.JOBBIN} 0755', JOB_SCRIPT))
        parts.append(_other_jobs_section(others or []))
        ca = report_ca(report_url) if runner_specs else None
        if ca:          # public: lets reports check StorageForge's self-signed certificate
            parts.append(_heredoc(f'want_file {REPORT_CA} 0644', ca))
    timers, paused = [], []
    for s in runner_specs:
        parts.append(f'section {q("job " + s["id"] + ": " + s["name"])}\n')
        if not s.get('retain_of'):
            size = s.get('source_bytes')
            preview = 'Transfer estimate unavailable from the last scan'
            if size is not None:
                preview = f'Transfer estimate: {_fmt_bytes(size)} of indexed source data'
                if s['method'] == 'archive':
                    preview += ' before archiving and compression'
                else:
                    preview += ' before exclusions or incremental savings'
            parts.append(f'((APPLY)) || info {q(preview)}\n')
        if s['method'] in ('copy', 'move', 'mirror', 'archive'):
            parts.append(f'if ((!APPLY)) && {{ [[ {q(s["dst_mount"])} == / ]] || mountpoint -q {q(s["dst_mount"])}; }}; then\n'
                         f'  if free=$(available_bytes {q(s["dst"])}); then\n'
                         '    info "Destination free space: $((free / 1048576)) MiB"\n')
            if size is not None:
                parts.append(f'    ((free >= {int(size)})) || info "Available space is below the indexed source size"\n')
            parts.append('  else info "Destination free space unavailable"; fi\nfi\n')
        # values only ever as quoted words: inside "..." a $(...) in a scanned or designed path would run as root
        parts.append(f'[[ {q(s["dst_mount"])} == / ]] || mountpoint -q {q(s["dst_mount"])} && ok {q("destination mount " + s["dst_mount"])} '
                     f'|| info {q(s["dst_mount"] + " is not mounted now: runs wait for it")}\n')
        parts.append(_heredoc(f'want_file {q("/etc/storageforge/jobs/" + s["id"] + ".conf")} 0644', conf_text(s, report_url)))
        if s.get('hostkey'):
            parts.append(_heredoc(f'want_file {q("/etc/storageforge/jobs/" + s["id"] + ".hostkey")} 0644', s['hostkey']))
        if s.get('comp_hostkey'):
            parts.append(_heredoc(f'want_file {q("/etc/storageforge/jobs/" + s["id"] + ".compress.hostkey")} 0644', s['comp_hostkey']))
        for r in s.get('routes') or []:
            if r['iface'] and not s['local']:
                parts.append(f'[[ -e {q("/sys/class/net/" + r["iface"])} ]] && ok {q("interface " + r["iface"])} '
                             f'|| info {q("no interface " + r["iface"] + " now: the " + r["via"] + " route is skipped until it is up")}\n')
        files, ts = units(s)
        for name, body in files.items():
            parts.append(_heredoc(f'want_file {q("/etc/systemd/system/" + name)} 0644', body))
        (paused if s['paused'] else timers).extend(ts)
        if secrets_:
            sec = secrets_[s['id']]
            parts.append(_heredoc(f'secret_file {q("/etc/storageforge/jobs/" + s["id"] + ".token")}', sec['token'] + '\n'))
            if not s['local'] or s.get('repo_server'):
                parts.append(_heredoc(f'secret_file {q("/etc/storageforge/jobs/" + s["id"] + ".key")}', sec['key']))
            if s.get('compressor') and sec.get('comp_key'):
                parts.append(_heredoc(f'secret_file {q("/etc/storageforge/jobs/" + s["id"] + ".compress.key")}', sec['comp_key']))
        else:
            parts.append(f'[[ -e /etc/storageforge/jobs/{s["id"]}.token ]] && ok "job token present (apply makes a new one)" '
                         f'|| missing "would write the job token{"" if (s["local"] and not s.get("compressor") and not s.get("repo_server")) else " and SSH key(s)"}"\n')
        if s.get('backup'):
            parts.append(_backup_section(s, conf_text(s, report_url), secrets_ is not None))
    if bks and secrets_ is not None:
        parts.append('bk_keys_drop\n')
    took: dict[str, tuple] = {}      # a backup taken over (BK-13): once, after every job that takes it over, before any timer is on
    for s in bks:
        if s.get('took_over'):
            took.setdefault(s['took_over']['from'], (s['took_over'], []))[1].append(s)
    if took:
        parts.append(backtakeover.TAKEOVER_KIT)
    for rec, ss in took.values():
        parts.append(f'section {q("takes over " + rec["name"] + " (" + rec["from"] + ")")}\n')
        parts.append(backtakeover.host_section(rec, secrets_ is not None, all(x['paused'] for x in ss)))
    keylines = []
    for s in source_specs:
        parts.append(f'section {q("serves job " + s["id"] + " (" + s["runner"] + " pulls " + s["src"] + ")")}\n')
        src_test = '-f' if s.get('single_file') else '-e' if s['method'] == 'archive' else '-d'
        parts.append(f'[[ {src_test} {q(s["src"])} ]] && ok {q("source " + s["src"])} || conflict {q("source " + s["src"] + " does not exist")}\n')
        if s['snapshot']:      # a btrfs snapshot stops at subvolume boundaries: what is below one is not in it
            parts.append(f'nested=$(btrfs subvolume list -o {q(s["src"])} 2>/dev/null | grep -c . || true)\n'
                         f'((nested)) && info "$nested"{q(" subvolume(s) below " + s["src"] + " are not in its snapshot: add a step for each")}\n')
        parts.append(_heredoc(f'want_file {q("/etc/storageforge/serve/" + s["id"] + ".conf")} 0644', serve_text(s)))
        if s['pre'] or s['post']:
            parts.append(f'info {q("runs before: " + "; ".join(s["pre"]) + "  after: " + "; ".join(s["post"]))}\n')
        if not s['local'] and secrets_:
            pub = secrets_[s['id']]['pub']
            keylines.append(f'restrict,command="sudo -n {deploy.JOBBIN} --serve {s["id"]} \\"$SSH_ORIGINAL_COMMAND\\"" {pub} '
                            f'storageforge:job:{s["id"]}\n')
    for s in repo_specs:
        bk = s['backup']
        parts.append(f'section {q("holds the repository of backup job " + s["id"] + " (" + s["runner"] + " backs up " + s["src"] + " with " + moves.TOOL_LABEL[bk["tool"]] + ")")}\n')
        parts.append(f'[[ -d {q(bk["repo"])} ]] && ok {q("repository folder " + bk["repo"])} '
                     f'|| info {q(bk["repo"] + " is made, root only, when the job first reaches it")}\n')
        parts.append(_heredoc(f'want_file {q("/etc/storageforge/serve/" + s["id"] + ".conf")} 0644', repo_serve_text(s)))
        server = {'restic': 'rclone serve restic --stdio', 'kopia': 'rclone serve sftp --stdio', 'borg': 'borg serve'}[bk['tool']]
        parts.append(f'info {q("the job key of " + s["runner"] + " reaches " + server + " in " + bk["repo"] + " here, and nothing else")}\n')
        if bk['append_only']:
            parts.append(f'info {q("append-only: " + s["runner"] + " cannot delete from it; its retention runs here as job " + s["id"] + "-retain")}\n')
        if secrets_:
            keylines.append(f'restrict,command="sudo -n {deploy.JOBBIN} --serve {s["id"]} \\"$SSH_ORIGINAL_COMMAND\\"" {secrets_[s["id"]]["pub"]} '
                            f'storageforge:job:{s["id"]}\n')
    for s in compressor_specs:
        cid = f'{s["id"]}-compress'
        parts.append(f'section {q("compresses stream for job " + s["id"] + " (" + s["runner"] + ")")}\n')
        parts.append(_heredoc(f'want_file {q("/etc/storageforge/serve/" + cid + ".conf")} 0644', compress_serve_text(s)))
        if secrets_ and secrets_[s['id']].get('comp_pub'):
            cpub = secrets_[s['id']]['comp_pub']
            keylines.append(f'restrict,command="sudo -n {deploy.JOBBIN} --serve {cid} \\"$SSH_ORIGINAL_COMMAND\\"" {cpub} '
                            f'storageforge:job:{cid}\n')
    parts.append(f'TIMERS=({" ".join(q(t) for t in timers)})\nPAUSED=({" ".join(q(t) for t in paused)})\n')
    parts.append(_heredoc('KEYLINES=$(cat', ''.join(keylines)) + ')\n' if keylines else "KEYLINES=''\n")
    parts.append(f'KEYLINES_SET={"1" if secrets_ is not None else ""}\n')
    parts.append(HOST_TAIL.replace('@@BACKUP_STALE@@', BACKUP_STALE if backups or bks else '').replace('@@JOBBIN_RECORDS@@', JOBBIN_RECORDS))
    return ''.join(parts)


def _credential_files(bk: dict, jid: str) -> tuple[list, list, list]:
    """A backend's credentials as the job's files take them: ([(NAME, secret)] for the env file, [(secret, file, NAME, rclone remote or
    '')] for the credentials that are files, [the job's credential files it does not take]). Names of vault secrets only."""
    base = f'/etc/storageforge/jobs/{jid}'
    envs, files = [], []
    for c in bk.get('credentials') or []:
        if c['env'] in backuptools.FILE_CREDENTIALS:
            remote = bk['where'].split(':', 1)[0] if c['env'] == 'RCLONE_CONFIG_SECRET' else ''
            files.append((c['secret'], f'{base}.{backuptools.FILE_CREDENTIALS[c["env"]]}', c['env'], remote))
        else:
            envs.append((c['env'], c['secret']))
    taken = {f for _, f, _, _ in files} | ({f'{base}.env'} if envs else set())
    gone = [f for f in (f'{base}.env', *(f'{base}.{x}' for x in backuptools.FILE_CREDENTIALS.values())) if f not in taken]
    return envs, files, gone


def _and(words: list[str]) -> str:
    return ', '.join(words[:-1]) + (' and ' if len(words) > 1 else '') + words[-1]


def _backup_section(s: dict, conf: str, apply: bool) -> str:
    """A backup job's repository key, its backend's credentials and its repository. An apply copies the key and the credentials the
    vault released into the job's root-only files and makes the repository when none is there, never over one (storageforge-job init
    looks first). A report says what is there and, for a job already deployed as this plan has it, what its retention would delete
    now; it opens the repository only with the key already on the host, and brings none."""
    q = shlex.quote
    bk, jid = s['backup'], s['id']
    keyfile, label, name = f'/etc/storageforge/jobs/{jid}.repokey', moves.TOOL_LABEL[bk['tool']], bk['key_secret']
    if bk.get('key_file'):
        return _own_key_section(s, conf, apply)
    repo = f'{s["repo_server"]}:{bk["repo"]}' if s.get('repo_server') else bk['repo'] or f'{bk["backend"]}:{bk["where"]}'
    where = f'{label} repository at {repo}'
    if run_mode(s):
        return _run_section(s, where, apply)
    envs, files, gone = _credential_files(bk, jid)
    envfile = f'/etc/storageforge/jobs/{jid}.env'
    out = []
    if apply:
        if gone:
            out.append(f'bk_cred_gone {" ".join(q(f) for f in gone)}\n')
        if envs or files:
            out.append(f'bk_ok=1\nbk_key_in {q(name)} {q(keyfile)} || bk_ok=0\n')
            if envs:
                out.append(f'bk_creds_in {q(envfile)} {" ".join(q(e) + " " + q(n) for e, n in envs)} || bk_ok=0\n')
            for secret, f, env, remote in files:
                out.append(f'bk_cred_file {q(secret)} {q(f)} {q(env)}{" " + q(remote) if remote else ""} || bk_ok=0\n')
            out.append('if ((bk_ok)); then\n')
        else:
            out.append(f'if bk_key_in {q(name)} {q(keyfile)}; then\n')
        if s.get('retain_of'):      # the backup job's runner makes the repository, through this host's server; this job only looks
            absent = "no " + where + " yet: the apply of job " + s["retain_of"] + " on " + bk["host"] + " makes it, and this job's test opens it"
            out.append(f'  st=$("$SELF_BIN" init {jid} --look 2>&1 | tail -n 1)\n'
                       f'  case $st in\n'
                       f'    opens) ok {q("the " + where + " opens with the vault key " + name)} ;;\n'
                       f'    absent) info {q(absent)} ;;\n'
                       f'    closed) conflict {q("a repository is at " + repo + " and the vault key " + name + " does not open it: nothing was changed")} ;;\n'
                       f'    *) info {q("cannot tell whether a " + where + " is there: ")}"$st" ;;\n'
                       f'  esac\n'
                       f'fi\n')
            out.append(f'info {q(backuptools.retention_sentence(bk))}\n')
            return ''.join(out)
        if s.get('repo_server'):    # its key is new and the repository host allows it in at the end of its own script
            out.append(f'  info {q("the " + where + " is made, when none is there, by the job test after every host of this plan is done")}\n'
                       f'fi\n')
        else:
            out.append(f'  out=$("$SELF_BIN" init {jid} 2>&1); rc=$?\n'
                       f'  case $rc in\n'
                       f'    0) ok {q(where + ": ")}"$(tail -n 1 <<<"$out")" ;;\n'
                       f'    3) conflict "$(tail -n 1 <<<"$out")" ;;\n'
                       f'    *) conflict {q("the " + where + ": ")}"$(tail -n 3 <<<"$out" | tr \'\\n\' \' \')" ;;\n'
                       f'  esac\n'
                       f'fi\n')
    else:
        out.append(f'[[ -s {q(keyfile)} ]] && ok {q(keyfile + " holds the repository key " + name + " (root only)")} '
                   f'|| missing {q("would write " + keyfile + " from the vault secret " + name + ", root only: an apply brings it on the runner stdin")}\n')
        if envs:
            out.append(f'[[ -s {q(envfile)} ]] && ok {q(envfile + " holds the credentials " + _and([e for e, _ in envs]) + " (root only)")} '
                       f'|| missing {q("would write " + envfile + " from the vault secrets " + _and([n for _, n in envs]) + " (" + _and([e for e, _ in envs]) + "), root only: an apply brings them on the runner stdin")}\n')
        for secret, f, env, _ in files:
            out.append(f'[[ -s {q(f)} ]] && ok {q(f + " holds the credential " + env + " (root only)")} '
                       f'|| missing {q("would write " + f + " from the vault secret " + secret + " (" + env + "), root only: an apply brings it on the runner stdin")}\n')
        if gone:
            out.append(f'for f in {" ".join(q(f) for f in gone)}; do [[ -e $f ]] && missing "would remove $f: the job no longer takes those credentials"; done; true\n')
        out.append(_heredoc('conf_now=$(cat', conf) + ')\n')
        out.append(f'if [[ -s {q(keyfile)} && -x $SELF_BIN && $(cat {q("/etc/storageforge/jobs/" + jid + ".conf")} 2>/dev/null) == "$conf_now" ]] '
                   f'&& grep -q backup_init "$SELF_BIN"; then\n'
                   f'  st=$("$SELF_BIN" init {jid} --look 2>&1 | tail -n 1)\n'
                   f'  case $st in\n'
                   f'    opens) ok {q("the " + where + " opens with the vault key " + name)}\n'
                   f'      while IFS= read -r l; do if [[ $l == "would delete "* ]]; then missing "$l"; elif [[ -n $l ]]; then info "$l"; fi; done '
                   f'< <("$SELF_BIN" forget {jid} --dry-run 2>&1) ;;\n'
                   f'    absent) {"info " + q("no " + where + " yet: the apply of job " + s["retain_of"] + " makes it") if s.get("retain_of") else "missing " + q("would create a " + where)} ;;\n'
                   f'    closed) conflict {q("a repository is at " + repo + " and the vault key " + name + " does not open it: an apply changes nothing there")} ;;\n'
                   f'    *) info {q("cannot tell whether a " + where + " is there: ")}"$(tail -n 1 <<<"$st")" ;;\n'
                   f'  esac\n'
                   + (f'else info {q("the apply of job " + s["retain_of"] + " makes the " + where + " unless one is there")}; fi\n' if s.get('retain_of') else
                      f'else missing {q("would create a " + where + " unless one is there: the apply looks first and never makes one over another")}; fi\n'))
    if not apply:
        out.append(f'info {q("an apply removes its copy under /run/storageforge/secrets once the key is in " + keyfile + ", so one copy stays on the host")}\n')
        if envs or files:
            credentials_note = "an apply removes the copies of its credentials under /run/storageforge/secrets once they are in the job's files, so one copy stays on the host"
            out.append(f'info {q(credentials_note)}\n')
    if bk['append_only'] and not backuptools.keeps_all(bk):
        out.append(f'info {q("append-only, so the retention runs on " + s["repo_server"] + " as job " + jid + "-retain: it " + backuptools.retention_sentence(bk))}\n')
    else:
        out.append(f'info {q(backuptools.retention_sentence(bk))}\n')
    return ''.join(out)


def _own_key_section(s: dict, conf: str, apply: bool) -> str:
    """A backup taken over whose repository key stays in the host's own root-only password file, named by path (the owner's answer to
    question 10): nothing comes from the vault, and StorageForge never reads the file. The script only checks that it is there and that
    only root can read it, then makes the repository when none is there and the file opens one already there, as for a key from the vault.
    A report opens the repository only with a conf already as this plan writes it."""
    q = shlex.quote
    bk, jid = s['backup'], s['id']
    kf, label, old = bk['key_file'], moves.TOOL_LABEL[bk['tool']], f'/etc/storageforge/jobs/{jid}.repokey'
    repo = f'{s["repo_server"]}:{bk["repo"]}' if s.get('repo_server') else bk['repo'] or f'{bk["backend"]}:{bk["where"]}'
    where = f'{label} repository at {repo}'
    envs, files, gone = _credential_files(bk, jid)
    out = []
    if apply:
        if gone:
            out.append(f'bk_cred_gone {" ".join(q(f) for f in gone)}\n')
        out.append(f'bk_ok=1\nbk_key_file {q(kf)} || bk_ok=0\n'
                   f'if [[ -e {q(old)} ]]; then rm -f -- {q(old)} && doing {q("removed " + old + ": the key stays in " + kf)} '
                   f'|| conflict {q("could not remove " + old)}; fi\n')
        if envs:
            out.append(f'bk_creds_in {q(f"/etc/storageforge/jobs/{jid}.env")} {" ".join(q(e) + " " + q(n) for e, n in envs)} || bk_ok=0\n')
        for secret, f, env, remote in files:
            out.append(f'bk_cred_file {q(secret)} {q(f)} {q(env)}{" " + q(remote) if remote else ""} || bk_ok=0\n')
        out.append('if ((bk_ok)); then\n')
        if s.get('repo_server'):
            out.append(f'  info {q("the " + where + " is made, when none is there, by the job test after every host of this plan is done")}\n')
        else:
            out.append(f'  out=$("$SELF_BIN" init {jid} 2>&1); rc=$?\n'
                       f'  case $rc in\n'
                       f'    0) ok {q(where + ": ")}"$(tail -n 1 <<<"$out")" ;;\n'
                       f'    3) conflict "$(tail -n 1 <<<"$out")" ;;\n'
                       f'    *) conflict {q("the " + where + ": ")}"$(tail -n 3 <<<"$out" | tr \'\\n\' \' \')" ;;\n'
                       f'  esac\n')
        out.append('fi\n')
    else:
        out.append(f'bk_key_file {q(kf)} || true\n'
                   f'[[ -e {q(old)} ]] && missing {q("would remove " + old + ": the key stays in " + kf)}\n')
        if envs:
            envfile = f'/etc/storageforge/jobs/{jid}.env'
            out.append(f'[[ -s {q(envfile)} ]] && ok {q(envfile + " holds the credentials " + _and([e for e, _ in envs]) + " (root only)")} '
                       f'|| missing {q("would write " + envfile + " from the vault secrets " + _and([n for _, n in envs]) + ", root only: an apply brings them on the runner stdin")}\n')
        for secret, f, env, _ in files:
            out.append(f'[[ -s {q(f)} ]] && ok {q(f + " holds the credential " + env + " (root only)")} '
                       f'|| missing {q("would write " + f + " from the vault secret " + secret + " (" + env + "), root only: an apply brings it on the runner stdin")}\n')
        out.append(_heredoc('conf_now=$(cat', conf) + ')\n')
        out.append(f'if [[ -r {q(kf)} && -x $SELF_BIN && $(cat {q("/etc/storageforge/jobs/" + jid + ".conf")} 2>/dev/null) == "$conf_now" ]]; then\n'
                   f'  st=$("$SELF_BIN" init {jid} --look 2>&1 | tail -n 1)\n'
                   f'  case $st in\n'
                   f'    opens) ok {q("the " + where + " opens with the password file " + kf)}\n'
                   f'      while IFS= read -r l; do if [[ $l == "would delete "* ]]; then missing "$l"; elif [[ -n $l ]]; then info "$l"; fi; done '
                   f'< <("$SELF_BIN" forget {jid} --dry-run 2>&1) ;;\n'
                   f'    absent) missing {q("would create a " + where)} ;;\n'
                   f'    closed) conflict {q("a repository is at " + repo + " and the password file " + kf + " does not open it: an apply changes nothing there")} ;;\n'
                   f'    *) info {q("cannot tell whether a " + where + " is there: ")}"$(tail -n 1 <<<"$st")" ;;\n'
                   f'  esac\n'
                   f'else missing {q("would create a " + where + " unless one is there: the apply looks first and never makes one over another")}; fi\n')
    key_note = "the repository key stays in " + kf + ", this host's own file: StorageForge never brings it or reads it"
    out.append(f'info {q(key_note)}\n')
    out.append(f'info {q(backuptools.retention_sentence(bk))}\n')
    return ''.join(out)


RUN_WORDS = ('backups stop while the controller is down or its vault is locked, and start again when it is back')


def _run_section(s: dict, where: str, apply: bool) -> str:
    """A backup job whose repository key is released at each run (BK-09): nothing secret comes to this host with the plan, and a key or
    credential file an earlier deploy of the job left here goes, with its Kopia connection. The repository is made, when none is there,
    by the job test after every host of the plan is done, with the key released for that alone (deploy_items)."""
    q = shlex.quote
    bk, jid = s['backup'], s['id']
    base = f'/etc/storageforge/jobs/{jid}'
    left = [f'{base}.repokey', f'{base}.env', f'{base}.gcs.json', f'{base}.rclone.conf', f'{base}.kopia']
    why = 'the key of this job is released at each run and never kept here'
    out = [f'info {q("the repository key " + bk["key_secret"] + " is released at each run and never kept on this host: the controller starts each run and check of this job (no timer here), so " + RUN_WORDS)}\n']
    if apply:
        out.append(f'for f in {" ".join(q(f) for f in left)}; do [[ -e $f ]] || continue\n'
                   f'  rm -rf -- "$f" && doing "removed $f: {why}" || conflict "could not remove $f"\ndone\n')
        out.append(f'info {q("the " + where + " is made, when none is there, by the job test after every host of this plan is done, with the key released for it")}\n')
    else:
        out.append(f'for f in {" ".join(q(f) for f in left)}; do [[ -e $f ]] && missing "would remove $f: {why}"; done; true\n')
        retention_note = "retention is checked at each run: run the job's dry run to see what it would delete"
        out.append(f'info {q(retention_note)}\n')
    out.append(f'info {q(backuptools.retention_sentence(bk))}\n')
    return ''.join(out)


# ── a rotated storage credential, into the backup jobs that hold it (BK-07) ──
# The third phase of secretstore.rotate on a host where a backup job holds the secret as a storage credential: the deploy removed its
# copy under /run, so the stage phase staged it for the job anyway and the commit put it there. This copies it into the job's own files
# with BACKUP_FUNCS (bk_cred_file whole, and bk_cred_line for its one line of the env file, the other lines as they were), then removes
# the /run copy again when the rotation put it there (drop), so one copy stays on the host. Kopia keeps the storage credentials in its
# connection file as well: it goes, and the next run connects with the job's files. A signed script of its own, carrying every helper it
# uses; names of secrets and paths only, never a value.
RELOAD_HEAD = r"""#!/bin/bash
# Written by StorageForge: a rotated vault secret into the files of the backup jobs here that hold it as a storage credential. The value
# is on no command line and in no output.
set -uo pipefail
APPLY=1 WANT=()
"""
RELOAD_FUNCS = r"""
bk_cred_line() { # env-file NAME secret: the NAME= line of the job's env file from the secret's new value; its other lines stay as they are
  local dst=$1 d=/run/storageforge/secrets src tmp; ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}
  src=$d/$3
  if [[ ! -f $dst ]]; then conflict "$dst is not on this host: apply its Moves plan from StorageForge, which writes it"; BK_KEYS_KEEP+=("$src"); return 1; fi
  if (($(grep -c '' -- "$src") > 1)); then
    conflict "the credential $2 is more than one line: an environment value is one line, so $dst was not changed"; BK_KEYS_KEEP+=("$src"); return 1
  fi
  tmp=$(mktemp "$dst.XXXXXX") || { conflict "could not write $dst"; BK_KEYS_KEEP+=("$src"); return 1; }
  # awk reads the value from the file, never from its command line
  if ! awk -v n="$2=" 'FNR == NR { v = $0; next } index($0, n) == 1 { if (!done) print n v; done = 1; next } { print } END { if (!done) print n v }' "$src" "$dst" >"$tmp"; then
    rm -f -- "$tmp"; conflict "could not write $dst"; BK_KEYS_KEEP+=("$src"); return 1
  fi
  if bk_put "$tmp" "$dst" "the credential $2 ($3)"; then BK_KEYS_IN+=("$src"); else BK_KEYS_KEEP+=("$src"); return 1; fi
}
bk_kopia_reconnect() { # config: Kopia's connection file holds the old credential; without it the next run connects with the job's files
  [[ -e $1 ]] || return 0
  rm -f -- "$1" && doing "removed $1: the next run connects to the repository with the new credential" || conflict "could not remove $1"
}
"""


def credential_jobs(conn: Conn, host: str, name: str) -> list[dict]:
    """The deployed backup jobs on host that hold the vault secret name as a storage credential, as their specs. An imported job holds
    none: its credentials are the host's own; nor does a job whose key is released at each run, which gets them anew each time."""
    out = []
    for jid, spec in conn.all("SELECT job_id, spec_json FROM jobs WHERE method = 'backup' AND runner_host = :h AND removed_at IS NULL "
                              'ORDER BY job_id', {'h': host}):
        s = json.loads(spec or '{}')
        bk = s.get('backup') or {}
        if not s.get('imported') and not run_mode(s) and any(c.get('secret') == name for c in bk.get('credentials') or []):
            out.append(s)
    return out


def reload_script(specs: list[dict], name: str) -> str:
    """The reload-secrets phase for one host: argv is NAME reload-secrets drop|keep. It ends with an SF-SECRET line, reloaded when every
    job took the new value."""
    if not secretstore.NAME.fullmatch(name):
        raise ValueError(f'not a vault secret name: {name!r}')
    q = shlex.quote
    body = ['d=/run/storageforge/secrets; ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}\n',
            f'[[ ${{1:-}} == {q(name)} && ${{2:-}} == reload-secrets ]] || {{ echo "the arguments are {name} reload-secrets drop|keep"; exit 2; }}\n',
            f'[[ -r $d/{q(name)} ]] || {{ echo "SF-SECRET missing: the new value of {name} is not in $d"; exit 1; }}\n']
    for s in specs:
        bk, jid = s['backup'], s['id']
        envs, files, _ = _credential_files(bk, jid)
        body.append(f'section {q("backup job " + jid)}\nbk_ok=1\n')
        for env, secret in envs:
            if secret == name:
                body.append(f'bk_cred_line {q(f"/etc/storageforge/jobs/{jid}.env")} {q(env)} {q(name)} || bk_ok=0\n')
        for secret, f, env, remote in files:
            if secret == name:
                body.append(f'bk_cred_file {q(name)} {q(f)} {q(env)}{" " + q(remote) if remote else ""} || bk_ok=0\n')
        if bk['tool'] == 'kopia':
            body.append(f'((bk_ok)) && bk_kopia_reconnect {q(f"/etc/storageforge/jobs/{jid}.kopia/repository.config")}\n')
    jids = ' '.join(s['id'] for s in specs)
    body.append('[[ ${3:-} == drop ]] && bk_keys_drop\n'
                f'if ((PROBLEMS)); then echo "SF-SECRET failed: not every backup job here took the new value of {name}"; exit 1; fi\n'
                f'echo "SF-SECRET reloaded: the backup job(s) {jids} hold the new value of {name}"\n')
    return RELOAD_HEAD + HELPERS + BACKUP_FUNCS + RELOAD_FUNCS + ''.join(body)


def plan_hash(plan: dict) -> str:
    """A fingerprint of a plan's steps: a deployment whose hash differs has changes not deployed yet."""
    return hashlib.sha256(json.dumps(moves.normalize(plan)['steps'], sort_keys=True).encode()).hexdigest()[:16]


def new_secrets(specs_: list[dict]) -> dict:
    out = {}
    for s in specs_:
        k = ed25519.Ed25519PrivateKey.generate()
        entry = {
            'token': secrets.token_urlsafe(32),
            'key': k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                   serialization.NoEncryption()).decode(),
            'pub': k.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode(),
        }
        if s.get('compressor'):
            ck = ed25519.Ed25519PrivateKey.generate()
            entry['comp_key'] = ck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                 serialization.NoEncryption()).decode()
            entry['comp_pub'] = ck.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        out[s['id']] = entry
    return out


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def deploy_items(db, conn: Conn, plan: dict, mode: str, report_url: str | None, actor: str, paused: bool = False) -> list[dict]:
    """deploy.start_group items for one plan: every host that serves, runs or used to run its jobs. paused: install
    with every timer off, so jobs can be dry-run on the real hosts before they run for real."""
    sp = specs(conn, plan) if plan.get('steps') else []
    if paused:
        for s in sp:
            s['paused'] = True
    ref = f'p{int(plan["id"])}'
    before = {d['host'] for d in deploy.deployed(conn, kind='jobs') if d['ref'] == ref}
    runners = {s['runner'] for s in sp}
    sources = {s['source'] for s in sp}
    compressors = {s['compressor'] for s in sp if s.get('compressor')}
    repos = {s['repo_server'] for s in sp if s.get('repo_server')}     # a backup job's repository host serves it first (BK-08)
    backends = sources | compressors | repos
    order = sorted(backends) + sorted(runners - backends) + sorted(before - backends - runners)
    serving = sorted(backends | runners)
    phase = {h: 0 if h in backends else 1 for h in order}    # serve configs and keys go first: runners test them
    # a backup job's repository key: released by the vault for its runner and the step kind backup when the run starts, after the
    # signed request, and recorded as plan-repokey, so a rotation never gives the vault a value the repository does not accept. A
    # backend's credentials come the same way, as themselves ('file', recorded as plan): a credential can be rotated
    # A job whose key is released at each run gets nothing with its host's script: its job test (below) brings the key for making the
    # repository, recorded as run-repokey, and every run after brings it again (backupjobs)
    wants: dict[str, list] = {}
    run_wants: dict[str, list] = {}
    for s in sp:
        if s.get('backup'):
            if run_mode(s):
                for w in backupjobs.wants(s):
                    if w not in run_wants.setdefault(s['runner'], []):
                        run_wants[s['runner']].append(w)
                continue
            key = [(s['backup']['key_secret'], 'backup', 'repokey')] if s['backup']['key_secret'] else []     # none: the host's own file
            for w in key + [(c['secret'], 'backup', 'file') for c in s['backup']['credentials']]:
                if w not in wants.setdefault(s['runner'], []):
                    wants[s['runner']].append(w)
    token = secretstore.presented_token() if mode == 'apply' and (wants or run_wants) else None
    backups = bool(wants) or bool(conn.scalar("SELECT count(*) FROM jobs WHERE plan_id = :p AND method = 'backup'", {'p': plan['id']}))
    sec = new_secrets(sp) if mode == 'apply' else None     # {} for a plan with no steps left: apply still cleans up
    if sec is not None:      # store before the hosts get them: a run may report the moment its timer fires
        now = int(time.time())
        for s in sp:
            row = {'id': s['id'], 'p': plan['id'], 'st': s['step'], 'n': s['name'], 'm': s['method'], 'r': s['runner'],
                   'src': s['source'], 'sch': s['schedule'],
                   # a run job's scheduled starts act as whoever deployed it last (backupjobs.tick)
                   'spec': json.dumps({**s, 'pub': sec[s['id']]['pub'], 'reports': bool(report_url),
                                       **({'deployed_by': actor} if run_mode(s) else {})}),
                   'tok': token_hash(sec[s['id']]['token']), 't': now}
            conn.execute('DELETE FROM jobs WHERE job_id = :id', row)
            conn.execute("""INSERT INTO jobs (job_id, plan_id, step_id, name, method, runner_host, source_host, schedule,
                                              spec_json, token_hash, paused, deployed_at)
                            VALUES (:id, :p, :st, :n, :m, :r, :src, :sch, :spec, :tok, :pz, :t)""",
                         {**row, 'pz': 1 if s['paused'] else 0})
        gone = [r[0] for r in conn.all('SELECT job_id FROM jobs WHERE plan_id = :p AND removed_at IS NULL', {'p': plan['id']})
                if r[0] not in sec]
        for jid in gone:
            conn.execute('UPDATE jobs SET removed_at = :t WHERE job_id = :j', {'t': now, 'j': jid})
    items = []
    for h in order:
        # every host that gets storageforge-job gets the confs of its other jobs again (other_jobs)
        others = other_jobs(conn, h, {s['id'] for s in sp}, plan['id'], report_url) if h in serving else []
        # a retention job has no pre or post commands or snapshot, so no serve conf: its source is the repository it runs on
        script = site.stamp(conn, host_script(plan, h, [s for s in sp if s['runner'] == h], [s for s in sp if s['source'] == h and not s.get('retain_of')],
                                              report_url, sec, [s for s in sp if s.get('compressor') == h], backups,
                                              [s for s in sp if s.get('repo_server') == h], others))

        def done(res, h=h, others=others):
            with deploy.hook_conn(db) as c:
                if h in serving:
                    deploy.mark_deployed(c, h, 'jobs', ref, plan_hash(plan), {'jobs': [s['id'] for s in sp if h in (s['runner'], s['source'], s.get('compressor'), s.get('repo_server'))], 'hosts': serving}, actor)
                else:   # its jobs have just been removed: a mark would keep the plan from being deleted, and the host from being retired
                    deploy.forget_deployed(c, h, 'jobs', ref)
                    from . import pqallow
                    pqallow.legacy_clear(c, h, 'jobs', ref)     # and the confs an earlier version wrote for this plan there with them
                record_confs(c, h, [s for s in sp if s['runner'] == h], others)
        carried = mode == 'apply' and h in wants
        items.append({'host': h, 'script': script, 'args': (['--apply'] + (['--secrets-stdin'] if carried else [])) if mode == 'apply' else [],
                      'kind': 'jobs', 'ref': ref, 'mode': mode, 'phase': phase[h],
                      **({'data': secretstore.stream(db, h, wants[h], token)} if carried else {}), **({'on_ok': done} if mode == 'apply' else {})})
    if mode == 'apply':
        # A backup job into another host's repository makes it here, once every host's script has run: its key is new on each apply,
        # and the repository host allows it in only at the end of its own script, which may also run a job into this host (BK-08).
        # A retention job looks at that repository, so its test comes after.
        for h in sorted(runners):      # a backup job's test opens its repository with the key the deploy brought
            ran = [s['id'] for s in sp if s['runner'] == h and run_mode(s)]
            made = [s['id'] for s in sp if s['runner'] == h and s.get('repo_server') and not run_mode(s)]
            remote = [s['id'] for s in sp if s['runner'] == h and not s.get('retain_of') and not run_mode(s)
                      and (not s['local'] or s.get('compressor') or s.get('backup'))]
            if remote or ran:
                # a key released at each run: released once for this test, read here into a variable and given to each job's init on
                # a pipe, which makes its repository when none is there and otherwise opens it. Never a file
                items.append({'host': h, 'kind': 'job-test', 'ref': ref, 'mode': 'apply', 'phase': 2,
                              'script': ('sf_payload=$(cat)\n' if ran else '')
                              + ''.join(f'{deploy.JOBBIN} init {j} --key-stdin < <(printf \'%s\\n\' "$sf_payload") || rc=1\n' for j in ran)
                              + ("sf_payload=''\n" if ran else '')
                              + ''.join(f'{deploy.JOBBIN} init {j} || rc=1\n' for j in made)
                              + ''.join(f'{deploy.JOBBIN} test {j} || rc=1\n' for j in remote) + 'exit ${rc:-0}\n',
                              **({'data': secretstore.stream(db, h, run_wants[h], token)} if ran else {})})
        for h in sorted(runners):
            retain = [s['id'] for s in sp if s['runner'] == h and s.get('retain_of')]
            if retain:
                items.append({'host': h, 'kind': 'job-test', 'ref': ref, 'mode': 'apply', 'phase': 3,
                              'script': ''.join(f'{deploy.JOBBIN} test {j} || rc=1\n' for j in retain) + 'exit ${rc:-0}\n'})
    return items


def record_confs(conn: Conn, host: str, written: list[dict], others: list[dict]) -> None:
    """After a deploy wrote job confs on host: what each allows of classical key exchange (pqallow), and the stored spec of each other
    job whose conf it wrote again, so it carries the key exchange that conf now says. The records of jobs that no longer run there go."""
    from . import pqallow
    for o in others:
        if 'conf' in o:
            try:
                row = conn.one('SELECT spec_json FROM jobs WHERE job_id = :j AND removed_at IS NULL', {'j': o['spec']['id']})
                if row:
                    stored = json.loads(row['spec_json'] or '{}')
                    stored.update({k: o['spec'].get(k) for _, f, _ in KEX_FIELDS for k in (f, f + '_until')}, kex_conf=1)
                    if isinstance(stored.get('backup'), dict):
                        stored['backup']['repo_kex'] = o['spec'].get('repo_kex')
                    conn.execute('UPDATE jobs SET spec_json = :s WHERE job_id = :j', {'s': json.dumps(stored), 'j': o['spec']['id']})
            except Exception:
                errlog.trace()
    for s in written + [o['spec'] for o in others if 'conf' in o]:
        pqallow.record(conn, 'job', s['id'], host, kex_destinations(s))
    # a job removed from its plan, or now run by another host, had its conf taken off here: its record goes with it
    try:
        pqallow.keep_only(conn, 'job', host, [r[0] for r in conn.all('SELECT job_id FROM jobs WHERE runner_host = :h AND removed_at IS NULL',
                                                                      {'h': host})])
    except Exception:
        errlog.trace()


def stale_confs(conn: Conn) -> list[dict]:
    """The deployed jobs whose conf was written before the post-quantum policy (no kex_conf in the stored spec) and whose ssh reaches
    another host, each with old_script: its runner still has the storageforge-job an earlier version installed (its job marker, pqallow.legacy),
    which passes no key exchange list, so its ssh takes OpenSSH's default, classical included. Without it, the runner got the new
    storageforge-job, which runs the conf strict and says so in the run log, but the conf could not be written again; unless an admin
    acknowledged the runner's marker instead (acknowledged): then no plan wrote storageforge-job there, and which one runs is what the admin
    checked. The crypto inventory says to plan them again either way."""
    from . import pqallow
    out = []
    try:
        rows = conn.all('SELECT job_id, name, runner_host, spec_json FROM jobs WHERE removed_at IS NULL ORDER BY job_id')
    except Exception:
        return []
    old = {e['host'].lower() for e in pqallow.legacy(conn) if e['kind'] == 'jobs'}
    acked = pqallow.acknowledged_jobs(conn) - old
    for jid, name, runner, spec_json in rows:
        try:
            s = json.loads(spec_json or '{}')
        except ValueError:
            continue
        if s.get('imported') or s.get('missing') or s.get('kex_conf'):
            continue
        if not s.get('local', True) or s.get('compressor') or s.get('repo_server'):
            out.append({'id': jid, 'name': name, 'runner': runner, 'old_script': (runner or '').lower() in old,
                        'acknowledged': (runner or '').lower() in acked})
    return out


def other_job_items(conn: Conn, plan: dict, chk: dict | None = None) -> list[tuple]:
    """For moves.check: (step id, item) for what deploying this plan's jobs does to the other jobs on the hosts it writes storageforge-job
    to. Each host's other jobs are listed once; a job whose destination offers classical key exchange only, which the policy now
    refuses, and a job whose conf cannot be written again, are said as warnings."""
    try:
        sp = specs(conn, plan, chk) if plan.get('steps') else []
    except Exception:
        return []
    seen, out = set(), []
    report_url = None
    try:
        from .alerts import get_setting
        report_url = get_setting(conn, 'report_url')
    except Exception:
        pass
    for s in sp:
        for h in (s['runner'], s['source'], s.get('compressor'), s.get('repo_server')):
            if not h or h in seen:
                continue
            seen.add(h)
            others = other_jobs(conn, h, {x['id'] for x in sp}, plan.get('id'), report_url)
            if not others:
                continue
            out.append((s['step'], {'level': 'note', 'text': f'deploying this writes storageforge-job on {h} again, and with it the confs of its other '
                                    f'jobs, with the key exchange decided now: {", ".join(o["spec"]["id"] for o in others)}'}))
            for o in others:
                j = o['spec']
                if 'error' in o:
                    out.append((s['step'], {'level': 'warn', 'text': f'job {j["id"]} on {h} will run strict: {o["error"]}, so its conf cannot be '
                                            'written again and it runs post-quantum only until its plan is deployed again'}))
                    continue
                for _, f, who in KEX_FIELDS:
                    dest = j.get(who)
                    if not dest or (f == 'src_kex' and j.get('local')) or j.get(f) == 'prefer':
                        continue
                    try:
                        st = pqpolicy.subject_state(conn, 'host', dest)
                    except Exception:
                        continue
                    if st['status'] == 'refused':
                        offer = ','.join(((st.get('offer') or {}).get('classical') or [])[:4])
                        out.append((s['step'], {'level': 'warn', 'text': f'job {j["id"]} on {h} reaches {dest}, which offers classical key exchange only '
                                                f'({offer}): with its conf written again under the strict policy it refuses at its first ssh. '
                                                + pqpolicy.REMEDY}))
    return out


# ── actions on one deployed job ─────────────────────────────────────
STATUS_FIELDS = ('id', 'state', 'paused', 'last', 'last_ok', 'verify', 'live', 'reports')

STATUS_PROBE_HEAD = r"""#!/bin/bash
set -uo pipefail
_ORIG_PATH=${PATH:-}
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ETC=/etc/storageforge VAR=/var/lib/storageforge
if ((EUID != 0)); then
  ETC=${STORAGEFORGE_JOB_ETC:-$ETC} VAR=${STORAGEFORGE_JOB_VAR:-$VAR}
  [[ -n ${STORAGEFORGE_JOB_ETC:-} ]] && PATH="$_ORIG_PATH:$PATH"
fi
jesc() { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/}; s=${s//$'\t'/ }; printf '%s' "$s"; }
probe_one() {
  local id=$1 want_j=${2:-0} f="$ETC/jobs/$1.conf"
  [[ -f $f ]] || return 0
  local t="sf-job-$id.timer" u="sf-job-$id.service"
  local meta method= dst= en act next uact usub upid clipid ures uexit ustart ustart_ep=0 pbytes=0 pf b st rl jlines=
  meta=$(METHOD= DST=; source "$f" 2>/dev/null; printf '%s\t%s\n' "$METHOD" "$DST") || true
  IFS=$'\t' read -r method dst <<<"$meta"
  en=$(systemctl is-enabled "$t" 2>/dev/null | head -1 || true); en=${en:-none}
  act=$(systemctl is-active "$t" 2>/dev/null | head -1 || true); act=${act:-none}
  next=$(systemctl show "$t" -p NextElapseUSecRealtime --value 2>/dev/null || true)
  uact=$(systemctl is-active "$u" 2>/dev/null | head -1 || true); uact=${uact:-none}
  usub=$(systemctl show "$u" -p SubState --value 2>/dev/null || true)
  upid=$(systemctl show "$u" -p MainPID --value 2>/dev/null || true); [[ $upid =~ ^[0-9]+$ ]] || upid=0
  ures=$(systemctl show "$u" -p Result --value 2>/dev/null || true)
  uexit=$(systemctl show "$u" -p ExecMainStatus --value 2>/dev/null || true); [[ $uexit =~ ^[0-9]+$ ]] || uexit=0
  ustart=$(systemctl show "$u" -p ExecMainStartTimestamp --value 2>/dev/null || true)
  [[ -n $ustart && $ustart != n/a ]] && ustart_ep=$(date -d "$ustart" +%s 2>/dev/null || echo 0)
  [[ $ustart_ep =~ ^[0-9]+$ ]] || ustart_ep=0
  clipid=$(pgrep -f "storageforge-job (run|bk-backup) $id($| )" 2>/dev/null | head -1 || true)
  [[ $clipid =~ ^[0-9]+$ ]] || clipid=0
  if [[ $method == archive && -n $dst ]]; then
    for pf in "$dst".sf-part.*; do
      [[ -f $pf ]] || continue
      b=$(stat -c %s -- "$pf" 2>/dev/null || echo 0)
      [[ $b =~ ^[0-9]+$ ]] && ((b > pbytes)) && pbytes=$b
    done
  fi
  if [[ -r "$VAR/jobs/$id/runs.jsonl" ]]; then
    while IFS= read -r rl; do
      [[ $rl == \{*\} ]] && printf 'SF-RUN %s\n' "$rl"
    done < <(tail -n 25 "$VAR/jobs/$id/runs.jsonl" 2>/dev/null || true)
  fi
  st=$(head -n 1 "$VAR/jobs/$id/state.json" 2>/dev/null || true)
  [[ $st == \{*\} ]] || st=null
  if ((want_j)) || [[ $uact == active || $uact == activating || $uact == failed ]]; then
    jlines=$(journalctl -u "$u" -n 25 --no-pager -o short-iso 2>/dev/null || true)
  fi
  printf 'SF-STATUS {"job":"%s","timer":"%s","active":"%s","next":"%s","unit_active":"%s","unit_sub":"%s","unit_pid":%s,"cli_pid":%s,"unit_result":"%s","unit_exit":%s,"unit_started":"%s","unit_started_epoch":%s,"part_bytes":%s,"state":%s,"journal":"%s"}\n' \
    "$id" "$(jesc "$en")" "$(jesc "$act")" "$(jesc "$next")" "$(jesc "$uact")" "$(jesc "$usub")" "$upid" "$clipid" "$(jesc "$ures")" "$uexit" "$(jesc "$ustart")" "$ustart_ep" "$pbytes" "$st" "$(jesc "${jlines:0:4000}")"
}
"""


def status_script(jids: list[str] | None = None, with_journal: bool = False) -> str:
    want = '1' if with_journal else '0'
    if jids is not None:
        checked = []
        for j in jids:
            if not JOB_RE.fullmatch(j or ''):
                raise ValueError('bad job id')
            checked.append(f'probe_one {j} {want}\n')
        return STATUS_PROBE_HEAD + ''.join(checked)
    return (STATUS_PROBE_HEAD +
            f'for cf in "$ETC"/jobs/*.conf; do [[ -e $cf ]] || continue; probe_one "$(basename "$cf" .conf)" {want}; done\n')


ACTIONS = {
    'run': lambda j: f'systemctl start --no-block sf-job-{j}.service && echo "started sf-job-{j}.service"',
    'dryrun': lambda j: f'exec {deploy.JOBBIN} dryrun {j}',
    'verify': lambda j: f'systemctl start --no-block sf-job-{j}-verify.service && echo "started the checksum verify"',
    'check': lambda j: f'systemctl start --no-block sf-job-{j}-verify.service && echo "started the repository check"',
    'pause': lambda j: f'for t in /etc/systemd/system/sf-job-{j}.timer /etc/systemd/system/sf-job-{j}-*.timer; do '
                       f'[ -e "$t" ] && systemctl disable --now "$(basename "$t")" && echo "paused $(basename "$t")"; done; true',
    'resume': lambda j: f'for t in /etc/systemd/system/sf-job-{j}.timer /etc/systemd/system/sf-job-{j}-*.timer; do '
                        f'[ -e "$t" ] && systemctl enable --now "$(basename "$t")" && echo "resumed $(basename "$t")"; done; true',
    'cutover': lambda j: f'exec {deploy.JOBBIN} cutover {j}',
    'log': lambda j: f'journalctl -u "sf-job-{j}*" -n 300 --no-pager -o short-iso 2>&1 || true',
    'snapshots': lambda j: f'exec {deploy.JOBBIN} snapshots {j}',
    'dedupe': lambda j: f'systemctl start --no-block sf-job-{j}-dedupe.service && echo "started duperemove"',
    'status': lambda j: status_script([j], with_journal=True),
}


def get(conn: Conn, jid: str) -> dict:
    if not JOB_RE.fullmatch(jid or ''):
        raise ValueError('bad job id')
    rows = conn.all("""SELECT job_id, plan_id, step_id, name, method, runner_host, source_host, schedule, spec_json, paused,
                              deployed_at, removed_at FROM jobs WHERE job_id = :j""", {'j': jid})
    if not rows:
        raise LookupError(f'no deployed job {jid}')
    r = rows[0]
    return {'id': r[0], 'plan_id': r[1], 'step': r[2], 'name': r[3], 'method': r[4], 'runner': r[5], 'source': r[6],
            'schedule': r[7], 'spec': json.loads(r[8] or '{}'), 'paused': bool(r[9]), 'deployed_at': r[10], 'removed_at': r[11]}


def _mark_starting(conn: Conn, jid: str, started_at: int) -> None:
    """Record an immediate starting state when triggering a run, without overwriting a real event already emitted for it."""
    cur = conn.all('SELECT at FROM job_state WHERE job_id = :j', {'j': jid})
    if cur and (cur[0][0] or 0) >= started_at:
        return
    latest_run = conn.scalar('SELECT max(coalesce(finished_at, started_at)) FROM job_runs WHERE job_id = :j', {'j': jid}) or 0
    if latest_run >= started_at:
        return
    ingest_state(conn, {'job': jid, 'run': str(uuid.uuid4()), 'state': 'starting', 'started_at': started_at,
                        'detail': 'waiting for runner', 'at': started_at})


def action(db, conn: Conn, jid: str, verb: str, actor: str) -> dict:
    j = get(conn, jid)
    if backadopt.is_import(j):         # a restic, Borg or Kopia backup the host runs as it set it up (BK-12)
        return backadopt.action(db, conn, j, verb, actor)
    if snapjobs.is_imported(j):
        return snapjobs.action(db, conn, j, verb, actor)
    if verb not in ACTIONS:
        raise ValueError(f'unknown action {verb}')
    if verb == 'status':
        res = deploy.run(db, j['runner'], status_script([jid], with_journal=True), kind='job-action',
                         ref=f'{jid}:status', mode='report', actor=actor, timeout=30)
        if res.get('status') == 'ok':
            rec = reconcile_host_status(conn, j['runner'], res.get('output') or '')
            res['output'] = rec['formatted'].get(jid) or f'No configuration file /etc/storageforge/jobs/{jid}.conf found on {j["runner"]}.'
            res['ingested'] = rec['ingested']
            updated = next((x for x in overview(conn) if x['id'] == jid), None)
            if updated:
                res['job'] = {k: updated[k] for k in STATUS_FIELDS}
        return res
    if verb == 'cutover' and j['method'] != 'move':
        raise ValueError('only move jobs cut over')
    if verb == 'dedupe' and not j['spec'].get('extent_dedup'):
        raise ValueError('this job has no extent dedup')
    if verb == 'check' and j['method'] != 'backup':
        raise ValueError('only a backup job checks a repository: verify compares a copy with its source')
    if j['method'] == 'backup' and verb == 'snapshots':
        return _backup_snapshots(db, j, actor)
    started_at = int(time.time())
    if run_mode(j['spec']) and (verb in backupjobs.SCRIPTS or verb == 'check'):     # the key comes with each of these, released for this person's request
        res = backupjobs.start(db, conn, j, 'verify' if verb == 'check' else verb, actor, secretstore.presented_token())
        if verb == 'run' and res.get('status') == 'ok':
            _mark_starting(conn, jid, started_at)
        return res
    res = deploy.run(db, j['runner'], ACTIONS[verb](jid), kind='job-action', ref=f'{jid}:{verb}', mode='apply',
                     actor=actor, timeout=600)
    if verb == 'run' and res.get('status') == 'ok':
        _mark_starting(conn, jid, started_at)
    snapjobs.after_action(conn, jid, verb, res)
    return res


def _key_in(db, j: dict) -> tuple[str, object]:
    """What a listing or a restore of a backup job whose key is released at each run takes: the --key-stdin word, and the signed run's
    stdin carrying the key and the credentials, released for this person's request as its run and check are (backupjobs.wants). Nothing
    for any other job."""
    if not run_mode(j['spec']):
        return '', None
    return ' --key-stdin', secretstore.stream(db, j['runner'], backupjobs.wants(j['spec']), secretstore.presented_token())


def _backup_snapshots(db, j: dict, actor: str) -> dict:
    """A backup job's own snapshots, newest first, read from the JSON its tool printed on the host (backuptools.parse_snapshots): each
    with the id browse and restore take as its name, and a label to show (restic's short id)."""
    kin, data = _key_in(db, j)
    res = deploy.run(db, j['runner'], ACTIONS['snapshots'](j['id']) + kin, kind='job-action', ref=f'{j["id"]}:snapshots', mode='apply',
                     actor=actor, timeout=600, data=data)
    if res['status'] == 'ok':
        tool = j['spec']['backup']['tool']
        src = j['spec']['backup'].get('src')
        res['snapshots'] = [{**s, 'name': s['id'], 'label': s['id'][:8] if tool == 'restic' else s['id']}
                            for s in backuptools.parse_snapshots(tool, res['output'], src=src)]
    return res


def _backup_args(j: dict, snapshot: str, rel: str) -> dict:
    """Checks a browse or restore of a backup job: the snapshot id has its tool's shape (a Borg archive is one of this job's), and the path
    stays inside the folder. Returns the job's adapter settings."""
    bk = j['spec']['backup']
    if j['spec'].get('retain_of'):
        raise ValueError(f'this job only applies the retention of {j["spec"]["retain_of"]}: browse and restore from that job')
    tool = bk['tool']
    if not backuptools.SNAPSHOT_ID[tool].fullmatch(snapshot or ''):
        raise ValueError(f'bad {tool} snapshot id')
    if tool == 'borg' and not snapshot.startswith(f'sf-{j["id"]}.'):
        raise ValueError(f'{snapshot} is not an archive of job {j["id"]}')
    rel = rel or ''
    if '..' in rel.split('/') or rel.startswith('/') or '\n' in rel or '\0' in rel:
        raise ValueError('bad path')
    return bk


def browse(db, conn: Conn, jid: str, snapshot: str, rel: str, actor: str) -> dict:
    j = get(conn, jid)
    if backadopt.is_import(j):
        return backadopt.browse(db, conn, j, snapshot, rel, actor)
    if snapjobs.is_imported(j):
        return snapjobs.browse(db, conn, j, snapshot, rel, actor)
    if j['method'] == 'backup':
        bk = _backup_args(j, snapshot, rel)
        kin, data = _key_in(db, j)
        res = deploy.run(db, j['runner'], f'exec {deploy.JOBBIN} ls {jid} {shlex.quote(snapshot)} {shlex.quote(rel)}{kin}',
                         kind='job-action', ref=f'{jid}:ls', mode='apply', actor=actor, timeout=120, data=data)
        inside = bk['src'].rstrip('/') + '/' + rel.strip('/') if rel.strip('/') else bk['src']
        return {'job': jid, 'snapshot': snapshot, 'path': rel, 'entries': backuptools.parse_listing(bk['tool'], res['output'], inside),
                'error': None if res['status'] == 'ok' else res['output'][-500:]}
    _snap_args(snapshot, rel)
    res = deploy.run(db, j['runner'], f'exec {deploy.JOBBIN} ls {jid} {shlex.quote(snapshot)} {shlex.quote(rel)}',
                     kind='job-action', ref=f'{jid}:ls', mode='apply', actor=actor, timeout=120)
    return {'job': jid, 'snapshot': snapshot, 'path': rel, 'entries': snapjobs.parse_entries(res['output']),
            'error': None if res['status'] == 'ok' else res['output'][-500:]}


def _snap_args(snapshot: str, rel: str):
    if not re.fullmatch(r'[a-z]+\.\d+', snapshot or ''):
        raise ValueError('bad snapshot name')
    if '..' in (rel or '') or (rel or '').startswith('/') or '\n' in (rel or ''):
        raise ValueError('bad path')


def restore_target(conn: Conn, jid: str, snapshot: str, rel: str) -> tuple[dict, str, str]:
    """Checks a restore request: (job, target, parent folder). The target is new: <original>.restored-<time>."""
    j = get(conn, jid)
    if backadopt.is_import(j):
        return (j, *backadopt.restore_target(j, snapshot, rel))
    if snapjobs.is_imported(j):
        return (j, *snapjobs.restore_target(j, snapshot, rel))
    if j.get('method') == 'backup':
        _backup_args(j, snapshot, rel)
    else:
        _snap_args(snapshot, rel)
    if not rel:
        raise ValueError('pick a file or folder to restore')
    src = j['spec'].get('src') or ''
    parent = (src.rstrip('/') + '/' + rel).rsplit('/', 1)[0]
    return j, f'{src.rstrip("/")}/{rel}.restored-{time.strftime("%Y%m%d-%H%M%S")}', parent


def restore(db, conn: Conn, jid: str, snapshot: str, rel: str, actor: str, gid: str | None = None,
            target: str | None = None) -> dict:
    """Copy rel from a snapshot back to the source host, beside the original: <original>.restored-<time>/<name>."""
    j, made, parent = restore_target(conn, jid, snapshot, rel)
    target = target or made
    if backadopt.is_import(j):
        return {**backadopt.restore(db, j, snapshot, rel, target, actor, gid), 'parent': parent}
    if snapjobs.is_imported(j):
        return {**snapjobs.restore(db, j, snapshot, rel, target, actor, gid), 'parent': parent}
    q = shlex.quote
    if j.get('method') == 'backup':     # the tool restores on the host that holds the folder, which runs the job: one signed run
        kin, data = _key_in(db, j)
        res = deploy.run(db, j['runner'], f'exec {deploy.JOBBIN} restore {jid} {q(snapshot)} {q(rel)} {q(target)}{kin}', kind='restore',
                         ref=jid, mode='apply', actor=actor, group_id=gid, timeout=6 * 3600, data=data)
        return {**res, 'target': target, 'parent': parent, 'note': 'on an SELinux host, run restorecon -R on the restored folder'}
    pack = f'exec {deploy.JOBBIN} pack {jid} {q(snapshot)} {q(rel)}'
    unpack = f'exec {deploy.JOBBIN} unpack {jid} {q(target)}'
    gid = gid or uuid.uuid4().hex
    if j['runner'] == j['source']:
        # pack's stderr starts with the size (for the UI's progress), then holds why it failed, if it did
        res = deploy.run(db, j['runner'], f'set -o pipefail\ne=$(mktemp); trap \'rm -f "$e"\' EXIT\n'
                                          f'{deploy.JOBBIN} pack {jid} {q(snapshot)} {q(rel)} 2>"$e" | '
                                          f'{deploy.JOBBIN} unpack {jid} {q(target)}; rc=$?\n'
                                          'if ((rc)); then sed \'1{/^[0-9]*$/d}\' "$e" >&2; fi; exit $rc',
                         kind='restore', ref=jid, mode='apply', actor=actor, group_id=gid, timeout=6 * 3600)
    else:
        with deploy.raw(db, j['runner'], pack, kind='restore-pack', ref=jid, actor=actor, group_id=gid) as p:
            res = deploy.run(db, j['source'], unpack, kind='restore', ref=jid, mode='apply', actor=actor, group_id=gid,
                             data=iter(lambda: p.stdout.read(1 << 16), b''), timeout=6 * 3600)
        if p.returncode:     # the runner could not pack it: say why, not just that the source got no archive
            why = '\n'.join(l for l in b''.join(p.errors).decode('utf-8', 'replace').splitlines() if not l.isdigit())
            res = {**res, 'status': 'failed', 'output': f'{res.get("output") or ""}\non {j["runner"]}: {why}'.strip()}
    return {**res, 'target': target, 'parent': parent, 'note': 'on an SELinux host, run restorecon -R on the restored folder: copies carry no labels'}


# ── run reports and history ─────────────────────────────────────────
def job_for_token(conn: Conn, token: str) -> str | None:
    if not token or len(token) > 200:
        return None
    return conn.scalar('SELECT job_id FROM jobs WHERE token_hash = :h AND removed_at IS NULL', {'h': token_hash(token)})


def ingest(conn: Conn, r: dict, via: str) -> bool:
    """One run line from storageforge-job. Returns False for a duplicate."""
    run_uuid, jid = str(r.get('run') or ''), str(r.get('job') or '')
    if not UUID_RE.fullmatch(run_uuid) or not JOB_RE.fullmatch(jid):
        raise ValueError('bad run report')
    if conn.scalar('SELECT count(*) FROM job_runs WHERE run_uuid = :u', {'u': run_uuid}):
        return False

    def num(k):
        try:
            return int(r.get(k) or 0)
        except (TypeError, ValueError, OverflowError):
            return 0
    if max(num('start'), num('end')) > time.time() + 600:      # a forged "ok" dated ahead would hide real failures
        raise ValueError('run times are in the future')
    conn.execute("""INSERT INTO job_runs (run_uuid, job_id, kind, level, started_at, finished_at, exit_code, bytes, files,
                                          message, via, received_at)
                    VALUES (:u, :j, :k, :l, :s, :e, :rc, :b, :f, :m, :v, :t)""",
                 {'u': run_uuid, 'j': jid, 'k': str(r.get('kind') or 'run')[:20], 'l': str(r.get('level') or '')[:20] or None,
                  's': num('start'), 'e': num('end') or None, 'rc': num('rc'), 'b': num('bytes'), 'f': num('files'),
                  'm': str(r.get('message') or '')[:2000], 'v': via, 't': int(time.time())})
    return True


def ingest_state(conn: Conn, r: dict) -> None:
    """A running job's latest state event: one row per job, replaced each time. Advisory: runs are what count."""
    jid, run_uuid = str(r.get('job') or ''), str(r.get('run') or '')
    if not JOB_RE.fullmatch(jid) or not UUID_RE.fullmatch(run_uuid):
        raise ValueError('bad state event')

    def opt_int(k: str) -> int | None:
        v = r.get(k)
        return None if v is None or v == '' else max(0, int(v))

    try:
        pct = None if r.get('percent') is None else max(0, min(int(r['percent']), 100))
        ratio = max(0.0, min(float(r.get('dedup_ratio') or 0), 1.0))
        at = int(r.get('at') or 0)
        sent = opt_int('bytes')
        total = opt_int('total_bytes')
        if total is not None and total <= 0:
            total = None
        started = opt_int('started_at')
        if started is not None and started <= 0:
            started = None
    except (TypeError, ValueError, OverflowError):
        raise ValueError('bad state event') from None
    now = int(time.time())
    if at > now + 600 or (started and started > now + 600):
        raise ValueError('state time is in the future')
    row = {'j': jid, 'u': run_uuid, 's': str(r.get('state') or '')[:20], 'p': pct, 'sp': str(r.get('speed') or '')[:30],
           'b': sent, 'tb': total, 'st': started, 'dt': str(r.get('detail') or '')[:400], 'd': ratio,
           'rt': str(r.get('route') or '')[:10], 'n': str(r.get('node') or '')[:255], 'a': at, 't': now}
    conn.execute("""INSERT INTO job_state (job_id, run_uuid, state, percent, speed, bytes, total_bytes, started_at, detail,
                                           dedup_ratio, route, node, at, received_at)
                    VALUES (:j, :u, :s, :p, :sp, :b, :tb, :st, :dt, :d, :rt, :n, :a, :t)
                    ON CONFLICT (job_id) DO UPDATE SET run_uuid = excluded.run_uuid, state = excluded.state,
                        percent = excluded.percent, speed = excluded.speed, bytes = excluded.bytes,
                        total_bytes = CASE WHEN excluded.run_uuid = job_state.run_uuid
                                           THEN coalesce(excluded.total_bytes, job_state.total_bytes)
                                           ELSE excluded.total_bytes END,
                        started_at = CASE WHEN excluded.run_uuid = job_state.run_uuid
                                          THEN coalesce(excluded.started_at, job_state.started_at)
                                          ELSE excluded.started_at END,
                        detail = excluded.detail, dedup_ratio = excluded.dedup_ratio,
                        route = excluded.route, node = excluded.node, at = excluded.at, received_at = excluded.received_at
                    WHERE excluded.at > job_state.at OR (excluded.at = job_state.at AND
                       (excluded.run_uuid <> job_state.run_uuid OR job_state.state NOT IN ('finished', 'failed')))""", row)


def ingest_scan(conn: Conn, host: str, text: str) -> int:
    """Run and state lines a scan read from /var/lib/storageforge/jobs/*/{runs.jsonl,state.json}: the fallback when reports could not post."""
    mine = {r[0] for r in conn.all('SELECT job_id FROM jobs WHERE lower(runner_host) = lower(:h)', {'h': host})}
    n = 0
    for r in jsonl_dicts(text):
        if isinstance(r.get('job'), str) and r['job'] in mine:
            try:
                if r.get('event') == 'sync':
                    ingest_state(conn, r)
                else:
                    n += ingest(conn, r, 'scan')
            except ValueError:
                pass
    return n


def _fmt_bytes(n: int | None) -> str:
    val = float(n or 0)
    if val <= 0:
        return '0 B'
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if val < 1024 or unit == 'TiB':
            return f'{int(val)} B' if unit == 'B' else f'{val:.1f} {unit}'
        val /= 1024
    return f'{val:.1f} TiB'


def _fmt_rate(bps: float) -> str:
    if bps <= 0:
        return ''
    if bps >= 1 << 30:
        return f'{bps / (1 << 30):.2f} GB/s'
    if bps >= 1 << 20:
        return f'{bps / (1 << 20):.1f} MB/s'
    if bps >= 1 << 10:
        return f'{bps / (1 << 10):.0f} KB/s'
    return f'{int(bps)} B/s'


def _format_status_report(st: dict, host: str, name: str, last_run: dict | None) -> str:
    jid = st.get('job') or ''
    uact = st.get('unit_active') or 'none'
    usub = st.get('unit_sub') or ''
    upid = int(st.get('unit_pid') or 0)
    clipid = int(st.get('cli_pid') or 0)
    pid = upid or clipid
    ustart = st.get('unit_started') or ''
    ures = st.get('unit_result') or ''
    uexit = int(st.get('unit_exit') or 0)
    lines = [f'{name} ({jid}) on {host}']
    svc_bits = [uact + (f' ({usub})' if usub and usub != uact else '')]
    if pid:
        svc_bits.append(f'PID {pid}')
    if ustart and ustart != 'n/a':
        svc_bits.append(f'started {ustart}')
    if uact not in ('active', 'activating') and (ures or uexit):
        svc_bits.append(f'result={ures or "done"} (exit {uexit})')
    lines.append('  service: ' + ' · '.join(svc_bits))
    timer = st.get('timer') or 'none'
    tact = st.get('active') or 'none'
    tnext = st.get('next') or ''
    lines.append(f'  timer:   {timer} ({tact})' + (f' · next {tnext}' if tnext and tnext != 'n/a' else ''))
    raw_st = st.get('state') if isinstance(st.get('state'), dict) else {}
    pbytes = int(st.get('part_bytes') or 0)
    b = max(int(raw_st.get('bytes') or 0), pbytes)
    if uact in ('active', 'activating') or clipid > 0:
        prog = [raw_st.get('state') or 'running']
        if raw_st.get('percent') is not None:
            prog.append(f'{raw_st["percent"]}%')
        if b > 0:
            prog.append(f'{_fmt_bytes(b)} written')
        if raw_st.get('speed'):
            prog.append(str(raw_st['speed']))
        if raw_st.get('detail'):
            prog.append(str(raw_st['detail']))
        lines.append('  live:    ' + ' · '.join(prog))
    if last_run:
        res_lbl = 'ok' if last_run['rc'] == 0 else f'exit {last_run["rc"]}'
        lines.append(f'  last:    {res_lbl}' + (f' · {_fmt_bytes(last_run["bytes"])}' if last_run.get('bytes') else '') +
                     (f' — {last_run["message"]}' if last_run.get('message') else ''))
    journal = (st.get('journal') or '').strip()
    if journal:
        lines.append('\nRecent journal (sf-job-' + jid + '.service):')
        lines.extend('  ' + ln for ln in journal.splitlines()[-25:])
    return '\n'.join(lines)


def reconcile_host_status(conn: Conn, host: str, output: str, now: int | None = None) -> dict:
    """Ingest missed runs.jsonl rows and reconcile job_state with live systemd unit state on runner host."""
    now = int(now or time.time())
    mine = {r[0]: {'method': r[1], 'name': r[2]}
            for r in conn.all('SELECT job_id, method, name FROM jobs WHERE lower(runner_host) = lower(:h) AND removed_at IS NULL', {'h': host})}
    ingested = 0
    statuses: list[dict] = []
    for line in (output or '').splitlines():
        if line.startswith('SF-RUN '):
            try:
                r = json.loads(line[7:])
            except ValueError:
                continue
            if isinstance(r, dict) and r.get('job') in mine:
                try:
                    ingested += int(ingest(conn, r, 'status'))
                except ValueError:
                    pass
        elif line.startswith('SF-STATUS '):
            try:
                st = json.loads(line[10:])
            except ValueError:
                continue
            if isinstance(st, dict) and st.get('job') in mine:
                statuses.append(st)

    formatted: dict[str, str] = {}
    for st in statuses:
        jid = st['job']
        info = mine[jid]
        uact = str(st.get('unit_active') or 'none')
        upid = int(st.get('unit_pid') or 0)
        clipid = int(st.get('cli_pid') or 0)
        running = uact in ('active', 'activating', 'reloading') or clipid > 0
        cur_rows = conn.dicts('SELECT run_uuid, state, percent, speed, bytes, total_bytes, started_at, detail, at '
                              'FROM job_state WHERE job_id = :j', {'j': jid})
        cur = cur_rows[0] if cur_rows else None
        if running:
            raw_st = st.get('state') if isinstance(st.get('state'), dict) else {}
            if raw_st.get('state') in ('finished', 'failed'):
                raw_st = {}
            cand_uuid = str(raw_st.get('run') or '')
            if not UUID_RE.fullmatch(cand_uuid) or conn.scalar('SELECT count(*) FROM job_runs WHERE run_uuid = :u', {'u': cand_uuid}):
                cand_uuid = (cur['run_uuid'] if cur and cur['state'] not in ('finished', 'failed')
                             and not conn.scalar('SELECT count(*) FROM job_runs WHERE run_uuid = :u', {'u': cur['run_uuid']})
                             else str(uuid.uuid4()))
            pbytes = int(st.get('part_bytes') or 0)
            bytes_now = max(int(raw_st.get('bytes') or 0), pbytes)
            speed = str(raw_st.get('speed') or '')
            if not speed and cur and cur['run_uuid'] == cand_uuid and bytes_now > int(cur.get('bytes') or 0):
                dt = now - int(cur.get('at') or now)
                if 0 < dt <= 600:
                    speed = _fmt_rate((bytes_now - int(cur.get('bytes') or 0)) / dt)
            ustart_ep = int(st.get('unit_started_epoch') or 0)
            if ustart_ep > now + 600:
                ustart_ep = 0
            started_ep = (int(raw_st.get('started_at') or 0) or ustart_ep or
                          (int(cur.get('started_at') or cur.get('at') or now) if cur and cur['run_uuid'] == cand_uuid else now))
            pid = upid or clipid
            state_name = str(raw_st.get('state') or ('archiving' if info['method'] == 'archive' else 'transferring' if pid else 'starting'))
            detail = str(raw_st.get('detail') or (f'running on {host}' + (f' (PID {pid})' if pid else '')))
            raw_st = {**raw_st, 'state': state_name, 'bytes': bytes_now, 'speed': speed, 'detail': detail}
            st['state'] = raw_st
            try:
                ingest_state(conn, {
                    'job': jid, 'run': cand_uuid, 'state': state_name,
                    'percent': raw_st.get('percent'), 'speed': speed,
                    'bytes': bytes_now, 'total_bytes': raw_st.get('total_bytes'),
                    'started_at': started_ep, 'detail': detail,
                    'dedup_ratio': raw_st.get('dedup_ratio') or 0,
                    'route': raw_st.get('route') or '', 'node': raw_st.get('node') or '',
                    'at': now,
                })
            except ValueError:
                pass
        else:
            ustart_ep = int(st.get('unit_started_epoch') or 0)
            uexit = int(st.get('unit_exit') or 0)
            ures = str(st.get('unit_result') or '')
            if (uact == 'failed' or uexit != 0 or ures not in ('', 'success')) and 0 < ustart_ep <= now + 60:
                has_run = conn.scalar('SELECT count(*) FROM job_runs WHERE job_id = :j AND started_at >= :s',
                                      {'j': jid, 's': ustart_ep - 10})
                if not has_run:
                    syn_uuid = str(uuid.uuid5(uuid.NAMESPACE_OID, f'sf-unit-fail:{jid}:{ustart_ep}:{uexit}:{ures}'))
                    jtail = ' | '.join(ln.strip() for ln in (st.get('journal') or '').splitlines() if ln.strip())[-500:]
                    msg = f'service stopped ({ures or uact}, exit {uexit or 1})' + (f': {jtail}' if jtail else '')
                    try:
                        ingested += int(ingest(conn, {'run': syn_uuid, 'job': jid, 'kind': 'run', 'start': ustart_ep,
                                                      'end': max(ustart_ep, now), 'rc': uexit or 1, 'bytes': 0, 'files': 0,
                                                      'message': msg}, 'status'))
                    except ValueError:
                        pass
            if cur and (uact in ('inactive', 'failed', 'deactivating') or now - int(cur.get('at') or 0) >= 15):
                conn.execute('DELETE FROM job_state WHERE job_id = :j', {'j': jid})

        last_rows = runs(conn, jid, 1)
        formatted[jid] = _format_status_report(st, host, info['name'], last_rows[0] if last_rows else None)

    return {'ingested': ingested, 'statuses': statuses, 'formatted': formatted}


def refresh_status(db, conn: Conn, actor: str, jid: str | None = None) -> dict:
    """Poll ready runner host(s) for live unit state, partial archive bytes, and unposted runs.jsonl records."""
    by_host: dict[str, list[str]] = {}
    if jid:
        j = get(conn, jid)
        if not backadopt.is_import(j) and not snapjobs.is_imported(j):
            by_host[j['runner']] = [jid]
    else:
        for row_jid, runner, spec_json in conn.all('SELECT job_id, runner_host, spec_json FROM jobs WHERE removed_at IS NULL ORDER BY job_id'):
            s = json.loads(spec_json or '{}')
            if not s.get('imported') and runner:
                by_host.setdefault(runner, []).append(row_jid)
    checked, skipped, errors = [], [], {}
    total_ingested = 0
    for host, host_jids in sorted(by_host.items()):
        if not deploy.ready(conn, host):
            skipped.append(host)
            continue
        res = deploy.run(db, host, status_script(host_jids, with_journal=bool(jid)), kind='job-action',
                         ref=f'{jid}:status' if jid else 'jobs:refresh', mode='report', actor=actor, timeout=30)
        if res.get('status') == 'ok':
            checked.append(host)
            rec = reconcile_host_status(conn, host, res.get('output') or '')
            total_ingested += rec['ingested']
        else:
            errors[host] = (res.get('output') or res.get('status') or 'failed')[-300:]
    return {'jobs': [{key: x[key] for key in STATUS_FIELDS} for x in overview(conn)],
            'checked': checked, 'skipped': skipped, 'errors': errors, 'ingested': total_ingested}


# ── controller startup & periodic catch-up after downtime ───────────
_catchup_lock = threading.Lock()
_startup_pending: set[str] = set()
_last_catchup: dict[str, float] = {}
CATCHUP_COOLDOWN = 300

CATCHUP_TAIL = r"""echo '@@tasks'; for f in "$VAR"/tasks/*.last "$VAR"/tasks/runs.jsonl; do [[ -r $f ]] && tail -n 50 "$f"; done
echo '@@schedules'; for f in "$VAR"/scheduler/*/runs.jsonl; do [[ -r $f ]] && tail -n 50 "$f"; done
echo '@@runs'; [[ -r "$VAR/run/runs.jsonl" ]] && tail -n 100 "$VAR/run/runs.jsonl"
echo '@@secevents'; [[ -r "$VAR/security/events.tsv" ]] && tail -n 200 "$VAR/security/events.tsv"
true
"""

SCAN_CATCHUP_SH = r"""VAR=${STORAGEFORGE_JOB_VAR:-/var/lib/storageforge}
echo '@@jobs'; for f in "$VAR"/jobs/*/runs.jsonl "$VAR"/jobs/*/state.json; do [ -r "$f" ] && tail -n 50 "$f"; done
echo '@@units'; if command -v systemctl >/dev/null 2>&1; then
  for d in "$VAR"/jobs/*/; do [ -d "$d" ] || continue; j=$(basename "$d")
    printf '%s\t%s\n' "$j" "$(systemctl is-active "sf-job-$j.service" 2>/dev/null | head -n 1)"; done
fi
echo '@@tasks'; for f in "$VAR"/tasks/*.last "$VAR"/tasks/runs.jsonl; do [ -r "$f" ] && tail -n 50 "$f"; done
echo '@@schedules'; for f in "$VAR"/scheduler/*/runs.jsonl; do [ -r "$f" ] && tail -n 50 "$f"; done
echo '@@runs'; [ -r "$VAR/run/runs.jsonl" ] && tail -n 100 "$VAR/run/runs.jsonl"
echo '@@secevents'; [ -r "$VAR/security/events.tsv" ] && tail -n 200 "$VAR/security/events.tsv"
true
"""


def forget_catchup() -> None:
    """Tests only: reset remembered catch-up timestamps and pending hosts."""
    with _catchup_lock:
        _startup_pending.clear()
        _last_catchup.clear()


def catchup_script(jids: list[str] | None = None) -> str:
    return status_script(jids, with_journal=False) + CATCHUP_TAIL


def _split_catchup_sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {'head': []}
    cur = 'head'
    for line in (text or '').splitlines():
        if line in ('@@jobs', '@@units', '@@tasks', '@@schedules', '@@runs', '@@secevents'):
            cur = line[2:]
            sections.setdefault(cur, [])
        else:
            sections.setdefault(cur, []).append(line)
    return {k: '\n'.join(v) for k, v in sections.items()}


def _catchup_targets(conn: Conn, startup: bool, now: int) -> tuple[list[str], dict[str, list[str]]]:
    """Hosts needing reconciliation after controller restart or when a job goes silent without report_url."""
    from . import alerts
    by_host: dict[str, list[str]] = {}
    for row_jid, runner, spec_json in conn.all('SELECT job_id, runner_host, spec_json FROM jobs WHERE removed_at IS NULL ORDER BY job_id'):
        if not runner:
            continue
        h = deploy.canonical(conn, runner)
        s = json.loads(spec_json or '{}')
        if not s.get('imported'):
            by_host.setdefault(h, []).append(row_jid)

    devices = {x.lower() for row in conn.all('SELECT name, address FROM network_devices') for x in row if x}
    if startup:
        raw_hosts = set(by_host.keys())
        for (h,) in conn.all('SELECT DISTINCT runner_host FROM jobs WHERE removed_at IS NULL AND runner_host IS NOT NULL'):
            raw_hosts.add(deploy.canonical(conn, h))
        for (h,) in conn.all('SELECT DISTINCT host FROM schedules WHERE host IS NOT NULL'):
            raw_hosts.add(deploy.canonical(conn, h))
        for (h,) in conn.all("SELECT DISTINCT host FROM deployed WHERE kind = 'tasks' AND host IS NOT NULL"):
            raw_hosts.add(deploy.canonical(conn, h))
        for (h,) in conn.all("SELECT DISTINCT host FROM deploy_runs WHERE confirmed_at IS NULL AND status = 'failed' "
                             "AND output LIKE '%interrupted by restart%' AND host IS NOT NULL"):
            raw_hosts.add(deploy.canonical(conn, h))
        with _catchup_lock:
            for h in raw_hosts:
                if h and h.lower() not in devices:
                    _startup_pending.add(h)

    periodic: set[str] = set()
    for (runner,) in conn.all("""SELECT DISTINCT j.runner_host FROM job_state s JOIN jobs j ON j.job_id = s.job_id
                                 WHERE j.removed_at IS NULL AND j.plan_id IS NOT NULL
                                   AND s.state NOT IN ('finished', 'failed') AND s.at <= :cut""", {'cut': now - 90}):
        if runner:
            periodic.add(deploy.canonical(conn, runner))

    report_url = alerts.get_setting(conn, 'report_url')
    if not report_url:
        for j in overview(conn, now=now):
            if j['imported'] or j['paused'] or not j['period'] or not j['runner']:
                continue
            last_ts = ((j['last'] or {}).get('end') or (j['last'] or {}).get('start') or j['deployed_at'] or 0)
            if now - last_ts >= j['period']:
                periodic.add(deploy.canonical(conn, j['runner']))

    with _catchup_lock:
        targets = sorted(_startup_pending)
        for h in sorted(periodic):
            if h not in targets and h.lower() not in devices and now - _last_catchup.get(h, 0) >= CATCHUP_COOLDOWN:
                targets.append(h)
    return targets, by_host


def _scan_catchup_host(db, conn: Conn, host: str, now: int) -> int:
    """Lightweight read-only SSH catch-up when a host has scan access in the vault rather than root deploy access."""
    from . import confirm, hostpaths, runner, scansign, security, sshcerts
    from .remote import Transport
    from .vault import AuditLog, NoBinding, Vault

    addr = runner.connect_address(conn, host)
    with Vault(db, conn).unlock() as vault:
        try:
            b = vault.resolve(addr, 'scan')
        except NoBinding:
            try:
                b = vault.resolve(addr, 'checksum')
            except NoBinding:
                return -1
        audit = AuditLog(db, conn, vault.audit_key)
        t = None
        try:
            with sshcerts.login_options(vault, address=addr, binding=b, purpose='scan', actor='system', audit_log=audit) as cert, \
                    runner.ephemeral_agent(runner._for_scans(vault.decrypt_key(b.key_id))) as sock:
                t = hostpaths.open_transport(conn, Transport, host=addr, port=b.port, what='catch-up', audit=audit, log=errlog.say,
                                             user=b.user, agent_sock=sock, extra_opts=cert, known_hosts=str(runner.known_hosts_path()), isolated=True)
                t.signing = scansign.for_scan(conn, addr, b.port, str(runner.known_hosts_path()))
                out = t.run(SCAN_CATCHUP_SH, timeout=25)
        except Exception as exc:
            audit.append('system', 'ssh.catchup', 'failed', addr, b.fingerprint, {'error': str(exc)[:300]})
            raise
        finally:
            if t:
                t.close()
        audit.append('system', 'ssh.catchup', 'ok', addr, b.fingerprint, {'host': host})

    sec = _split_catchup_sections(out)
    changed = ingest_scan(conn, host, sec.get('jobs', ''))
    mine = {r[0] for r in conn.all('SELECT job_id FROM jobs WHERE lower(runner_host) = lower(:h) AND removed_at IS NULL', {'h': host})}
    for ln in (sec.get('units') or '').splitlines():
        parts = ln.split('\t')
        if len(parts) != 2 or parts[0] not in mine:
            continue
        jid, uact = parts[0], parts[1].strip()
        if uact in ('inactive', 'failed', 'deactivating'):
            conn.execute('DELETE FROM job_state WHERE job_id = :j AND at <= :cut', {'j': jid, 'cut': now - 5})
        elif uact in ('active', 'activating'):
            conn.execute('UPDATE job_state SET at = :now, received_at = :now WHERE job_id = :j AND state NOT IN (\'finished\', \'failed\')',
                         {'now': now, 'j': jid})
    summary = confirm.ingest_scan(db, conn, host, sec.get('runs', ''), sec.get('tasks', ''), sec.get('schedules', ''))
    changed += summary.get('confirmed', 0) + summary.get('tasks', 0) + summary.get('schedules', 0)
    if sec.get('secevents', '').strip():
        changed += security.ingest_events(conn, host, sec['secevents'], 'catchup')
    return changed


def catchup(db, startup: bool = False) -> int:
    """Reconcile job runs, active job_state, tasks, schedules and interrupted deploy runs across hosts after downtime."""
    from . import agentmonitor, confirm, errlog, security
    from .vault import Vault, VaultError

    now = int(time.time())
    conn = db.connect()
    total = 0
    try:
        targets, by_host = _catchup_targets(conn, startup=startup, now=now)
        if not targets:
            return 0
        try:
            with Vault(db, conn).unlock():
                pass
        except VaultError:
            return 0   # vault/enclave locked: keep _startup_pending intact so catch-up runs once unlocked

        for host in targets:
            if agentmonitor.refusal(conn, host, 'catchup'):
                with _catchup_lock:
                    _startup_pending.discard(host)
                    _last_catchup[host] = time.time()
                continue
            try:
                if deploy.ready(conn, host):
                    res = deploy.run(db, host, catchup_script(by_host.get(host)), kind='job-action',
                                     ref='host:catchup', mode='report', actor='system', timeout=30)
                    if res.get('status') != 'ok':
                        with _catchup_lock:
                            _last_catchup[host] = time.time()
                        continue
                    sec = _split_catchup_sections(res.get('output') or '')
                    rec = reconcile_host_status(conn, host, sec.get('head', ''), now=now)
                    summary = confirm.ingest_scan(db, conn, host, sec.get('runs', ''), sec.get('tasks', ''), sec.get('schedules', ''))
                    total += rec['ingested'] + summary.get('confirmed', 0) + summary.get('tasks', 0) + summary.get('schedules', 0)
                    if sec.get('secevents', '').strip():
                        total += security.ingest_events(conn, host, sec['secevents'], 'catchup')
                else:
                    got = _scan_catchup_host(db, conn, host, now)
                    if got > 0:
                        total += got
                with _catchup_lock:
                    _startup_pending.discard(host)
                    _last_catchup[host] = time.time()
            except Exception:
                with _catchup_lock:
                    _last_catchup[host] = time.time()
                errlog.trace()
        return total
    finally:
        conn.close()


RUN_COLUMNS = 'run_uuid AS run, kind, level, started_at AS start, finished_at AS end, exit_code AS rc, bytes, files, message, via'


def _latest_reports(conn: Conn) -> dict:
    """Pick each active job's latest run, successful run and verification across its complete history. Two runs can start in
    the same second (a run on the host while the controller was off, then one it heard about live): the one the controller
    received last is the latest, so the answer does not depend on how the run ids happen to sort."""
    run = "kind = 'run' AND substr(coalesce(message, ''), 1, 7) <> 'skipped'"
    queries = [f"""SELECT (SELECT run_uuid FROM job_runs r WHERE r.job_id = j.job_id AND {condition}
                           ORDER BY started_at DESC, received_at DESC, run_uuid DESC LIMIT 1)
                   FROM jobs j WHERE removed_at IS NULL"""
               for condition in (run, run + ' AND exit_code = 0', "kind = 'verify'")]
    reports = {}
    for row in conn.dicts(f"SELECT job_id, {RUN_COLUMNS} FROM job_runs WHERE run_uuid IN ({' UNION ALL '.join(queries)}) "
                          "ORDER BY started_at DESC, received_at DESC, run_uuid DESC"):
        reports.setdefault(row.pop('job_id'), []).append(row)
    return reports


def runs(conn: Conn, jid: str, limit: int = 50) -> list[dict]:
    return conn.dicts(f'SELECT {RUN_COLUMNS} FROM job_runs WHERE job_id = :j ORDER BY started_at DESC, received_at DESC, run_uuid DESC LIMIT :l',
                      {'j': jid, 'l': limit})


def recent_runs(conn: Conn, limit: int = 50, offset: int = 0) -> list[dict]:
    return conn.dicts(f"""SELECT r.job_id, j.name, j.runner_host AS runner, {RUN_COLUMNS}
                         FROM job_runs r LEFT JOIN jobs j ON j.job_id = r.job_id
                         ORDER BY r.started_at DESC, r.received_at DESC, r.run_uuid DESC LIMIT :limit OFFSET :offset""",
                      {'limit': limit, 'offset': offset})


def good(r: dict) -> bool:
    return r['rc'] == 0 and r['kind'] == 'run' and not str(r.get('message') or '').startswith('skipped')


def backup_repository(runner: str, s: dict) -> dict | None:
    """Where a backup job keeps its repository, for Protection's 3-2-1 matrix: {kind, host, path, target, offsite}. host and path name a
    folder of a scanned host (the job's own for the local kind, the repository host for the host kind), None for a storage service.
    offsite is the step's off-site tick for a storage service (on unless it was unticked), False for a folder of the same host or a
    repository an imported backup names, and None for another StorageForge host, which is off site when that host is marked so. None
    for the retention job of an append-only repository, which backs up nothing of its own."""
    if s.get('imported'):
        tool, repo = s.get('tool') or 'backup', s.get('repository') or ''
        if repo.startswith('/'):
            return {'kind': 'local', 'host': runner, 'path': repo.rstrip('/') or '/', 'target': f'{tool} {runner}:{repo}', 'offsite': False}
        return {'kind': 'other', 'host': None, 'path': None, 'target': f'{tool} {repo}' if repo else f'{tool} (imported)', 'offsite': False}
    bk = s.get('backup') or {}
    if not bk or s.get('retain_of'):
        return None
    if bk.get('kind') == 'backend':
        return {'kind': 'backend', 'host': None, 'path': None, 'target': f'{bk["tool"]} {bk.get("backend")}:{bk.get("where")}',
                'offsite': s.get('offsite', True) is not False}
    host = s.get('repo_server') or runner
    return {'kind': bk.get('kind') or 'local', 'host': host, 'path': bk.get('repo'), 'target': f'{bk["tool"]} {host}:{bk.get("repo")}',
            'offsite': None if bk.get('kind') == 'host' else False}


def overview(conn: Conn, now: float | None = None) -> list[dict]:
    """Every deployed job with its last runs and a state: ok, failed, stale, never-ran, paused, removed."""
    now = now or time.time()
    out = []
    reports = _latest_reports(conn)
    live = {r[0]: {'run': r[8], 'state': r[1], 'percent': r[2], 'speed': r[3], 'dedup_ratio': r[4], 'route': r[5], 'node': r[6], 'at': r[7],
                   'bytes': r[9], 'total_bytes': r[10], 'started_at': r[11], 'detail': r[12]}
            for r in conn.all('''SELECT s.job_id, s.state, s.percent, s.speed, s.dedup_ratio, s.route, s.node, s.at, s.run_uuid,
                                        s.bytes, s.total_bytes, s.started_at, s.detail
                                 FROM job_state s LEFT JOIN job_runs r ON r.run_uuid = s.run_uuid
                                 WHERE r.run_uuid IS NULL''')}
    known = [tuple(r) for r in conn.all('SELECT hostname, ssh_host, ip_address FROM hosts')]
    for r in conn.all("""SELECT job_id, plan_id, name, method, runner_host, source_host, schedule, paused, deployed_at,
                                spec_json FROM jobs WHERE removed_at IS NULL ORDER BY plan_id, job_id"""):
        jid, plan_id, name, method, runner, source, schedule, paused, deployed_at, spec = r
        recent = reports.get(jid, ())
        last = next((x for x in recent if x['kind'] == 'run' and not str(x['message'] or '').startswith('skipped')), None)
        ok = next((x for x in recent if good(x)), None)
        verify = next((x for x in recent if x['kind'] == 'verify'), None)
        s = json.loads(spec or '{}')
        imported = bool(s.get('imported'))      # no schedule found for it means nobody can say it is late
        per = (period(schedule) if schedule else None) if imported else (period(schedule) if method in SCHEDULED else None)
        if run_mode(s) and schedule:          # StorageForge reads its schedule as cron (backupjobs.cron_of)
            per = backupjobs.period(schedule)
        if s.get('missing'):
            state = 'missing'
        elif paused:
            state = 'paused'
        elif last is None and imported:
            state = 'unseen'
        elif last is None:
            state = 'never-ran' if not per or now - (deployed_at or now) < 2 * per + 3600 else 'stale'
        elif last['rc'] not in (0, 124):
            state = 'failed'
        elif per and now - ((ok or {}).get('end') or (ok or {}).get('start') or deployed_at or 0) > 2 * per + 3600:
            state = 'stale'
        else:
            state = 'ok'
        if imported and method == 'rsnapshot':      # local lines are on the runner; user@host:/path lines are on that host
            sources = [p.rstrip('/') or '/' for p in s.get('sources') or [] if p.startswith('/')]
            places = [{'host': runner, 'path': p} for p in sources] + [
                {'host': snapjobs.resolve_host(known, r['host']), 'path': r['path']} for r in snapjobs.remote_sources(s.get('backups'))]
        else:
            sources = [p.rstrip('/') or '/' for p in s.get('sources') or ([s['src']] if s.get('src') else [])]
            places = [{'host': source or runner, 'path': p} for p in sources]
        lv = live.get(jid)
        if lv and (lv['state'] in ('finished', 'failed') or (last and ((last.get('end') or last.get('start') or 0) >= lv['at']))):
            lv = None
        bk_import = {}
        if imported and method == 'backup':
            has_unit = any(isinstance(e, dict) and e.get('unit') for e in (s.get('schedule') or []))
            via = s.get('via')
            bk_import = {
                'repositories': s.get('repositories') or [],
                'runnable': has_unit or (via in backadopt.OPENS and bool(s.get('config')) and (via != 'kopia' or bool(s.get('opens')))),
            }
        out.append({'id': jid, 'plan_id': plan_id, 'name': name, 'method': method, 'runner': runner, 'source': source,
                    'local': bool(s['local']) if 'local' in s else (source == runner),
                    'schedule': schedule, 'paused': bool(paused), 'deployed_at': deployed_at, 'state': state,
                    'last': last, 'last_ok': ok, 'verify': verify, 'period': per, 'src': s.get('src'), 'dst': s.get('dst'),
                    'snapshots': method in ('rsnapshot', 'snapper') or (method == 'backup' and (s.get('opens') if imported else not s.get('retain_of'))),
                    'tool': (s.get('backup') or {}).get('tool') or (s.get('tool') if imported and method == 'backup' else None), 'window': s.get('window'), 'verify_schedule': s.get('verify'),
                    'pre': s.get('pre') or [], 'post': s.get('post') or [], 'snapshot': s.get('snapshot'),
                    'live': lv, 'routes': s.get('routes') or [], 'dedup': bool(s.get('dedup')),
                    'reports': s.get('reports'),
                    'transport': s.get('transport') or 'rsync', 'extent_dedup': s.get('extent_dedup'),
                    'imported': imported, 'sources': sources, 'places': places, 'config': s.get('config'), 'levels': s.get('levels'),
                    'backups': s.get('backups') or [], 'excludes': s.get('excludes') or [], 'root': s.get('root') or s.get('dst'),
                    'fstype': s.get('fstype'), 'mount': s.get('mount'), 'fit': s.get('fit') or [], 'count': s.get('count'),
                    'key_mode': (s.get('backup') or {}).get('key_mode'),
                    **({'repository': backup_repository(runner, s)} if method == 'backup' else {}),
                    **bk_import,
                    **({'took_over': {k: s['took_over'].get(k) for k in ('from', 'name', 'given_back')}} if s.get('took_over') else {}),
                    **({'taken_over': {k: s['taken_over'].get(k) for k in ('plan', 'at', 'by', 'given_back')}} if s.get('taken_over') else {}),
                    **({'password_file': s['password_file']} if imported and s.get('password_file') else {})})
    return out
