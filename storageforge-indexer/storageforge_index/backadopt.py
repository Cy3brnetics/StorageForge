"""restic, Borg and Kopia backups that StorageForge did not deploy, as scans and root probes find them (design
2026-11-27-backup-tools-design, BK-11). What a host has is BACKFIND's (backfind.py), redacted on the host before it is printed: a scan keeps
it in the host's inventory, and a root probe, a signed read-only run of the same search, keeps what it saw in a setting until the next one,
as snapjobs.py keeps rsnapshot's. Finding changes nothing on a host.

Importing one (BK-12) tracks it as snapjobs.py tracks rsnapshot, with the same promise: the host's config, cron lines and timers keep
running it, and StorageForge never swaps them for storageforge-job. It gets a jobs row with plan_id NULL, method backup and
spec['imported'] true, under the id x-bk-<uuid5 of the host and what BACKFIND found>. Its actions go through the host's own setup:
borgmatic, resticprofile, a Kopia connection file whose password Kopia saved beside it, or the unit that runs it. A backup run by hand
from a cron line or a unit opens its repository with a password StorageForge only ever saw hidden, so it is never opened from here: it
can be run (its unit), paused and resumed, and its log read. Its runs come from what it leaves: a newer snapshot in the repository is a
good run, read after a scan (at most hourly) or when a person lists the snapshots, where the host's own setup opens the repository.

Editing in place is retention only (the owner's answer to open question 11): borgmatic's keep_*, resticprofile's keep-*, or a Kopia
connection's global policy. The config is backed up as CONFIG.sf-bak first, changed one line per level (a level its file sets more than
once, as with several profiles, is refused), and put back when the tool refuses it, as snapjobs.retention does.
"""
from __future__ import annotations

import json
import re
import shlex
import time
import uuid

from . import backfind, backuptools, deploy, snapfind
from .alerts import get_setting, set_setting
from .db import Conn, loads
from .moves import host_slug
from .snapjobs import _cron_file, _safe_path

RUN_NS = uuid.UUID('0b5c6e0a-9f3d-4f6b-8a51-2c7e9d4b1a63')    # job ids, and so a snapshot seen twice is one run
VERBS = ('run', 'dryrun', 'pause', 'resume', 'log', 'snapshots', 'status')
OPENS = ('borgmatic', 'resticprofile', 'kopia')               # what can open its repository with the host's own setup
# a Borg archive name someone else chose ({hostname}-{now} and the like); never a leading dash, so it cannot pass for an option
ARCHIVE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:+@-]{0,199}')
PROFILE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}')
UNIT = re.compile(r'[\w@.:-]+')
LOOK_EVERY = 3600       # how often a scan reads the snapshots of a host's imported backups, at most
SEEN_MAX = 500          # Kopia snapshots whose folder is remembered for a restore
KEY_NAMES = {'borgmatic': 'keep_{}', 'resticprofile': 'keep-{}'}


def _probe_key(host: str) -> str:
    return f'backupjobs.probe.{host_slug(host)}'


def merged(scan: list[dict], probe: list[dict]) -> list[dict]:
    """A scan's view, with the last root probe where the scan user could not read a config or saw no such backup at all (root's crontab,
    root's own configs)."""
    out = {j['key']: j for j in probe}
    for j in scan:
        if j['key'] not in out or j.get('readable', True):
            out[j['key']] = j
    return sorted(out.values(), key=lambda j: j['key'])


def found_on(conn: Conn, host: str) -> list[dict]:
    inv = loads(conn.scalar('SELECT inventory_json FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host})) or {}
    return merged(inv.get('backupjobs') or [], get_setting(conn, _probe_key(host)) or [])


def candidates(conn: Conn) -> list[dict]:
    """Every backup found on every host, redacted as BACKFIND printed it, marked with its job id once imported."""
    imported = {}
    for host, spec, jid in conn.all("SELECT runner_host, spec_json, job_id FROM jobs WHERE plan_id IS NULL AND removed_at IS NULL "
                                    "AND method = 'backup'"):
        imported[(host.lower(), json.loads(spec or '{}').get('key'))] = jid
    out = []
    for host, inv in conn.all('SELECT hostname, inventory_json FROM hosts ORDER BY hostname'):
        for j in merged((loads(inv) or {}).get('backupjobs') or [], get_setting(conn, _probe_key(host)) or []):
            out.append({**j, 'host': host, 'job': imported.get((host.lower(), j['key']))})
    return out


def probe(db, conn: Conn, host: str, actor: str | None = None) -> list[dict]:
    """Look again as root: a signed, read-only run of BACKFIND. Remembered until the next one."""
    host = deploy.canonical(conn, host)
    res = deploy.run(db, host, backfind.BACKFIND + '\n', kind='job-probe', ref=host, mode='report', actor=actor, timeout=120)
    if res['status'] != 'ok':
        raise ValueError(f'could not look on {host}: {res["output"][-300:]}')
    found = backfind.parse(res['output'])
    set_setting(conn, _probe_key(host), found, actor or 'scan')
    refresh(conn, host, found_on(conn, host))
    return found


# ── imported rows ───────────────────────────────────────────────────
def is_import(j: dict) -> bool:
    return j.get('method') == 'backup' and bool((j.get('spec') or {}).get('imported'))


def job_key(host: str, key: str) -> str:
    return 'x-bk-' + uuid.uuid5(RUN_NS, f'{host_slug(host)}|{key}').hex[:12]


def _opens(found: dict) -> bool:
    """Whether the host's own setup opens the repository: borgmatic and resticprofile read their own password, Kopia one it saved beside
    its connection file. A backup run by hand keeps its password where the scan only saw it hidden."""
    via = found.get('via')
    if not found.get('readable', True) or via not in OPENS or not found.get('config'):
        return False
    if via == 'resticprofile':
        return bool(found.get('repository')) and bool(PROFILE.fullmatch(found.get('profile') or ''))
    if via == 'kopia':
        return bool(found.get('password_saved'))
    return True


def _hidden(found: dict) -> list[str]:
    """What the cron lines and units that run it hold hidden: secrets in plain sight of whoever can read those files."""
    out = set()
    for e in found.get('schedule') or []:
        line = e.get('line') or ''
        out |= set(e.get('secrets') or [])
        out |= set(re.findall(r'([A-Za-z_][A-Za-z0-9_]*)=<hidden>', line))
        out |= {'--' + m for m in re.findall(r'--([A-Za-z-]+)[ =]<hidden>', line)}
    return sorted(out)


def _fit(found: dict) -> list[dict]:
    out = []
    if found.get('via') not in OPENS:
        if found.get('via') == 'systemd' or any(e.get('unit') for e in found.get('schedule') or []):
            out.append({'level': 'note', 'text': 'started by a unit that holds its repository password where the controller only sees it hidden: '
                                                 'it can be run, paused and resumed, but its snapshots are not listed here. Take it over to have them'})
        else:
            out.append({'level': 'note', 'text': 'started by a cron line that holds its repository password where the controller only sees it hidden: '
                                                 'it can be paused and resumed; run it on the host or take it over. Its snapshots are not listed here'})
    elif not _opens(found):
        if found.get('via') == 'kopia':
            out.append({'level': 'note', 'text': 'Kopia keeps no password beside this connection file, so the controller cannot open the repository: '
                                                 'its snapshots are not listed here'})
        else:
            out.append({'level': 'note', 'text': f'{found.get("via") or "this backup"} has no readable repository in its configuration, so the controller cannot open it: '
                                                 'its snapshots are not listed here'})
    hidden = _hidden(found)
    if hidden:
        out.append({'level': 'warn', 'text': f'its cron line or unit holds {", ".join(hidden)}: whoever can read that file can read the secret'})
    if not found.get('schedule') and not (found.get('own_schedule') or {}).get('backup'):
        out.append({'level': 'note', 'text': 'no cron line or timer found for it: a wrapper script may run it, or nothing does'})
    return out


def _kopia_where(storage: dict) -> str | None:
    if not storage.get('type'):
        return None
    where = storage.get('bucket') or storage.get('path') or storage.get('container') or storage.get('url') or storage.get('host') or ''
    return f'{storage["type"]}:{where}{storage.get("prefix") or ""}'


def _spec(found: dict) -> dict:
    repos = [r for r in found.get('repositories') or ([found['repository']] if found.get('repository') else []) if isinstance(r, str)]
    where = _kopia_where(found.get('storage') or {}) if found.get('via') == 'kopia' else None
    if where:
        repos = [where]
    sources = [p for p in found.get('sources') or [] if isinstance(p, str) and p.startswith('/')]
    keep = {k: v for k, v in (found.get('keep') or {}).items() if isinstance(v, int) and not isinstance(v, bool)}
    keep_from = {k: v for k, v in (found.get('keep_from') or {}).items() if isinstance(k, str) and isinstance(v, str)}
    return {'imported': True, 'find_key': ['backup', found['key']], 'key': found['key'], 'tool': found['tool'], 'via': found['via'],
            'program': found.get('program') or found['via'], 'config': found.get('config'), 'profile': found.get('profile'),
            'repositories': repos, 'repository': repos[0] if repos else None, 'src': sources[0] if sources else None, 'sources': sources,
            'levels': keep, 'keep': ' '.join(f'{k}={v}' for k, v in keep.items()),
            **({'keep_from': keep_from} if keep_from else {}),
            'schedule': found.get('schedule') or [],
            **({'own_schedule': found['own_schedule']} if found.get('own_schedule') else {}),
            'secrets': sorted(set(found.get('secrets') or [])), 'readable': bool(found.get('readable', True)), 'opens': _opens(found),
            'password_saved': bool(found.get('password_saved')), 'fit': _fit(found),
            # what taking it over fills a backup step with (BK-13): places and patterns, never a value
            'storage': found.get('storage') or {}, 'excludes': [x for x in found.get('excludes') or [] if isinstance(x, str)],
            **({'exclude_files': [x for x in found.get('exclude_files') or [] if isinstance(x, str)]} if found.get('exclude_files') else {}),
            **({'compression': found['compression']} if isinstance(found.get('compression'), str) else {}),
            **({'one_fs': True} if found.get('one_fs') else {}),
            **({'check': found['check']} if isinstance(found.get('check'), str) else {}),
            **({'check_data': found['check_data']} if isinstance(found.get('check_data'), int) and not isinstance(found.get('check_data'), bool) else {}),
            **({'check_unmapped': [x for x in found.get('check_unmapped') or [] if isinstance(x, str)]} if found.get('check_unmapped') else {}),
            **({'ssh_options_present': True} if found.get('ssh_options_present') else {}),
            'password_file': found.get('password_file') if isinstance(found.get('password_file'), str) else None}


def _name(found: dict) -> str:
    if found.get('via') in OPENS and found.get('config'):
        return f'{found["via"]} {found["name"]}'
    if found.get('via') == 'autorestic' and found.get('config'):
        return f'autorestic {found["name"]}'
    units = [e.get('unit') for e in found.get('schedule') or [] if e.get('unit')]
    where = found.get('repository') or found.get('config') or (units[0] if units else found['key'])
    return f'{found.get("program") or found["tool"]} {where} ({found["via"]})'


def _cron_to_calendar(expr: str) -> str | None:
    words = expr.strip().split()
    if not words:
        return None
    if words[0].startswith('@'):
        return backfind.NICKNAMES.get(words[0])
    if len(words) >= 5:
        return backfind.cron_calendar(words[:5])
    return expr.strip()


def _schedule(found: dict) -> str | None:
    """How often it runs, as jobs.period() reads it. None: nothing found that says, so it is never late."""
    if found.get('via') == 'autorestic':
        own = (found.get('own_schedule') or {}).get('backup') or []
        if own and isinstance(own[0], str):
            return _cron_to_calendar(own[0]) or own[0]
    live = found.get('schedule') or []
    chosen = next((e for e in live if e.get('enabled') and e.get('calendar')), None) or next((e for e in live if e.get('calendar')), None)
    if chosen:
        return chosen['calendar']
    own = (found.get('own_schedule') or {}).get('backup') or []      # resticprofile's own schedule, which the units it makes follow
    return own[0] if own and isinstance(own[0], str) else None


def _paused(found: dict) -> bool:
    entries = found.get('schedule') or []
    return bool(entries) and not any(e.get('enabled') for e in entries)


def import_job(conn: Conn, host: str, key: str, actor: str, tool: str | None = None) -> str:
    """Start tracking a backup found on a host, by the key BACKFIND gave it. Changes nothing there. Returns the job id."""
    host = deploy.canonical(conn, host)
    found = next((j for j in found_on(conn, host) if j['key'] == key), None)
    if not found:
        raise LookupError(f'no backup {key} found on {host}: rescan it, or look as root')
    if tool and tool != found['tool']:
        raise ValueError(f'{key} is a {found["tool"]} backup, not a {tool} one: check the tool')
    if not found.get('readable', True):
        raise ValueError(f'{found.get("config") or key} can\'t be read by the scan account: look on {host} as root first')
    if found.get('server') and 'snapshot' not in (found.get('verbs') or []):
        raise ValueError(f'{key} is a Kopia server, which serves a repository to others: it is not a backup to track')
    jid = job_key(host, key)
    old = loads(conn.scalar('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': jid})) or {}
    kept = {'taken_over': old['taken_over']} if old.get('taken_over') else {}      # what was taken over stays known (BK-13)
    conn.execute('DELETE FROM jobs WHERE job_id = :j', {'j': jid})      # a job forgotten earlier comes back as new
    conn.execute("""INSERT INTO jobs (job_id, name, method, runner_host, source_host, schedule, spec_json, paused, deployed_at)
                    VALUES (:j, :n, 'backup', :h, :h, :s, :sp, :p, :t)""",
                 {'j': jid, 'n': _name(found), 'h': host, 's': _schedule(found), 'sp': json.dumps({**_spec(found), **kept}), 'p': 1 if _paused(found) else 0,
                  't': int(time.time())})
    return jid


def _rows(conn: Conn, host: str) -> list[tuple]:
    return conn.all("""SELECT job_id, spec_json FROM jobs WHERE plan_id IS NULL AND removed_at IS NULL AND method = 'backup'
                       AND lower(runner_host) = lower(:h) ORDER BY job_id""", {'h': host})


def refresh(conn: Conn, host: str, found: list[dict]) -> int:
    """Bring imported backups up to date with what a scan or probe saw. One not seen keeps its row, marked missing; one the scan account
    could not read keeps what it had."""
    by_key = {j['key']: j for j in found}
    n = 0
    for jid, spec in _rows(conn, host):
        spec = json.loads(spec or '{}')
        j = by_key.get(spec.get('key'))
        if j is None:
            if not spec.get('missing'):
                conn.execute('UPDATE jobs SET spec_json = :s WHERE job_id = :j', {'s': json.dumps({**spec, 'missing': True}), 'j': jid})
            continue
        if not j.get('readable', True):
            continue
        new = {**_spec(j), **{k: spec[k] for k in ('seen', 'taken_over') if spec.get(k)}}
        conn.execute('UPDATE jobs SET name = :n, schedule = :sc, spec_json = :s, paused = :p WHERE job_id = :j',
                     {'n': _name(j), 'sc': _schedule(j), 's': json.dumps(new), 'p': 1 if _paused(j) else 0, 'j': jid})
        n += 1
    return n


def _look_key(host: str) -> str:
    return f'backupjobs.look.{host_slug(host)}'


def after_scan(db, conn: Conn, host: str, scan: list[dict] | None, log=print):
    """After each scan: imported backups follow what it saw, and, at most once an hour, one signed read-only run lists the snapshots of
    each one whose repository the host's own setup opens, so a newer snapshot counts as a good run. Hosts with none, or with no deploy
    access, are left alone."""
    refresh(conn, host, merged(scan or [], get_setting(conn, _probe_key(host)) or []))
    rows = [(jid, json.loads(spec or '{}')) for jid, spec in _rows(conn, host)]
    rows = [(jid, s) for jid, s in rows if s.get('opens') and not s.get('missing')]
    if not rows or not deploy.ready(conn, host):
        return
    now = int(time.time())
    if now - int(get_setting(conn, _look_key(host)) or 0) < LOOK_EVERY:
        return
    set_setting(conn, _look_key(host), now, 'scan')
    body = HEAD + ''.join(f'echo {shlex.quote(MARK + jid)}\n( {_snapshots_cmd(s)} )\n' for jid, s in rows)
    try:
        res = deploy.run(db, host, body, kind='job-probe', ref=host, mode='report', actor='scan', timeout=600)
    except Exception as exc:
        log(f'  imported backups: {exc}')
        return
    parts, cur = {}, None
    for line in res['output'].splitlines():
        if line.startswith(MARK):
            cur = line[len(MARK):].strip()
            parts[cur] = []
        elif cur:
            parts[cur].append(line)
    for jid, s in rows:
        if jid in parts:
            _note_runs(conn, jid, parse_snapshots(s, '\n'.join(parts[jid])))


def parse_snapshots(spec: dict, text: str) -> list[dict]:
    """The snapshots an imported backup's tool printed, newest first, each with the id browse and restore take as its name and a label to
    show: restic's JSON (through resticprofile), Kopia's, or borgmatic's list of each repository's archives."""
    tool = spec['tool']
    if tool == 'borg':
        text = text if isinstance(text, str) else ''
        start = min([i for i in (text.find('['), text.find('{')) if i >= 0] or [0])
        data = backuptools._json(text[start:].strip())
        out = []
        for repo in data if isinstance(data, list) else [data] if isinstance(data, dict) else []:
            archives = repo.get('archives') if isinstance(repo, dict) else None
            for a in archives if isinstance(archives, list) else []:
                name = (a.get('archive') or a.get('name')) if isinstance(a, dict) else None
                if isinstance(name, str) and ARCHIVE.fullmatch(name):
                    out.append({'id': name, 'time': backuptools._epoch(a.get('time') or a.get('start')), 'size': None, 'paths': []})
        snaps = sorted(out, key=lambda s: -(s['time'] or 0))
    else:
        snaps = backuptools.parse_snapshots(tool, text)
    return [{**s, 'name': s['id'], 'label': s['id'][:8] if tool == 'restic' else s['id']} for s in snaps]


def _note_runs(conn: Conn, jid: str, snaps: list[dict]):
    """The newest snapshot as a good run. Only ever adds: a snapshot pruned away keeps its line in the history."""
    from .jobs import ingest
    low = next((s for s in snaps if s.get('time')), None)
    if low and low['time'] <= time.time() + 600:
        ingest(conn, {'run': str(uuid.uuid5(RUN_NS, f'{jid}|{low["id"]}')), 'job': jid, 'kind': 'run', 'start': low['time'], 'end': low['time'],
                      'rc': 0, 'message': f'snapshot {low["label"]} seen'}, 'scan')


# ── scripts: every value only ever as one quoted word ───────────────
MARK = '@@sf-job '
HEAD = r"""set -uo pipefail
umask 077
die() { echo "$*" >&2; exit 1; }
conf_ok() { # config tool: a config runs hooks and names files as root, so one anybody but root could have written is refused
  local c=$1; [[ -f $c ]] || die "$c is gone"
  [[ $(stat -c %u -- "$c") == 0 ]] || die "$c is not owned by root: not running it as root"
  (( (8#$(stat -c %a -- "$c")) & 8#022 )) && die "$c can be written by others: not running it as root"
  command -v "$2" >/dev/null || die "$2 is not installed here"
}
quiet() { # cmd...: only its standard output, and what it said on the way only when it failed
  local e rc=0; e=$(mktemp) || return 1
  "$@" 2>"$e" || { rc=$?; tail -n 30 "$e" >&2; }
  rm -f -- "$e"; return "$rc"
}
"""


def _restore_clean() -> str:
    """storageforge-job's restore_clean, carried whole: the host of an imported backup need not have storageforge-job."""
    from .jobscript import JOB_SCRIPT
    m = re.search(r'^restore_clean\(\) \{.*?^\}\n', JOB_SCRIPT, re.M | re.S)
    if not m:
        raise RuntimeError('restore_clean is gone from storageforge-job')
    return m[0]


def _profile(spec: dict) -> str:
    if not PROFILE.fullmatch(spec.get('profile') or ''):
        raise ValueError('bad resticprofile profile name')
    return spec['profile']


def _tool(spec: dict) -> tuple[str, str]:
    """(the guard, the command) that reaches the repository through the host's own config."""
    q, via = shlex.quote, spec.get('via')
    if via not in OPENS or not spec.get('config'):
        raise ValueError('nothing on the host that the controller can use opens its repository: it is run by hand with a password the controller '
                         'only saw hidden. Take it over to have its snapshots')
    path = _safe_path(spec['config'], 'config')
    conf = q(path)
    guard = f'conf_ok {conf} {via}\n'
    if via == 'borgmatic':
        return guard, f'borgmatic --config {conf}'
    if via == 'resticprofile':
        return guard, f'resticprofile --config {conf} --name {q(_profile(spec))}'
    nokey = q(f'Kopia keeps no password beside {path}: the controller cannot open its repository')
    return guard + f'[[ -e {conf}.kopia-password ]] || die {nokey}\n', f'kopia --config-file {conf}'


def _opened(spec: dict) -> tuple[str, str]:
    """_tool, for what opens the repository: refused where the host's own setup does not."""
    out = _tool(spec)
    if not spec.get('opens'):
        if spec.get('via') == 'kopia':
            raise ValueError('Kopia keeps no password beside this connection file, so the controller cannot open its repository')
        raise ValueError(f'{spec.get("via") or "this backup"} has no readable repository in its configuration, so the controller cannot open it')
    return out


def _borg_repo(spec: dict) -> str:
    """--repository when the config names several: the first one, which the snapshots are listed from."""
    repos = spec.get('repositories') or []
    if len(repos) < 2:
        return ''
    if '<hidden>' in repos[0] or repos[0].startswith('-') or '\n' in repos[0]:
        raise ValueError('its first repository holds a password the controller only saw hidden: take it over to open it')
    return ' --repository ' + shlex.quote(repos[0])


def _snapshots_cmd(spec: dict) -> str:
    guard, cmd = _opened(spec)
    if spec['via'] == 'borgmatic':
        return guard + f'quiet {cmd} list --json{_borg_repo(spec)}'
    if spec['via'] == 'resticprofile':
        return guard + f'quiet {cmd} snapshots --json'
    return guard + f'quiet {cmd} snapshot list --json'


def _units(spec: dict) -> list[dict]:
    out = []
    for e in spec.get('schedule') or []:
        if e.get('unit'):
            if not UNIT.fullmatch(e['unit']):
                raise ValueError('bad unit name')
            out.append(e)
    return out


_SWAP = r'''swap_red() { # in out: the lines of in whose redaction is $FROM, with $P put ahead ($PAUSE 1) or taken away
  local r rc; r=$(mktemp) || return 1
  awk -v m=cron "$R" <"$1" >"$r"
  awk 'FNR == NR { red[FNR] = $0; next }
    { p = ENVIRON["P"]; mine = index($0, p) == 1
      if (ENVIRON["PAUSE"] == "1" && !mine && red[FNR] == ENVIRON["FROM"]) { print p $0; n++; next }
      if (ENVIRON["PAUSE"] != "1" && mine && red[FNR] == p ENVIRON["FROM"]) { print substr($0, length(p) + 1); n++; next }
      print }
    END { exit !n }' "$r" "$1" >"$2"; rc=$?
  rm -f -- "$r"; return "$rc"
}
'''


SWAP_KIT = "R='" + backfind.REDACT + "'\n" + _SWAP


def cron_swap(file: str, line: str, pause: bool, user: str | None = None, kit: bool = True) -> str:
    """Pause (#sf-paused ahead of it) or resume the cron lines whose redaction is line, as BACKFIND printed it. The line itself may hold a
    password that never left the host, so the host redacts each line of the file again, with BACKFIND's own program carried whole, and
    compares. The file keeps its owner and mode; a user's crontab goes back through crontab. kit: with swap_red's definition."""
    q = shlex.quote
    head = SWAP_KIT if kit else ''
    env = f'FROM={q(line)} PAUSE={1 if pause else 0} P={q(snapfind.PAUSED)}'
    if user is not None:
        tab = f"{user}'s crontab"
        return (head + 'tmp=$(mktemp) && in=$(mktemp) || exit 1\n'
                f'crontab -u {q(user)} -l >"$in" || die {q("could not read " + tab)}\n'
                f'if {env} swap_red "$in" "$tmp"; then crontab -u {q(user)} "$tmp" && echo {q("changed " + tab)}; '
                f'else echo {q("line not found in " + tab)}; fi\nrm -f -- "$tmp" "$in"\n')
    return (head + 'tmp=$(mktemp) || exit 1\n'
            f'if {env} swap_red {q(file)} "$tmp"; then cat "$tmp" >{q(file)} && echo {q("changed a line in " + file)}; '
            f'else echo {q("line not found in " + file)}; fi\nrm -f -- "$tmp"\n')


def _schedule_lines(spec: dict, pause: bool) -> str:
    q, out = shlex.quote, []
    word = 'paused ' if pause else 'resumed '
    for e in spec.get('schedule') or []:
        if e.get('unit'):
            if not UNIT.fullmatch(e['unit']):
                raise ValueError('bad unit name')
            timer = e['kind'] == 'timer'
            unit = e['unit'] + ('.timer' if timer else '.service')
            now = ' --now' if timer else ''       # a service that runs is a backup in progress: it is left to end
            out.append(f'systemctl {"disable" if pause else "enable"}{now} {q(unit)} && echo {q(word + unit)}')
        elif e['kind'] == 'script':
            out.append(f'chmod {"a-x" if pause else "u+x,go+rx"} {q(_cron_file(e["file"]))} && echo {q(word + e["file"])}')
        elif e['file'].startswith('crontab:'):
            out.append(cron_swap('', e['line'], pause, user=e['file'].split(':', 1)[1], kit=False))
        else:
            out.append(cron_swap(_cron_file(e['file']), e['line'], pause, kit=False))
    if not out:
        raise ValueError('no cron line or timer was found for this backup, so there is nothing to pause')
    kit = SWAP_KIT if any(not e.get('unit') and e['kind'] != 'script' for e in spec.get('schedule') or []) else ''
    return kit + '\n'.join(out) + '\n'


def script(j: dict, verb: str) -> str:
    q, spec, jid = shlex.quote, j['spec'], j['id']
    if verb not in VERBS:
        raise ValueError(f'{verb} is not for an imported backup, which runs as its host set it up')
    if verb in ('pause', 'resume'):
        return HEAD + _schedule_lines(spec, verb == 'pause')
    units = _units(spec)
    if verb == 'status':
        svcs = ' '.join(q(e['unit'] + '.service') for e in units)
        tmrs = ' '.join(q(e['unit'] + '.timer') for e in units if e.get('kind') == 'timer')
        names = ' '.join('-u ' + q(e['unit'] + '.service') for e in units)
        return (f'printf \'Imported %s via %s\\n\' {q(spec.get("tool") or "backup")} {q(spec.get("via") or "host schedule")}\n'
                + (f'systemctl list-units --all --no-pager {svcs} {q("sf-import-" + jid + "-*")} 2>/dev/null || true\n' if svcs else
                   f'systemctl list-units --all --no-pager {q("sf-import-" + jid + "-*")} 2>/dev/null || true\n')
                + (f'systemctl list-timers --all --no-pager {tmrs} 2>/dev/null || true\n' if tmrs else '')
                + f'journalctl {names} -u {q("sf-import-" + jid + "-*")} -n 25 --no-pager -o short-iso 2>&1 || true\n')
    if verb == 'log':
        names = ' '.join('-u ' + q(e['unit'] + '.service') for e in units)
        # never cron's own lines: cron logs each command it starts, and a command may hold a password
        return f'journalctl {names} -u {q("sf-import-" + jid + "-*")} -n 300 --no-pager -o short-iso 2>&1 || true\n'
    if verb == 'snapshots':
        return HEAD + _snapshots_cmd(spec) + '\n'
    if verb == 'run':
        if units:       # what the host starts it with, its environment included
            unit = units[0]['unit'] + '.service'
            return f'systemctl start --no-block {q(unit)} && echo {q("started " + unit)}\n'
        if spec.get('via') not in OPENS:
            raise ValueError('it is started by a cron line the controller only saw with its secrets hidden: run it on the host, or take it over')
        guard, cmd = _opened(spec) if spec['via'] == 'kopia' else _tool(spec)
        what = {'borgmatic': 'create', 'resticprofile': 'backup', 'kopia': 'snapshot create --all'}[spec['via']]
        return (HEAD + guard + f'systemd-run --no-block --collect --unit="sf-import-{jid}-$(date +%s)" -p Nice=10 -p IOSchedulingClass=idle '
                f'{cmd} {what} && echo {q("started " + spec["via"] + " " + what.split()[0])}\n')
    # dryrun: what the next backup would read and what retention would delete, through the host's own setup; nothing changes
    guard, cmd = _opened(spec) if spec.get('via') == 'kopia' else _tool(spec)
    if spec['via'] == 'borgmatic':
        return HEAD + guard + f'{cmd} --dry-run --verbosity 1 create --list\n{cmd} --dry-run --verbosity 1 prune --list\n'
    if spec['via'] == 'resticprofile':
        return HEAD + guard + f'{cmd} backup --dry-run\n{cmd} forget --dry-run\n'
    return HEAD + guard + f'echo "Kopia applies this retention after each snapshot:"\n{cmd} policy show --global\n{cmd} snapshot list\n'


def action(db, conn: Conn, j: dict, verb: str, actor: str) -> dict:
    t = j['spec'].get('taken_over')
    if t and not t.get('given_back') and verb in ('run', 'pause', 'resume'):
        raise ValueError(f'it was taken over into Moves plan #{t["plan"]}, whose jobs run in its place: give it back first')
    res = deploy.run(db, j['runner'], script(j, verb), kind='job-action', ref=f'{j["id"]}:{verb}', mode='apply', actor=actor, timeout=600)
    if res['status'] != 'ok':
        return res
    if verb in ('pause', 'resume'):
        conn.execute('UPDATE jobs SET paused = :p WHERE job_id = :j', {'p': 1 if verb == 'pause' else 0, 'j': j['id']})
    if verb == 'snapshots':
        res['snapshots'] = parse_snapshots(j['spec'], res['output'])
        _note_runs(conn, j['id'], res['snapshots'])
        if j['spec']['tool'] == 'kopia':        # a Kopia snapshot's root is its folder: a restore needs to know which one
            seen = {**(j['spec'].get('seen') or {}), **{s['id']: s['paths'][0] for s in res['snapshots'] if s['paths']}}
            seen = dict(list(seen.items())[-SEEN_MAX:])
            conn.execute('UPDATE jobs SET spec_json = :s WHERE job_id = :j', {'s': json.dumps({**j['spec'], 'seen': seen}), 'j': j['id']})
    return res


def _args(spec: dict, snapshot: str, rel: str) -> str:
    """Checks a browse or restore: the snapshot id has its tool's shape, and the path stays inside the snapshot. Returns rel, trimmed."""
    tool = spec['tool']
    good = ARCHIVE if tool == 'borg' else backuptools.SNAPSHOT_ID[tool]
    if not good.fullmatch(snapshot or ''):
        raise ValueError(f'bad {tool} snapshot id')
    rel = rel or ''
    if '..' in rel.split('/') or rel.startswith('/') or any(c in rel for c in '\n\0\t'):
        raise ValueError('bad path')
    return rel.strip('/')


_BORG_CHILDREN = r'''while IFS=$'\t' read -r -d '' t size when p; do
  if [[ -n $base ]]; then [[ $p == "$base"/* ]] || continue; name=${p#"$base"/}; else name=$p; fi
  [[ -n $name && $name != */* && $name != *$'\n'* && $name != *$'\t'* ]] || continue
  case $t in -) t=f ;; d|l) ;; *) continue ;; esac
  printf '%s\t%s\t%s\t%s\n' "$t" "$size" "$when" "$name"
  n=$((n + 1)); ((n < @@MAX@@)) || break
'''.replace('@@MAX@@', str(backuptools.LIST_MAX))


def browse_script(spec: dict, snapshot: str, rel: str) -> str:
    q = shlex.quote
    rel = _args(spec, snapshot, rel)
    guard, cmd = _opened(spec)
    if spec['tool'] == 'restic':
        return HEAD + guard + f'quiet {cmd} ls --json {q(snapshot)} {q("/" + rel)}\n'
    if spec['tool'] == 'kopia':
        return HEAD + guard + f'quiet {cmd} ls -l {q(snapshot + ("/" + rel if rel else ""))}\n'
    # Borg lists the whole subtree: only the direct children are kept, at most LIST_MAX, as storageforge-job keeps them
    pat = ' --path ' + q('pp:' + rel) if rel else ''
    fmt = q('{type}{TAB}{size}{TAB}{isomtime}{TAB}{path}{NUL}')
    return (HEAD + guard + f'base={q(rel)}; n=0\n' + _BORG_CHILDREN +
            f'done < <(quiet {cmd} list{_borg_repo(spec)} --archive {q(snapshot)} --format {fmt}{pat})\ntrue\n')


def browse(db, conn: Conn, j: dict, snapshot: str, rel: str, actor: str) -> dict:
    body = browse_script(j['spec'], snapshot, rel)
    res = deploy.run(db, j['runner'], body, kind='job-action', ref=f'{j["id"]}:ls', mode='apply', actor=actor, timeout=120)
    rel = (rel or '').strip('/')
    ok = res['status'] == 'ok'
    return {'job': j['id'], 'snapshot': snapshot, 'path': rel,
            'entries': backuptools.parse_listing(j['spec']['tool'], res['output'], '/' + rel) if ok else [],
            'error': None if ok else res['output'][-500:]}


def original_of(spec: dict, snapshot: str, rel: str) -> str:
    """Where a path inside a snapshot came from. restic and Borg keep the whole path; a Kopia snapshot's root is the folder it saved,
    known once its snapshots were listed."""
    rel = _args(spec, snapshot, rel)
    if not rel:
        raise ValueError('pick a file or folder to restore')
    if spec['tool'] != 'kopia':
        return _safe_path('/' + rel)
    folder = (spec.get('seen') or {}).get(snapshot)
    if not folder:
        raise ValueError('list its snapshots first, so the controller knows which folder this snapshot saved')
    return _safe_path(folder.rstrip('/') + '/' + rel)


def restore_target(j: dict, snapshot: str, rel: str) -> tuple[str, str]:
    _opened(j['spec'])
    original = original_of(j['spec'], snapshot, rel)
    return f'{original}.restored-{time.strftime("%Y%m%d-%H%M%S")}', original.rsplit('/', 1)[0] or '/'


def restore_script(spec: dict, snapshot: str, rel: str, target: str) -> str:
    """The tool restores into a folder of its own inside the new target, then what was asked for takes its own name there and the target
    is cleaned before it opens, as storageforge-job's backup_restore does. Nothing is overwritten; a restore that fails leaves nothing."""
    q = shlex.quote
    rel = _args(spec, snapshot, rel)
    if not rel:
        raise ValueError('pick a file or folder to restore')
    guard, cmd = _opened(spec)
    snap = q(snapshot)
    if spec['tool'] == 'restic':
        tool = f'got=$stage/$rel; {cmd} restore {snap} --target "$stage" --include "/$rel" >&2 || rc=$?'
    elif spec['tool'] == 'borg':
        tool = f'got=$stage/$rel; {cmd} extract{_borg_repo(spec)} --archive {snap} --path "$rel" --destination "$stage" >&2 || rc=$?'
    else:
        tool = f'got=$stage/item; {cmd} snapshot restore {snap}/"$rel" "$got" >&2 || rc=$?'
    return (HEAD + _restore_clean() + guard + f't={q(_safe_path(target))} rel={q(rel)} rc=0\n'
            '[[ -e $t || -L $t ]] && die "$t already exists: a restore never goes over anything"\n'
            'if ! mkdir -p -- "$(dirname -- "$t")" || ! mkdir -m 0700 -- "$t"; then die "could not make $t"; fi\n'
            'stage=$t/.storageforge-restore-$$\n'
            'mkdir -m 0700 -- "$stage" || { rmdir -- "$t"; die "could not make $stage"; }\n'
            f'{tool}\n'
            'if ((rc == 0)) && [[ -e $got || -L $got ]]; then mv -- "$got" "$t/${rel##*/}" || rc=$?\n'
            'elif ((rc == 0)); then echo "$rel is not in that snapshot" >&2; rc=4\n'
            'else echo "the restore failed (exit $rc): nothing was kept" >&2; fi\n'
            'rm -rf -- "$stage"\nrestore_clean "$t"\nchmod 0755 -- "$t"\n'
            'if ((rc == 0)); then echo "restored into $t"; else rmdir -- "$t" 2>/dev/null; fi\nexit "$rc"\n')


def restore(db, j: dict, snapshot: str, rel: str, target: str, actor: str, gid: str | None = None) -> dict:
    res = deploy.run(db, j['runner'], restore_script(j['spec'], snapshot, rel, target), kind='restore', ref=j['id'], mode='apply', actor=actor,
                     group_id=gid, timeout=6 * 3600)
    return {**res, 'target': target, 'note': 'on an SELinux host, run restorecon -R on the restored folder'}


# ── retention, changed in place ─────────────────────────────────────
# One line per level: KEY's value is replaced, keeping its indent, its quotes, a trailing comma (JSON) and a comment. It ends 2 when no
# line sets KEY and 3 when more than one does (several profiles or sections in one file), and the file is put back.
_LINE_AWK = r"""BEGIN { k = ENVIRON["KEY"]; v = ENVIRON["KEEP"] }
{ s = $0; sub(/^[ \t]+/, "", s); ind = substr($0, 1, length($0) - length(s)); qt = ""
  if (substr(s, 1, 1) == "\"") { qt = "\""; s = substr(s, 2) }
  if (substr(s, 1, length(k)) == k) {
    rest = substr(s, length(k) + 1)
    if (qt != "" && substr(rest, 1, 1) != qt) { print; next }
    if (qt != "") rest = substr(rest, 2)
    if (match(rest, /^[ \t]*[:=][ \t]*/)) {
      sep = substr(rest, 1, RLENGTH); val = substr(rest, RLENGTH + 1); tail = ""
      if (match(val, /[ \t]+#.*$/)) { tail = substr(val, RSTART); val = substr(val, 1, RSTART - 1) }
      if (val ~ /,[ \t]*$/) tail = "," tail
      print ind qt k qt sep v tail; hit++; next
    }
  }
  print }
END { exit hit == 1 ? 0 : hit == 0 ? 2 : 3 }"""


def retention_script(spec: dict, keep: dict) -> str:
    q, via = shlex.quote, spec.get('via')
    if via == 'kopia':
        guard, cmd = _opened(spec)
        flags = ' '.join(f'{backuptools.KEEP_FLAGS["kopia"][k]} {int(n)}' for k, n in keep.items())
        conf = q(_safe_path(spec['config'], 'config'))
        return (HEAD + guard + f'old={conf}.sf-policy-$(date +%Y%m%d-%H%M%S).json\n'
                f'{cmd} policy show --global --json >"$old" || die "Kopia could not show its policy: nothing was changed"\n'
                f'{cmd} policy set --global {flags} || die "Kopia refused it: its policy is as it was ($old)"\n'
                'echo "retention set in the global policy (the old one is $old); a folder with a policy of its own keeps that"\n')
    guard, cmd = _tool(spec)
    path = _safe_path(spec['config'], 'config')
    conf = q(path)
    body = HEAD + guard + f'cp -p -- {conf} {conf}.sf-bak || die "could not back up the config: nothing was changed"\ntmp=$(mktemp)\n'
    for level, n in keep.items():
        key = KEY_NAMES[via].format(level)
        twice = q(f'the config sets {key} more than once (several profiles or sections): change it by hand, or take the backup over; '
                  'it is back as it was')
        none = q(f'the config has no {key} line: only a count it already sets can change; it is back as it was')
        body += (f'KEY={q(key)} KEEP={q(str(int(n)))} awk {q(_LINE_AWK)} {conf} >"$tmp"; rc=$?\n'
                 f'if ((rc == 0)); then cat "$tmp" >{conf}; else cat {conf}.sf-bak >{conf}; rm -f -- "$tmp"\n'
                 f'  ((rc == 3)) && die {twice}\n  die {none}; fi\n')
    # what the tool says of the config is not shown: a schema error quotes the value it refused, and that may be a passphrase
    if via == 'borgmatic':
        check = (f'if borgmatic config validate --help >/dev/null 2>&1; then borgmatic config validate --config {conf} >/dev/null 2>&1; '
                 f'else validate-borgmatic-config --config {conf} >/dev/null 2>&1; fi')
    else:
        check = f'{cmd} show >/dev/null 2>&1'
    return body + (f'rm -f -- "$tmp"\nif ! {check}; then cat {conf}.sf-bak >{conf}; die {q(via + " refused it: the config is back as it was")}; fi\n'
                   f'echo {q("retention set (the old config is " + path + ".sf-bak)")}\n')


def retention(db, conn: Conn, jid: str, keep: dict, actor: str) -> dict:
    """Change how many snapshots an imported backup keeps, in its own config. A lower count deletes snapshots at its next prune."""
    from .jobs import get
    j = get(conn, jid)
    if not is_import(j):
        raise ValueError('only an imported backup\'s retention changes here: a deployed job\'s is set in its plan')
    spec = j['spec']
    if spec.get('via') not in OPENS or not spec.get('config'):
        raise ValueError('its retention is in its command line, which the controller does not edit: take it over to change it')
    if not keep or not isinstance(keep, dict):
        raise ValueError('say how many to keep for which level')
    kopia = spec['via'] == 'kopia'
    allowed = backuptools.KEEP if kopia else tuple(spec.get('levels') or {})
    keep_from = spec.get('keep_from') or {}
    for level, n in keep.items():
        if not kopia and level in keep_from:
            key = KEY_NAMES.get(spec['via'], '{}').format(level)
            raise ValueError(f'{key} is inherited from profile {keep_from[level]}, which other profiles use: '
                             'change it there by hand, or take the backup over')
        if level not in allowed:
            raise ValueError(f'Kopia keeps no {level} level' if kopia else f'its config sets no {level} count: only the counts it already sets can change')
        if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n <= backuptools.KEEP_MAX:
            raise ValueError(f'bad count for {level}')
    res = deploy.run(db, j['runner'], retention_script(spec, keep), kind='job-action', ref=f'{jid}:retention', mode='apply', actor=actor,
                     timeout=300)
    if res['status'] == 'ok':
        spec['levels'] = {**(spec.get('levels') or {}), **keep}
        spec['keep'] = ' '.join(f'{k}={v}' for k, v in spec['levels'].items())
        conn.execute('UPDATE jobs SET spec_json = :s WHERE job_id = :j', {'s': json.dumps(spec), 'j': jid})
    return res
