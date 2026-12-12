"""Taking over a restic, Borg or Kopia backup StorageForge did not deploy, and giving it back (design 2026-11-27-backup-tools-design, BK-13).

Take over turns an imported backup (backadopt.py) into backup steps of a new Moves plan, "taken over from HOST", one step per folder it
backs up, filled from what BACKFIND found: the tool, the repository (a folder of the host, a folder of another scanned host, or a storage
service), the retention and the schedule. The repository key is a vault secret the person names, or, for a backup taken over only, the
host's own root-only password file, named by path and left where it is: StorageForge never reads a secret off a host (the owner's answer
to question 10). The imported row keeps what was taken over and into which plan (taken_over), so the plan's deploy acts on what the scan
found on that host and on nothing a plan could name, and a copy of the plan cannot take it over a second time.

On apply, after the new jobs of the host are set up and before their timers are switched on, and only when nothing before it in the host's
script went wrong, the script backs up the old config as CONFIG.sf-takeover-<time> (the config stays where it is), comments out each cron
line that runs it as "#sf-taken-over <line>", takes the x bit off a run-parts script, and disables its timer (the unit file stays).
Nothing is deleted. A cron line may hold a password that never left the host, so the host finds it by redacting each line of the file
again, with BACKFIND's own program carried whole, as pausing an imported backup does. Each job that takes it over records what was taken
over (took_over in its spec_json).

Removing the new job from its plan does not bring the old backup back (it may be stale by then). Give back, on the Jobs page, does, on
purpose: it uncomments the lines, gives the script its x bit and enables the timer again, and from then on the plan's applies leave the old
backup running. The new job keeps running as its plan says until its step is removed. None of these tool commands is lab-tested.
"""
from __future__ import annotations

import json
import re
import shlex
import time

from . import backadopt, backfind, backuptools, deploy, moves, snapjobs
from .db import Conn, loads
from .scriptkit import HELPERS

MARK = '#sf-taken-over '        # how a cron line taken over is commented out, so giving back finds exactly the lines it stopped
LINE_MAX = 8192
USER = re.compile(r'[a-z_][a-z0-9_.-]{0,31}')
MAX_STEPS = 20


# ── the steps a backup taken over becomes ───────────────────────────
def _host_path(repo: str, hs: dict, host: str) -> tuple[dict, str] | None:
    """A repository reached over SSH (ssh://[user@]host[:port]/path, or Borg's [user@]host:/path) as a folder of a scanned host."""
    m = re.fullmatch(r'ssh://(?:[^@/]+@)?(\[[0-9A-Fa-f:.]+\]|[^/:@\[\]]+)(?::\d+)?(/.*)', repo) or \
        re.fullmatch(r'(?:[^@/:]+@)?([A-Za-z0-9][A-Za-z0-9.-]*):(.*)', repo)
    if not m:
        return None
    where, path = m[1].strip('[]'), m[2]
    if not path.startswith('/') or path.startswith('/./') or path.startswith('/~'):
        raise ValueError(f'{repo} is a folder under the login\'s home on {where}, which a job of the controller does not reach: make the step '
                         'by hand with the folder\'s full path')
    rh = moves.find_host(hs, where)
    if not rh:
        raise ValueError(f'{repo} is on {where}, which the controller has not scanned: scan it and set up deploys there, so a job reaches the '
                         'repository with a key of its own')
    if moves.host_slug(rh['name']) == moves.host_slug(host):
        return {'repo_kind': 'local', 'dst': {'host': host, 'path': path}}, path
    return {'repo_kind': 'host', 'dst': {'host': rh['name'], 'path': path}}, path


def _kopia_target(storage: dict, hs: dict, host: str) -> dict:
    t = storage.get('type')
    prefix = (storage.get('prefix') or '').strip('/')
    if t == 'filesystem' and str(storage.get('path') or '').startswith('/'):
        return {'repo_kind': 'local', 'dst': {'host': host, 'path': storage['path']}}
    if t == 's3' and storage.get('bucket'):
        where = f'{storage.get("endpoint") or "s3.amazonaws.com"}/{storage["bucket"]}' + (f'/{prefix}' if prefix else '')
        return {'repo_kind': 'backend', 'backend': 's3', 'backend_where': where}
    if t in ('b2', 'gcs', 'azure') and storage.get('container' if t == 'azure' else 'bucket'):
        name = storage['container' if t == 'azure' else 'bucket']
        return {'repo_kind': 'backend', 'backend': t, 'backend_where': name + (f':{prefix}' if prefix else '')}
    if t == 'webdav' and storage.get('url'):
        return {'repo_kind': 'backend', 'backend': 'webdav', 'backend_where': storage['url']}
    if t == 'rclone' and storage.get('remotePath'):
        return {'repo_kind': 'backend', 'backend': 'rclone', 'backend_where': storage['remotePath']}
    if t == 'sftp' and storage.get('host') and storage.get('path'):
        got = _host_path(f'ssh://{storage["host"]}{"/" if not str(storage["path"]).startswith("/") else ""}{storage["path"]}', hs, host)
        if got:
            return got[0]
    raise ValueError(f'a Kopia repository in {t or "an unknown kind of storage"} is not one a backup step reaches')


def _target(spec: dict, repo: str, hs: dict, host: str) -> dict:
    """Where a repository the backup names is, as a backup step's options: repo_kind, dst, backend, backend_where. ValueError with why
    a step cannot reach it."""
    if '<hidden>' in repo:
        raise ValueError(f'{repo} holds a password the controller only saw hidden: make the step by hand, with the password in the vault')
    if repo.startswith('/'):
        return {'repo_kind': 'local', 'dst': {'host': host, 'path': repo}}
    tool = spec['tool']
    if tool == 'restic':
        kind, _, where = repo.partition(':')
        if kind in backuptools.BACKENDS['restic'] and where:
            return {'repo_kind': 'backend', 'backend': kind, 'backend_where': where}
        if kind == 'sftp':
            got = _host_path('ssh://' + where.replace(':', '', 1) if where.count(':') == 1 else 'ssh://' + where, hs, host)
            if got:
                return got[0]
        raise ValueError(f'{repo} is not a repository a restic step reaches')
    got = _host_path(repo, hs, host)
    if got:
        return got[0]
    raise ValueError(f'{repo} is not a repository a {tool} step reaches')


def _record(jid: str, j: dict) -> dict:
    """What taking it over acts on: the config to back up and the cron lines, scripts and units that run it, as the scan saw them
    (redacted). Each is checked again here, so nothing but a cron file, a crontab or a unit name reaches the script."""
    spec = j['spec']
    entries = []
    for e in spec.get('schedule') or []:
        entry = _entry(e)
        if entry:
            entries.append(entry)
    config = spec.get('config') if spec.get('via') in backadopt.OPENS else None
    return {'from': jid, 'name': j['name'], 'host': j['runner'], 'tool': spec['tool'], 'via': spec.get('via'),
            'config': snapjobs._safe_path(config, 'config') if config else None, 'schedule': entries}


def _entry(e: dict) -> dict | None:
    kind, line = e.get('kind'), str(e.get('line') or '')
    if len(line) > LINE_MAX or '\n' in line or '\0' in line:
        raise ValueError('a cron line of it is not one line')
    if e.get('unit'):
        if not backadopt.UNIT.fullmatch(e['unit']) or kind not in ('timer', 'service'):
            raise ValueError('bad unit name')
        return {'kind': kind, 'unit': e['unit'], 'file': e.get('file') or '', 'line': line}
    f = str(e.get('file') or '')
    if kind == 'script':
        return {'kind': 'script', 'file': snapjobs._cron_file(f), 'line': line}
    if kind == 'cron':
        if f.startswith('crontab:'):
            if not USER.fullmatch(f.split(':', 1)[1]):
                raise ValueError('bad crontab user')
        else:
            snapjobs._cron_file(f)
        return {'kind': 'cron', 'file': f, 'line': line}
    return None


def _plan_name(conn: Conn, base: str, host: str) -> str:
    tail = f', taken over from {host}'
    base = base[:max(10, 80 - len(tail) - 6)] + tail
    names = {r[0].lower() for r in conn.all('SELECT name FROM move_plans')}
    return next(n for n in (base if i == 1 else f'{base} ({i})' for i in range(1, 10000)) if n.lower() not in names)


def _load_import(conn: Conn, jid: str) -> dict:
    from .jobs import get
    try:
        j = get(conn, jid)
    except (LookupError, ValueError):
        raise ValueError(f'{jid} is not an imported backup: only a restic, Borg or Kopia backup the controller did not deploy is taken over') from None
    if not backadopt.is_import(j):
        raise ValueError(f'{jid} is not an imported backup: only a restic, Borg or Kopia backup the controller did not deploy is taken over')
    t = j['spec'].get('taken_over')
    if t and not t.get('given_back'):
        raise ValueError(f'{j["name"]} is already taken over into Moves plan #{t["plan"]}: give it back first, or remove that plan')
    return j


def take_over(conn: Conn, jid: str, actor: str, *, key_secret: str | None = None, key_file: str | None = None,
              credentials: list | None = None, sources: list | None = None, repository: str | None = None,
              also: list[str] | None = None) -> dict:
    """Make the backup steps that take over the imported backup jid, as a new Moves plan. Changes nothing on the host: the plan's apply
    does. Returns {plan, steps, notes}: the notes say what was not carried over."""
    j = _load_import(conn, jid)
    host = j['runner']
    group = [j]
    seen_ids = {jid}
    for extra_id in also or ():
        if extra_id in seen_ids:
            continue
        extra = _load_import(conn, extra_id)
        if moves.host_slug(extra['runner']) != moves.host_slug(host):
            raise ValueError(f'{extra["name"]} is on {extra["runner"]}, not on {host}')
        seen_ids.add(extra_id)
        group.append(extra)
    group_keys = {x['spec'].get('key') for x in group}
    for x in group:
        for e in x['spec'].get('schedule') or []:
            unmatched = [k for k in (e.get('shared_with') or []) if k not in group_keys]
            if unmatched:
                locs = [k.split('#', 1)[1] if '#' in k else k for k in unmatched]
                raise ValueError(f'its cron line also runs locations {", ".join(locs)}: take them over together, or change the line by hand')
    if not key_secret and not key_file:
        raise ValueError('name the repository key: a vault secret, or the host\'s own password file by its path')
    if key_file and not key_secret:
        backuptools._path(key_file, 'the host\'s own password file')
    notes: list[str] = []
    hs = moves.hosts(conn)
    steps: list[dict] = []
    steps_by_jid: dict[str, list[str]] = {}
    for x in group:
        spec = x['spec']
        named = [r for r in spec.get('repositories') or ([spec['repository']] if spec.get('repository') else []) if isinstance(r, str)]
        repo_arg = repository if x['id'] == jid else None
        if spec['tool'] == 'kopia' and spec.get('storage'):
            if repo_arg:
                raise ValueError('a Kopia connection names one repository: leave the repository out')
            target = _kopia_target(spec['storage'], hs, host)
        else:
            if repo_arg and repo_arg not in named:
                raise ValueError(f'{repo_arg} is not a repository this backup names: {", ".join(named) or "it names none"}')
            target, why = None, []
            for r in [repo_arg] if repo_arg else named:
                try:
                    target = _target(spec, r, hs, host)
                    break
                except ValueError as exc:
                    why.append(str(exc))
            if target is None:
                raise ValueError('; '.join(why) or f'{x["name"]} names no repository the controller could read: make the step by hand')
            notes += [f'not taken: {w}' for w in why]
        src_arg = sources if x['id'] == jid else None
        folders = [str(p) for p in (src_arg if src_arg else spec.get('sources') or []) if str(p).strip()]
        if not folders:
            raise ValueError(f'say which folder to back up: {x["name"]} names none the controller could read')
        levels = spec.get('levels') or {}
        keep = {k: v for k, v in levels.items() if k in backuptools.KEEP}
        if set(levels) - set(keep):
            notes.append(f'its {", ".join(sorted(set(levels) - set(keep)))} retention is not one a backup step keeps: it was left out')
        schedule = x.get('schedule') or 'daily'
        if spec.get('via') == 'autorestic':
            own = (spec.get('own_schedule') or {}).get('backup') or []
            if own and isinstance(own[0], str):
                schedule = backadopt._cron_to_calendar(own[0]) or own[0]
        if schedule not in moves.SCHEDULES and not moves.CALENDAR_RE.fullmatch(schedule):
            notes.append(f'its schedule "{schedule}" is not a systemd calendar time: the step runs daily')
            schedule = 'daily'
        excludes = [ex for ex in spec.get('excludes') or [] if isinstance(ex, str) and moves.EXCLUDE_RE.fullmatch(ex)] if spec['tool'] in ('borg', 'restic') else []
        if spec.get('exclude_files'):
            notes.append(f'its exclude file(s) ({", ".join(spec["exclude_files"])}) were not read and are not carried over')
        if spec.get('ssh_options_present'):
            notes.append("its SSH options are not carried: the job's SSH follows the key exchange policy")
        opts = {'tool': spec['tool'], 'repo_kind': target['repo_kind'], 'keep': keep, 'schedule': schedule,
                'one_fs': bool(spec.get('one_fs')), 'takeover': x['id'],
                **({'key_secret': key_secret} if key_secret else {}), **({'key_file': key_file} if key_file else {})}
        comp = spec.get('compression')
        if comp:
            if comp in backuptools.COMPRESSION.get(spec['tool'], ()):
                opts['compression'] = comp
            else:
                notes.append(f'its compression "{comp}" is not one a {spec["tool"]} backup step offers: the default is used')
        if spec.get('check') in backuptools.CHECKS:
            opts['check'] = spec['check']
        if isinstance(spec.get('check_data'), int) and not isinstance(spec.get('check_data'), bool) and 0 <= spec['check_data'] <= 100:
            opts['check_data'] = spec['check_data']
        for item in spec.get('check_unmapped') or []:
            notes.append(f'its check setting ({item}) cannot be mapped directly to a backup step')
        if target['repo_kind'] == 'backend':
            opts.update(backend=target['backend'], backend_where=target['backend_where'], credentials=list(credentials or []))
        my_ids = []
        for f in folders:
            sid = f's{len(steps) + 1}'
            steps.append({'id': sid, 'method': 'backup', 'note': f'taken over from {host}: {x["name"]}', 'src': {'host': host, 'path': f},
                          'dst': dict(target.get('dst') or {'host': host}), 'excludes': excludes, 'options': dict(opts)})
            my_ids.append(sid)
        steps_by_jid[x['id']] = my_ids
    if len(steps) > MAX_STEPS:
        raise ValueError(f'at most {MAX_STEPS} folders')
    notes.append('the new jobs\' retention looks only at their own snapshots: what the old backup saved stays in the repository as it is')
    names_str = ', '.join(x['name'] for x in group)
    ids_str = ', '.join(x['id'] for x in group)
    body = {'name': _plan_name(conn, j['name'], host), 'steps': steps,
            'notes': f'Takes over {names_str} on {host} ({ids_str}). The apply backs up its config, comments out its cron lines or disables its '
                     'timer, and deletes nothing. Removing these steps does not bring it back: Give back on the Jobs page does.'}
    pid = moves.save_plan(conn, body, actor)
    now = int(time.time())
    for x in group:
        taken = {'plan': pid, 'steps': steps_by_jid[x['id']], 'at': now, 'by': actor, 'record': _record(x['id'], x)}
        conn.execute('UPDATE jobs SET spec_json = :s WHERE job_id = :j', {'s': json.dumps({**x['spec'], 'taken_over': taken}), 'j': x['id']})
    return {'plan': pid, 'steps': len(steps), 'notes': notes}


def record(conn: Conn, plan_id: int, step_id: str, host: str, takeover: str) -> dict:
    """What a backup step of plan_id takes over, for its job's spec (took_over): the imported row's record when it was taken over into
    this plan, or what an earlier apply of this plan recorded when that row is gone. given_back when it was given back. ValueError
    otherwise: a plan never acts on a backup nobody took over into it."""
    rows = conn.all('SELECT runner_host, spec_json FROM jobs WHERE job_id = :j', {'j': takeover})
    t = (loads(rows[0][1]) or {}).get('taken_over') if rows else None
    if t:
        if int(t['plan']) != int(plan_id):
            raise ValueError(f'it takes over {takeover}, which was not taken over into this plan (it was into Moves plan #{t["plan"]}): '
                             'take it over from the Jobs page')
        if moves.host_slug(rows[0][0]) != moves.host_slug(host):
            raise ValueError(f'it takes over {takeover}, a backup of {rows[0][0]}, not of {host}')
        return {**t['record'], 'plan': int(plan_id), **({'given_back': t['given_back']} if t.get('given_back') else {})}
    for (spec,) in conn.all("SELECT spec_json FROM jobs WHERE plan_id = :p AND method = 'backup' ORDER BY job_id", {'p': plan_id}):
        took = (loads(spec) or {}).get('took_over')
        if took and took.get('from') == takeover:
            return took
    raise ValueError(f'it takes over {takeover}, which was not taken over into this plan: take it over from the Jobs page')


def check_line(conn: Conn, plan_id: int | None, step_id: str, host: str, takeover: str) -> tuple[str, str]:
    """The step check's line for a backup step that takes another over."""
    try:
        if plan_id is not None:
            rec = record(conn, plan_id, step_id, host, takeover)
        else:
            rows = conn.all('SELECT name, runner_host FROM jobs WHERE job_id = :j', {'j': takeover})
            rec = {'name': rows[0][0], 'host': rows[0][1]} if rows else {'name': takeover, 'host': host}
    except ValueError as exc:
        return 'crit', str(exc)
    if rec.get('given_back'):
        return 'note', f'{rec["name"]} was given back: the apply leaves it running as {host} set it up'
    return 'note', (f'takes over {rec["name"]} on {host}: once everything before it on {host} went well, the apply copies its config to '
                    'CONFIG.sf-takeover-<time>, comments out its cron lines (#sf-taken-over) or disables its timer, and deletes nothing. '
                    'Removing this step does not bring it back: Give back on the Jobs page does')


# ── on the host ─────────────────────────────────────────────────────
_SWAP = backadopt._SWAP.replace('swap_red()', 'to_swap()').replace('"$R"', '"$TO_RED"')
assert 'to_swap()' in _SWAP and '"$TO_RED"' in _SWAP, 'backadopt._SWAP changed: carry it again'

# The host's own redaction (BACKFIND's REDACT, carried whole) finds a cron line the scan only saw redacted; R is HELPERS' colour, so the
# program is TO_RED here. Every function prints what it did and never a line of a cron file, which may hold a password.
TAKEOVER_KIT = "TO_MARK='" + MARK + "'\nTO_RED='" + backfind.REDACT + "'\n" + _SWAP + r"""to_read() { # file|crontab:user tmp -> its lines in tmp, and TO_WHERE, what to call it. 2: it is not there
  TO_USER='' TO_WHERE=$1
  if [[ $1 == crontab:* ]]; then TO_USER=${1#crontab:} TO_WHERE="$TO_USER's crontab"; crontab -u "$TO_USER" -l >"$2" 2>/dev/null || return 2
  else [[ -e $1 ]] || return 2; cat -- "$1" >"$2" 2>/dev/null || return 1; fi
}
to_write() { # file|crontab:user tmp: tmp back where it came from, the file keeping its owner and mode
  if [[ -n $TO_USER ]]; then crontab -u "$TO_USER" "$2"; else cat -- "$2" >"$1"; fi
}
to_cron() { # apply file line: the cron line whose redaction is line, commented out as #sf-taken-over <line>
  local in tmp rc=0; in=$(mktemp) && tmp=$(mktemp) || { conflict "could not make a temporary file"; return 1; }
  to_read "$2" "$in" || rc=$?
  if ((rc == 2)); then info "$TO_WHERE is not there any more: nothing to comment out"
  elif ((rc)); then conflict "could not read $TO_WHERE"
  elif FROM=$3 PAUSE=1 P=$TO_MARK to_swap "$in" "$tmp"; then
    if (($1)); then
      if to_write "$2" "$tmp"; then doing "commented out its line in $TO_WHERE (#sf-taken-over)"; else conflict "could not change $TO_WHERE"; rc=1; fi
    else missing "would comment out its line in $TO_WHERE (#sf-taken-over)"; fi
  elif FROM=$3 PAUSE=0 P=$TO_MARK to_swap "$in" /dev/null; then ok "its line in $TO_WHERE is commented out (#sf-taken-over)"
  else info "its line is not in $TO_WHERE as the scan saw it: nothing to comment out there"; fi
  rm -f -- "$in" "$tmp"; return "$rc"
}
to_uncron() { # file line: the line commented out as #sf-taken-over, back as it was
  local in tmp rc=0; in=$(mktemp) && tmp=$(mktemp) || { conflict "could not make a temporary file"; return 1; }
  to_read "$1" "$in" || rc=$?
  if ((rc == 2)); then conflict "$TO_WHERE is not there any more: put its line back by hand"
  elif ((rc)); then conflict "could not read $TO_WHERE"
  elif FROM=$2 PAUSE=0 P=$TO_MARK to_swap "$in" "$tmp"; then
    if to_write "$1" "$tmp"; then doing "put its line in $TO_WHERE back"; else conflict "could not change $TO_WHERE"; rc=1; fi
  elif FROM=$2 PAUSE=1 P=$TO_MARK to_swap "$in" /dev/null; then ok "its line in $TO_WHERE runs already"
  else conflict "its line is not in $TO_WHERE, commented out or not: put it back by hand"; fi
  rm -f -- "$in" "$tmp"; return "$rc"
}
to_take_conf() { # apply config: a copy beside it, CONFIG.sf-takeover-<time>, once. The config stays where it is, as it is
  local b
  if [[ ! -f $2 ]]; then info "$2 is not there any more: nothing to back up"; return 0; fi
  for b in "$2".sf-takeover-*; do [[ -e $b ]] && { ok "$2 is backed up as $b"; return 0; }; done
  if (($1)); then
    b=$2.sf-takeover-$(date +%Y%m%d-%H%M%S)
    if cp -p -- "$2" "$b"; then doing "backed up $2 as $b (the config stays where it is)"; else conflict "could not back up $2: nothing was taken over"; return 1; fi
  else missing "would copy $2 to $2.sf-takeover-<time> (the config stays where it is)"; fi
}
to_script_mode_file() {
  printf "%s/.%s.sf-takeover-mode" "${1%/*}" "${1##*/}"
}
to_script() { # apply file: save the original mode before clearing execute bits
  local mode saved
  if [[ ! -e $2 ]]; then info "$2 is not there any more"
  elif [[ ! -x $2 ]]; then ok "$2 does not run (no x bit)"
  elif (($1)); then
    saved=$(to_script_mode_file "$2")
    if [[ ! -f $2 || -L $2 ]] || ! mode=$(stat -c %a -- "$2") || [[ ! $mode =~ ^[0-7]{1,4}$ ]]; then
      conflict "could not read the mode of $2"; return 1
    fi
    if ! (umask 077; set -o noclobber; printf "%s\n" "$mode" >"$saved"); then
      # A retry after saving the mode but before chmod can reuse the same record.
      if [[ ! -f $saved || -L $saved || $(cat -- "$saved") != "$mode" ]]; then
        conflict "could not record the mode of $2"; return 1
      fi
    fi
    if chmod a-x -- "$2"; then doing "took the x bit off $2, so run-parts passes it by"; else conflict "could not change $2"; return 1; fi
  else missing "would take the x bit off $2, so run-parts passes it by"; fi
}
to_script_back() { # file: add back only the original execute bits
  local mode original saved
  saved=$(to_script_mode_file "$1")
  if [[ ! -f $1 || -L $1 ]]; then conflict "$1 is not a regular script"; return 1; fi
  if [[ -e $saved || -L $saved ]]; then
    if [[ ! -f $saved || -L $saved ]] || ! read -r original <"$saved" || [[ ! $original =~ ^[0-7]{1,4}$ ]] ||
       ! mode=$(stat -c %a -- "$1") || [[ ! $mode =~ ^[0-7]{1,4}$ ]]; then
      conflict "could not read the saved mode for $1"; return 1
    fi
    if ! chmod "$(printf "%o" "$((8#$mode | (8#$original & 0111)))")" -- "$1" || ! rm -- "$saved"; then
      conflict "could not restore the execute bits of $1"; return 1
    fi
  elif [[ ! -x $1 ]] && ! chmod u+x -- "$1"; then
    conflict "could not change $1"; return 1
  fi
  doing "restored the execute bits of $1"
}
to_unit() { # apply unit [--now]: disabled, its unit file left where it is
  local st; st=$(systemctl is-enabled "$2" 2>/dev/null)
  if [[ $st != enabled ]]; then ok "$2 is not enabled (${st:-not found})"
  elif (($1)); then if systemctl disable ${3:+"$3"} "$2" >/dev/null 2>&1; then doing "disabled $2 (its unit file stays)"; else conflict "could not disable $2"; return 1; fi
  else missing "would disable $2 (its unit file stays)"; fi
}
to_unit_back() { # unit [--now]: enabled again
  local st; st=$(systemctl is-enabled "$1" 2>/dev/null)
  if [[ $st == enabled ]]; then ok "$1 is enabled"
  elif systemctl enable ${2:+"$2"} "$1" >/dev/null 2>&1; then doing "enabled $1 again"
  else conflict "could not enable $1"; return 1; fi
}
"""


def _acts(rec: dict, apply: bool) -> list[str]:
    q, a = shlex.quote, '1' if apply else '0'
    out = []
    for e in (_entry(x) for x in rec.get('schedule') or []):
        if not e:
            continue
        if e.get('unit'):
            timer = e['kind'] == 'timer'
            out.append(f'to_unit {a} {q(e["unit"] + (".timer" if timer else ".service"))}{" --now" if timer else ""}')
        elif e['kind'] == 'script':
            out.append(f'to_script {a} {q(e["file"])}')
        else:
            out.append(f'to_cron {a} {q(e["file"])} {q(e["line"])}')
    return out


def host_section(rec: dict, apply: bool, paused: bool) -> str:
    """The jobs deploy's part for one backup taken over, after the jobs that take it over. An apply acts only when nothing before it in the
    script went wrong (PROBLEMS), and not while those jobs are paused: until then the old backup keeps running. A report says what an
    apply would do and changes nothing."""
    q = shlex.quote
    name = rec['name']
    if rec.get('given_back'):
        return f'info {q(name + " was given back: it runs as this host set it up, and this plan leaves it alone")}\n'
    acts = _acts(rec, apply)
    if not acts and not rec.get('config'):
        return f'info {q("no cron line or timer was found for " + name + ": nothing to turn off")}\n'
    conf = rec.get('config')
    if conf:
        body = f'if to_take_conf {1 if apply else 0} {q(snapjobs._safe_path(conf, "config"))}; then\n' + ''.join(f'  {x}\n' for x in acts) + 'fi\n'
    else:
        body = ''.join(f'{x}\n' for x in acts)
    if not apply:
        return body + f'info {q("removing these jobs from the plan does not bring " + name + " back: Give back on the Jobs page does")}\n'
    if paused:
        return f'info {q("the jobs that take over " + name + " are paused, so it keeps running as this host set it up until they are resumed and the plan is applied again")}\n'
    return ('if ((PROBLEMS == 0)); then\n' + ''.join('  ' + x + '\n' for x in body.splitlines()) +
            f'else info {q("something above did not work, so " + name + " keeps running as this host set it up: the next apply takes it over")}; fi\n')


def give_back_script(rec: dict) -> str:
    """Give back: each line commented out as #sf-taken-over back as it was, each script its x bit, each unit enabled again. The saved script mode is cleared after restoration. The backup of its config stays."""
    q = shlex.quote
    out = []
    for e in (_entry(x) for x in rec.get('schedule') or []):
        if not e:
            continue
        if e.get('unit'):
            timer = e['kind'] == 'timer'
            out.append(f'to_unit_back {q(e["unit"] + (".timer" if timer else ".service"))}{" --now" if timer else ""}')
        elif e['kind'] == 'script':
            out.append(f'to_script_back {q(e["file"])}')
        else:
            out.append(f'to_uncron {q(e["file"])} {q(e["line"])}')
    if not out:
        raise ValueError(f'no cron line or timer was taken over from {rec["name"]}: there is nothing to give back')
    return ('set -uo pipefail\nAPPLY=1\n' + HELPERS + TAKEOVER_KIT + f'section {q("gives back " + rec["name"])}\n' + '\n'.join(out) + '\n'
            + 'if ((PROBLEMS)); then echo "not everything could be given back"; exit 1; fi\n'
            + f'echo {q("given back: " + rec["name"] + " runs as this host set it up")}\n')


def _given(conn: Conn, rec: dict, given: dict):
    """Given back, wherever it is recorded: the imported row and every job that took it over."""
    rows = conn.all('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': rec['from']})
    if rows:
        spec = loads(rows[0][0]) or {}
        if spec.get('taken_over'):
            spec['taken_over']['given_back'] = given
            conn.execute('UPDATE jobs SET spec_json = :s WHERE job_id = :j', {'s': json.dumps(spec), 'j': rec['from']})
    for jid, raw in conn.all("SELECT job_id, spec_json FROM jobs WHERE method = 'backup' AND plan_id IS NOT NULL"):
        spec = loads(raw) or {}
        if (spec.get('took_over') or {}).get('from') == rec['from'] and not spec['took_over'].get('given_back'):
            spec['took_over']['given_back'] = given
            conn.execute('UPDATE jobs SET spec_json = :s WHERE job_id = :j', {'s': json.dumps(spec), 'j': jid})


def give_back(db, conn: Conn, jid: str, actor: str) -> dict:
    """Give back what a job took over, or what was taken over from an imported backup: its cron lines, scripts and timers run it again,
    and the plan's applies leave it alone from now on. The jobs that took it over keep running as their plan says."""
    from .jobs import get
    j = get(conn, jid)
    if backadopt.is_import(j):
        t = j['spec'].get('taken_over')
        rec = {**t['record'], **({'given_back': t['given_back']} if t.get('given_back') else {})} if t else None
    else:
        rec = j['spec'].get('took_over')
    if not rec:
        raise ValueError(f'{jid} took nothing over and was not taken over: there is nothing to give back')
    if rec.get('given_back'):
        raise ValueError(f'{rec["name"]} was given back already: it runs as its host set it up')
    res = deploy.run(db, rec['host'], give_back_script(rec), kind='job-action', ref=f'{jid}:give-back', mode='apply', actor=actor, timeout=300)
    if res['status'] == 'ok':
        _given(conn, rec, {'at': int(time.time()), 'by': actor})
        res['note'] = (f'{rec["name"]} runs again as its host set it up. A job that took it over keeps running as its plan says: remove its '
                       'step from the plan to stop it')
    return res
