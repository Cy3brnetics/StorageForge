"""The restore-test plan step (roadmap section 4.2, Backup and recovery; docs/toolbox.md): the latest snapshot of a folder, restored from
a restic, Borg or Kopia repository into a scratch folder, and the SHA-256 of its files compared with the folder as it is now.

Only files whose modification time is not after the snapshot are compared, since a file changed since then is meant to differ: a
sample of them (all, up to the number given), and each one that differs is a failure. A file that is not in the restore is counted
apart, since an exclude rule may have left it out on purpose. A restore that fails (a damaged repository, a wrong key) fails the test
loudly. The scratch folder is made for the run (sf-restore-XXXXXX under the folder given, which should be a dataset of its own) and
removed after it, and nothing else is written: the source is only read.

The repository key is a vault secret (field secret), brought on the runner's stdin when the plan is applied, as for every step that
names one, and kept in a root-only file (/var/lib/storageforge-tools/restore-tests/NAME.key) for the timer: restic reads it through
RESTIC_PASSWORD_FILE, Borg through BORG_PASSCOMMAND and Kopia from KOPIA_PASSWORD in its own environment, so it is on no command line. A
Kopia repository named here is a folder, connected with a config file of the run's own inside the scratch folder, which goes with it.
With a schedule, the step writes a script of the same function and a systemd timer that runs it daily or weekly. Each run writes one
line, NAME.last, which the Toolbox adapter of restic, Borg and Kopia reads with the infrastructure reading: the last verified restore,
shown on the tool's panel.

A restore test can name a backup job StorageForge deployed (field job, BK-14) instead of a repository and a key: it then runs on that
job's host with the job's own files, through `storageforge-job restore-latest JOB SCRATCH`, which restores the newest snapshot of the
job's folder with the job's key file, credentials, repository host and routes. No second copy of the key is made, and one an earlier
version of the test kept is removed. Such a test depends on the job being deployed on its host; it fails loudly, with the reason, when
the job is not there. A job whose key is released at each run, a backup StorageForge did not deploy and the retention job of an
append-only repository are refused, since none of them leaves a key on the host for the test to use.

No apostrophes in the Bash below: the script text is checked for values that could end a quoted word.
"""
from __future__ import annotations

import posixpath
import re
import shlex

from . import changes, pqpolicy, toolbox
from .changes import F
from .db import loads
from .scriptkit import KEX_RSH_FN, RELOAD_SYSTEMD

ARGS = ('name', 'tool', 'repo', 'secret', 'source', 'scratch', 'sample', 'schedule')     # the job, when named, comes after (_args_of)
TOOLS = ('restic', 'borg', 'kopia')
SCHEDULES = ('none', 'daily', 'weekly')
RT_DIR = f'{toolbox.TOOLS_HOME}/restore-tests'
RT_LIB = '/usr/local/lib/storageforge'
UNITS = '/etc/systemd/system'
# a repository: a folder, or restic's sftp:, rest:, s3:, b2:, rclone: forms, or Borg's ssh:// and user@host:path. No space, no quote,
# never a leading dash (it would read as an option)
REPO = re.compile(r'[A-Za-z0-9_./][A-Za-z0-9_.:/@+=~-]{0,299}')
JOB = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')       # a job id, as storageforge-job allows it

BASH = KEX_RSH_FN + r"""
# ── restore tests (steps_restoretest.py) ─
rt_done() { # verdict message: the line the adapter reads, and the scratch folder removed
  local line
  line=$(printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" "$(date +%s)" "$RT_NAME" "$RT_TOOL" "$1" "$RT_COMPARED" "$RT_BAD" "$RT_ABSENT" "$(printf "%s" "$2" | tr "\t\n" "  " | cut -c1-300)")
  install -d -m 0700 -- "@RTDIR@" && printf "%s\n" "$line" >"@RTDIR@/$RT_NAME.last"
  if [[ -n $RT_WORK && $RT_WORK == "$RT_SCRATCH"/sf-restore-* && -d $RT_WORK ]]; then rm -rf -- "$RT_WORK"; fi
  if [[ $1 == ok ]]; then ok "restore test $RT_NAME: $2"; else conflict "restore test $RT_NAME FAILED: $2"; fi
  return 0
}
rt_restore_test() { # name tool repo keyfile source scratch sample [job] [kex]: restore the latest snapshot of source, compare SHA-256, record the result
  # kex: for a repository reached over SSH, the mode StorageForge decided for its host when it wrote this (strict, prefer, prefer@UNTIL)
  RT_NAME=$1 RT_TOOL=$2 RT_SCRATCH=$6 RT_WORK= RT_COMPARED=0 RT_BAD=0 RT_ABSENT=0
  local repo=$3 key=$4 source=${5%/} sample=${7:-200} job=${8:-} snap= se rc=0 out f got want archive line bad= kc kw=() kex= ro=() rsh=
  [[ $sample =~ ^[0-9]+$ ]] && ((sample > 0)) || sample=200
  command -v "$RT_TOOL" >/dev/null || { rt_done failed "$RT_TOOL is not installed here"; return 0; }
  if [[ -n $job ]]; then
    command -v storageforge-job >/dev/null || { rt_done failed "storageforge-job is not on this host: deploy the plan of backup job $job first"; return 0; }
  else
    [[ -r $key ]] || { rt_done failed "the repository key is not on this host"; return 0; }
  fi
  [[ -d $source ]] || { rt_done failed "$source is not a folder here, and it is what the restore is compared with"; return 0; }
  if [[ -n ${9:-} && -z $job ]]; then    # restic sftp.args and Borg BORG_RSH: the ssh they start takes the policy key exchange
    kex=$(sf_kex_opt "$9") || { rt_done failed "no post-quantum SSH key exchange to the repository from here"; return 0; }
    ro=(-o "sftp.args=$kex") rsh=$(sf_kex_rsh "$9")
  fi
  # a folder that is there is not ours to chmod: only the sf-restore-XXXXXX folder inside it is made private
  [[ -d $RT_SCRATCH ]] || install -d -m 0700 -- "$RT_SCRATCH" || { rt_done failed "could not make $RT_SCRATCH"; return 0; }
  RT_WORK=$(mktemp -d "$RT_SCRATCH/sf-restore-XXXXXX") || { RT_WORK=; rt_done failed "could not make a scratch folder in $RT_SCRATCH"; return 0; }
  if [[ -n $job ]]; then   # the job restores its newest snapshot of its folder, whole, with its own key and settings
    out=$(storageforge-job restore-latest "$job" "$RT_WORK" 2>&1) || rc=$?
    snap=$(sed -n "s/^snapshot [^ ]* of //p" <<<"$out" | head -n 1)
    [[ -n $snap ]] || ((rc)) || { rt_done failed "no snapshot of backup job $job was restored"; return 0; }
  else
  case $RT_TOOL in
    restic)   # sftp.args only with the policy word in it, as BORG_RSH below: never the plain ssh restic starts by default
      if [[ ${#ro[@]} -eq 0 && $repo == sftp:* ]]; then
        rt_done failed "$repo is reached over SSH, and this test was written without the key exchange for its host: plan it again"; return 0
      fi
      snap=$(RESTIC_REPOSITORY=$repo RESTIC_PASSWORD_FILE=$key restic ${ro[@]+"${ro[@]}"} snapshots --json --latest 1 --path "$source" 2>/dev/null | grep -o "\"time\":\"[^\"]*\"" | tail -n 1 | cut -d\" -f4) || true
      [[ -n $snap ]] || { rt_done failed "no snapshot of $source in the repository, or the repository cannot be read"; return 0; }
      out=$(RESTIC_REPOSITORY=$repo RESTIC_PASSWORD_FILE=$key restic ${ro[@]+"${ro[@]}"} restore latest --path "$source" --target "$RT_WORK" 2>&1) || rc=$?
      ;;
    borg)   # BORG_RSH only with the policy word in it: a repository over SSH never falls back to the plain ssh Borg starts by default
      if [[ -z $rsh && ( $repo == ssh://* || ( $repo == *:* && ${repo%%:*} != */* ) ) ]]; then
        rt_done failed "$repo is reached over SSH, and this test was written without the key exchange for its host: plan it again"; return 0
      fi
      line=$([[ -z $rsh ]] || export BORG_RSH=$rsh; BORG_REPO=$repo BORG_PASSCOMMAND="cat $key" borg list --last 1 --format "{archive}{TAB}{time}{NL}" 2>/dev/null | tail -n 1) || true
      IFS=$'\t' read -r archive snap <<<"$line"
      [[ -n $archive && -n $snap ]] || { rt_done failed "no archive in the repository, or the repository cannot be read"; return 0; }
      out=$(cd "$RT_WORK" && { [[ -z $rsh ]] || export BORG_RSH=$rsh; } && BORG_REPO=$repo BORG_PASSCOMMAND="cat $key" borg extract "::$archive" "${source#/}" 2>&1) || rc=$?
      ;;
    kopia)   # a folder repository, connected with a config file of this run, inside the scratch folder; the key in its environment only
      kc=$RT_WORK/.sf-kopia
      mkdir -m 0700 -- "$kc" || { rt_done failed "could not make $kc"; return 0; }
      kw=("--config-file=$kc/repository.config" "--log-dir=$kc/logs")
      if ! KOPIA_PASSWORD=$(<"$key") KOPIA_CHECK_FOR_UPDATES=false kopia "${kw[@]}" repository connect filesystem "--path=$repo" "--cache-directory=$kc/cache" --no-persist-credentials >/dev/null 2>&1; then
        rt_done failed "the Kopia repository at $repo cannot be opened with the key"; return 0
      fi
      snap=$(KOPIA_PASSWORD=$(<"$key") KOPIA_CHECK_FOR_UPDATES=false kopia "${kw[@]}" snapshot list "$source" --json 2>/dev/null | grep -oE "\"startTime\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" | tail -n 1 | cut -d\" -f4) || true
      [[ -n $snap ]] || { rt_done failed "no snapshot of $source in the repository, or the repository cannot be read"; return 0; }
      mkdir -p -- "$RT_WORK${source%/*}"
      out=$(KOPIA_PASSWORD=$(<"$key") KOPIA_CHECK_FOR_UPDATES=false kopia "${kw[@]}" snapshot restore "$source" "$RT_WORK$source" 2>&1) || rc=$?
      ;;
    *) rt_done failed "$RT_TOOL is not restic, borg or kopia"; return 0 ;;
  esac
  fi
  if ((rc)); then rt_done failed "the restore failed (exit $rc): $(tail -n 2 <<<"$out" | tr "\n" " ")"; return 0; fi
  se=$(date -d "$snap" +%s 2>/dev/null) || { rt_done failed "the snapshot time $snap cannot be read"; return 0; }
  info "snapshot of $(date -d "@$se" "+%F %T"), restored into $RT_WORK"
  while IFS= read -r -d "" f; do
    got=$RT_WORK$f
    if [[ ! -f $got ]]; then RT_ABSENT=$((RT_ABSENT + 1)); continue; fi
    want=$(sha256sum -- "$f" | cut -c1-64) got=$(sha256sum -- "$got" | cut -c1-64)
    RT_COMPARED=$((RT_COMPARED + 1))
    if [[ $want != "$got" ]]; then RT_BAD=$((RT_BAD + 1)); ((RT_BAD <= 5)) && bad+=" ${f#"$source"/}"; fi
  done < <(find "$source" -type f ! -newermt "@$se" -print0 2>/dev/null | shuf -z -n "$sample" 2>/dev/null)
  if ((RT_BAD)); then rt_done failed "$RT_BAD of $RT_COMPARED files differ from the source although they did not change since the snapshot:$bad"; return 0; fi
  if ((!RT_COMPARED)); then rt_done failed "nothing to compare: no file of $source older than the snapshot is in the restore"; return 0; fi
  rt_done ok "$RT_COMPARED files compared, their SHA-256 match$( ((RT_ABSENT)) && echo "; $RT_ABSENT older files are not in the backup (an exclude rule?)")"
}
rt_schedule() { # name tool repo keyfile source scratch sample schedule [job] [kex]: a script of the same function and a timer, or none
  local name=$1 schedule=$8 script=@RTLIB@/restore-test-$1.sh unit=@UNITS@/sf-restore-test-$1 new changed=0 p=${PROBLEMS:-0}
  if [[ $schedule == none ]]; then
    if [[ -e $unit.timer ]] && act "remove the timer of restore test $name"; then
      systemctl disable --now "sf-restore-test-$name.timer" >/dev/null 2>&1 || true
      rm -f -- "$unit.timer" "$unit.service" "$script"; reload_systemd || true
    fi
    return 0
  fi
  new=$(mktemp) || { conflict "could not make a temporary file"; return 0; }
  {
    cat <<"RTEOF"
#!/usr/bin/env bash
# Written by StorageForge: a restore test, run by its timer. It reads the source, restores into a scratch folder it removes after.
set -uo pipefail
PATH=$PATH:/usr/local/bin:/usr/sbin:/sbin
APPLY=1 PROBLEMS=0
ok() { echo "ok: $*"; }; info() { echo "info: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }
RTEOF
    declare -f rt_done rt_restore_test
    [[ -z ${10:-} ]] || declare -f sf_kex_opt sf_kex_mode sf_kex_rsh    # the timer works the key exchange out at each run (a prefer ends at its until)
    printf "rt_restore_test %q %q %q %q %q %q %q" "$1" "$2" "$3" "$4" "$5" "$6" "$7"
    [[ -n ${9:-} || -n ${10:-} ]] && printf " %q" "${9:-}"
    [[ -n ${10:-} ]] && printf " %q" "${10}"
    printf "\nexit \$((PROBLEMS > 0))\n"
  } >"$new"
  if [[ -f $script ]] && cmp -s "$new" "$script"; then ok "$script is the restore test this plan makes"
  elif act "write $script"; then install -d -m 0755 -- "${script%/*}"; install -m 0700 -- "$new" "$script"; changed=1; fi
  rm -f -- "$new"
  new=$(printf "[Unit]\nDescription=StorageForge restore test %s\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=%s\nNice=10\nIOSchedulingClass=idle\n" "$name" "$script")
  if [[ -f $unit.service && $(cat "$unit.service") == "$new" ]]; then :
  elif act "write $unit.service"; then mkdir -p -- "${unit%/*}"; printf "%s\n" "$new" >"$unit.service"; changed=1; fi
  new=$(printf "[Unit]\nDescription=StorageForge restore test %s, %s\n\n[Timer]\nOnCalendar=%s\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n" "$name" "$schedule" "$schedule")
  if [[ -f $unit.timer && $(cat "$unit.timer") == "$new" ]]; then :
  elif act "write $unit.timer ($schedule)"; then printf "%s\n" "$new" >"$unit.timer"; changed=1; fi
  if ((APPLY)); then
    # also when nothing was written now but the timer is off or systemd says it has not read the units, as a run that was refused the reload leaves them;
    # a timer that is on and read needs no reload, so a dead network mount elsewhere does not fail a step with nothing to do
    if ((changed)) || ! systemctl is-enabled --quiet "sf-restore-test-$name.timer" 2>/dev/null \
      || [[ $(systemctl show -p NeedDaemonReload --value "sf-restore-test-$name.timer" "sf-restore-test-$name.service" 2>/dev/null) == *yes* ]]; then
      reload_systemd || { ((${PROBLEMS:-0} > p)) || conflict "systemd did not reload: the timer of restore test $name is not turned on"; return 0; }
    fi
    if systemctl is-enabled --quiet "sf-restore-test-$name.timer" 2>/dev/null && ((!changed)); then ok "the $schedule timer of restore test $name is on"
    else try systemctl enable --now "sf-restore-test-$name.timer" >/dev/null && ok "restore test $name runs $schedule"; fi
  fi
  return 0
}
t_restore_test() { local name=$1 tool=$2 repo=$3 secret=$4 source=$5 scratch=$6 sample=${7:-200} schedule=${8:-none} job=${9:-} kex=${10:-} d=/run/storageforge/secrets key tmp
  ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}
  key=@RTDIR@/$name.key
  if ((!APPLY)); then
    command -v "$tool" >/dev/null || later "$tool is installed by an earlier step, or from the Toolbox first"
    [[ -d $source ]] || missing "$source is not a folder here"
    if [[ -n $job ]]; then
      command -v storageforge-job >/dev/null || later "storageforge-job comes with the deploy of the plan of backup job $job"
      missing "would: restore the newest snapshot of backup job $job, with its own key and settings, into a scratch folder under $scratch, compare the SHA-256 of up to $sample files of $source that did not change since, and remove the scratch folder"
      [[ -e $key ]] && missing "would: remove $key, the key an earlier version of this test kept: the backup job $job holds the key"
    else
      missing "would: restore the latest snapshot of $source from $repo into a scratch folder under $scratch, compare the SHA-256 of up to $sample files that did not change since, and remove the scratch folder"
    fi
    [[ $schedule == none ]] || missing "would: run it $schedule with the timer sf-restore-test-$name.timer"
    [[ -f @RTDIR@/$name.last ]] && info "last result: $(cut -f4,8 "@RTDIR@/$name.last" | tr "\t" " ")"
    return 0
  fi
  if [[ -n $job ]]; then   # one copy of the key on the host: the job has it
    if [[ -e $key ]] && act "remove $key: the backup job $job holds the key"; then rm -f -- "$key"; fi
  elif [[ -r $d/$secret ]]; then
    if [[ -f $key ]] && cmp -s -- "$d/$secret" "$key"; then ok "the repository key of $name is kept for its timer"
    else
      install -d -m 0700 -- "@RTDIR@"
      tmp=$(mktemp "@RTDIR@/.key.XXXXXX") && chmod 0600 "$tmp" && cat -- "$d/$secret" >"$tmp" && mv -f -- "$tmp" "$key" && ok "the repository key of $name is kept for its timer, root only"
    fi
  elif [[ ! -r $key ]]; then conflict "the secret $secret is not on this host: apply this plan from StorageForge, which brings it on the runner stdin"; return 0; fi
  if [[ -n $job ]]; then act "restore test $name: $source from backup job $job" || return 0
  else act "restore test $name: $source from $repo" || return 0; fi
  rt_restore_test "$name" "$tool" "$repo" "$key" "$source" "$scratch" "$sample" "$job" "$kex"
  rt_schedule "$name" "$tool" "$repo" "$key" "$source" "$scratch" "$sample" "$schedule" "$job" "$kex"
}
""".replace('@RTDIR@', RT_DIR).replace('@RTLIB@', RT_LIB).replace('@UNITS@', UNITS)


def job_refusal(conn, jid: str, host: str | None = None) -> tuple[dict | None, str | None]:
    """The backup job a restore test names, as deployed: (its spec, None), or (None or its spec, why the test cannot use it). host: the
    host the test runs on, which must be the job's own. The jobs table is read directly: this module is loaded with the step registry."""
    from .moves import host_slug
    rows = conn.all('SELECT method, runner_host, spec_json, removed_at FROM jobs WHERE job_id = :j', {'j': jid}) if JOB.fullmatch(jid or '') else []
    if not rows or rows[0][3]:
        return None, f'no backup job {jid} is deployed: deploy its plan first, or name the repository and its key'
    method, runner, spec = rows[0][0], rows[0][1], loads(rows[0][2]) or {}
    if method != 'backup':
        return None, f'{jid} is a {method} job, not a backup job'
    if spec.get('imported'):
        return None, (f'{jid} is a backup the controller did not deploy: its key stays with its host\'s own setup. Take it over first, or '
                      'name its repository and a vault key')
    bk = spec.get('backup') or {}
    if spec.get('retain_of'):
        return None, f'{jid} is the retention of an append-only repository: test the backup job {spec["retain_of"]}'
    if bk.get('key_mode') == 'run':
        return None, (f'the repository key of {jid} is released at each run and never kept on {runner}: a restore test has no key there '
                      'to open the repository with')
    out = {**spec, 'runner': runner}
    if host and host_slug(host) != host_slug(runner):
        return out, f'{jid} runs on {runner}: its restore test runs there, with the job\'s own files'
    return out, None


def _check(conn, c, h, p, say):
    job = p.get('job') or ''
    if p.get('tool') not in TOOLS:
        say('crit', 'the tool is restic, borg or kopia')
    if job:
        spec, why = job_refusal(conn, job, h.get('name'))
        if why:
            say('crit', why)
        bk = (spec or {}).get('backup') or {}
        if bk and p.get('tool') != bk.get('tool'):
            say('crit', f'{job} backs up with {bk.get("tool")}: the restore test uses the same tool')
        top, src = (bk.get('src') or '').rstrip('/') or '/', (p.get('source') or '').rstrip('/')
        if bk and src and not (src == top or src.startswith(top.rstrip('/') + '/')):
            say('crit', f'{src or "/"} is not the folder {job} backs up, {top}, or a folder inside it')
        scratch = (p.get('scratch') or '').rstrip('/')
        if bk and scratch and (scratch == top or scratch.startswith(top.rstrip('/') + '/')):
            say('crit', f'the scratch folder is inside the folder {job} backs up: give it a place of its own')
    elif not REPO.fullmatch(p.get('repo') or ''):
        say('crit', 'the repository is a folder or a restic or Borg repository address, with no space or quote')
    elif p.get('tool') == 'kopia' and not (p.get('repo') or '').startswith('/'):
        say('crit', 'a Kopia repository named here is a folder: for one in a storage service or on another host, test the backup job that writes it')
    elif ssh_host(p.get('tool') or '', p.get('repo') or ''):
        host = ssh_host(p['tool'], p['repo'])
        mode = pqpolicy.host_decision(conn, address=host)['mode']
        say('note', f'the repository is reached over SSH at {host}: its ssh takes the key exchange the policy allows for it ('
                    + ('post-quantum only' if mode == 'strict' else 'post-quantum first, then classical') + '), decided when the plan is written')
    elif (p.get('repo') or '').startswith('rclone:'):
        say('warn', 'an rclone: repository goes through rclone, whose own SSH client is outside the SSH key exchange policy for an sftp remote: '
                    'set key_exchange=mlkem768x25519-sha256 in that remote, or test the backup job that writes it')
    for what in ('source', 'scratch'):
        path = p.get(what) or ''
        if not path.startswith('/') or posixpath.normpath(path) != path.rstrip('/') or any(ch in path for ch in '\n\t\0'):
            say('crit', f'the {what} is an absolute folder, written out in full')
    src, scratch = (p.get('source') or '').rstrip('/'), (p.get('scratch') or '').rstrip('/')
    if scratch and not toolbox.data_folder_ok(scratch):
        say('crit', f'{scratch} is a system folder: the scratch folder should be a dataset of its own, such as /srv/restore-test')
    if src and scratch and (scratch == src or scratch.startswith(src + '/')):
        say('crit', 'the scratch folder is inside the folder it is compared with: give it a place of its own')
    if p.get('schedule') not in SCHEDULES:
        say('crit', 'the schedule is none, daily or weekly')
    say('note', f'reads {src or "the source"} and restores into a scratch folder under {scratch or "the scratch folder"}, removed after; '
                'files that did not change since the snapshot must have the same SHA-256, and one that differs fails the test')
    if job:
        say('note', f'restores the newest snapshot of backup job {job} with its own key and settings (storageforge-job restore-latest), on its '
                    'host: no second copy of the key is made, and the test fails, saying so, while the job is not deployed there')
    else:
        say('note', 'the repository key is the vault secret named, brought when the plan is applied and kept root-only for the timer; it is on no command line')
        if p.get('tool') == 'kopia':
            say('note', f'Kopia restores the newest snapshot root on {h.get("name") or "the host"} made of the folder; for a backup job\'s, name the job')
    if p.get('schedule') in ('daily', 'weekly'):
        say('note', f'runs {p["schedule"]} with the timer sf-restore-test-{p.get("name")}.timer; each result shows on the panel of {p.get("tool")}')


def _validate(p: dict, where: str):
    """A repository and its key, or a backup job, which brings both."""
    job = p.get('job') or ''
    if job:
        if not JOB.fullmatch(job):
            raise ValueError(f'{where}: the backup job is named by its id, such as p12-s1')
        if p.get('repo') or p.get('secret'):
            raise ValueError(f'{where}: a restore test of a backup job takes the repository and its key from the job: leave both empty')
        return
    for field, label in (('repo', 'Repository'), ('secret', 'Repository key (a vault secret)')):
        if not p.get(field):
            raise ValueError(f'{where}: {label} is required')


def ssh_host(tool: str, repo: str) -> str | None:
    """The host a repository is reached at over SSH (restic sftp:, Borg ssh:// and user@host:path), or None."""
    m = (re.match(r'sftp:(?://)?(?:[^@/]+@)?(\[[^\]]+\]|[^:/@]+)', repo) if tool == 'restic'
         else re.match(r'ssh://(?:[^@/]+@)?(\[[^\]]+\]|[^:/@]+)', repo) or re.match(r'(?:[^@/:]+@)?(\[[^\]]+\]|[^:/@]+):', repo)
         if tool == 'borg' else None)
    return m.group(1).strip('[]') if m else None


def _args_of(conn, t) -> list[str]:
    """The job, after the other words, only when the test names one: a test saved before the field gets the same call as before. For a
    repository reached over SSH, then the key exchange of its host, decided now (pqpolicy), with when a prefer ends. What a scheduled test
    allows of classical key exchange is read from these words by _allows; writing them records nothing."""
    p = t['params']
    if p.get('job'):
        return [p['job']]
    host = ssh_host(p.get('tool') or '', p.get('repo') or '')
    if not host:
        return []
    d = pqpolicy.host_decision(conn, address=host)
    return ['', pqpolicy.mode_word(d['mode'], d['until'])]


def _allows(t, words: list[str]):
    """(kind, item, destinations) of what this test's timer allows of classical key exchange, from the words _args_of gave the script: the
    repository's host, by address, when its mode is prefer and the test runs again on a schedule (pqallow). None: it installs no timer
    that reaches a repository over SSH."""
    p = t['params']
    host = ssh_host(p.get('tool') or '', p.get('repo') or '')
    if p.get('job') or not host or not p.get('name') or len(words) < 2:
        return None
    mode, _, until = words[-1].partition('@')
    keep = mode == 'prefer' and p.get('schedule') not in (None, '', 'none')
    return 'restore-test', p['name'], ([('address', host, int(until) if until.isdigit() else None)] if keep else [])


def _title(p) -> str:
    where = f'backup job {p["job"]}' if p.get('job') else p.get('tool')
    return f'Restore test {p.get("name")}: {p.get("source")} from {where}' + (f', {p["schedule"]}' if p.get('schedule') not in (None, '', 'none') else '')


def _ansible(t, conn=None):
    q = shlex.quote
    p = t['params']
    head = ('APPLY=1; ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { echo "$*"; }\n'
            'later() { conflict "$*"; }; act() { echo "changed: $*"; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }; durable() { sync; }\n')
    extra = _args_of(conn, t)
    words = changes.words_of(p, ARGS) + extra
    # a repository over SSH: its ssh takes sf_kex_opt, which the playbook then carries, as a change plan does
    return changes.shell_task(t, head + RELOAD_SYSTEMD + (pqpolicy.SHELL_FN if len(extra) > 1 else '') + BASH
                              + '\nt_restore_test ' + ' '.join(q(w) for w in words) + '\n')


def for_job(conn, jid: str, values: dict, actor: str) -> dict:
    """The Jobs page's Add a restore test: a change plan with a restore-test step of the backup job jid, on its host, with the job's tool
    and folder, and the scratch folder, sample and schedule given. Nothing runs: the plan is deployed from Changes. LookupError when no
    such job is deployed, ValueError when it cannot be tested this way."""
    spec, why = job_refusal(conn, jid)
    if spec is None and why and why.startswith('no backup job'):
        raise LookupError(why)
    if why:
        raise ValueError(why)
    v = {k: str((values or {}).get(k) or '').strip() for k in ('name', 'scratch', 'sample', 'schedule')}
    if not v['scratch']:
        raise ValueError('give the scratch folder, a dataset of its own such as /srv/restore-test, which each run restores into and empties')
    bk = spec['backup']
    task = {'host': spec['runner'], 'type': 'restore-test', 'note': f'restore test of backup job {jid}, from the Jobs page',
            'params': {'name': v['name'] or jid, 'tool': bk['tool'], 'repo': '', 'secret': '', 'source': bk['src'], 'scratch': v['scratch'],
                       'sample': v['sample'] or '200', 'schedule': v['schedule'] or 'none', 'job': jid}}
    plan_id = changes.save_plan(conn, {'name': toolbox._plan_name(conn, f'Restore test of backup job {jid}'), 'tasks': [task]}, actor)
    return {'plan_id': plan_id, 'tasks': [task]}


changes.register('restore-test', {'group': 'Toolbox', 'label': 'Restore test of a backup', 'fields': [
    F('name', 'label', 'Name of the test', required=True, placeholder='photos'),
    F('tool', 'choice', 'Backup tool', options=list(TOOLS), required=True),
    F('repo', 'options', 'Repository (empty for a backup job)', placeholder='/srv/backup/restic or sftp:backup@nas:/restic'),
    F('secret', 'name', 'Repository key, a vault secret (empty for a backup job)', placeholder='restic-photos'),
    F('source', 'path', 'Folder that was backed up', required=True, placeholder='/srv/photos'),
    F('scratch', 'path', 'Scratch folder (a dataset of its own)', required=True, placeholder='/srv/restore-test'),
    F('sample', 'number', 'Files to compare, at most', placeholder='200'),
    F('schedule', 'choice', 'Run it again', options=list(SCHEDULES), default='none'),
    F('job', 'job', 'Backup job, instead of the repository and its key', added=True, placeholder='p12-s1')],
    'help': 'Restores the latest snapshot into a scratch folder and compares the SHA-256 of files that did not change since with the source. '
            'A file that differs, or a restore that fails, fails the test. The scratch folder is removed after each run. Name a backup job '
            'StorageForge deployed instead of a repository and its key, and the test runs on its host with the job\'s own files.'},
    ARGS, _title, _check, _ansible, _args_of)
changes.EXTRA['restore-test']['allows'] = _allows
changes.CHECKS['job'] = JOB
changes.VALIDATE['restore-test'] = _validate
changes.EXTRA_BASH.append(BASH)
