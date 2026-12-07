"""ClamAV on hosts: a deployed scan on a timer, its results read back by scans, and quarantine and restore on request.

A deploy installs ClamAV and a timer that scans as an unprivileged account allowed only to read (CAP_DAC_READ_SEARCH),
with no network. A scan only reports: last.tsv is replaced after each run and StorageForge scans read it, so a
detection appears after the next scan of the host, or at once with Collect. Nothing here changes a file unless someone
asks. Quarantine runs through storageforge-run, checks the file with ClamAV again first, and moves it to a root-only
folder that restore moves it back from. Nothing is ever deleted.

Results come from the host they describe, so a compromised host can lie about itself. That is why quarantine scans
the file again instead of trusting the path it was given.
"""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import json
import re
import shlex
import time
import uuid

from . import alerts, names
from .db import Conn
from .scriptkit import HELPERS, PACKAGES

STATE = '/var/lib/storageforge/clamav'
QUARANTINE = '/var/lib/storageforge/quarantine'
SCANNER = '/usr/local/sbin/storageforge-clamscan'
PATHS = '/etc/storageforge/clamav.paths'
UNITS = '/etc/systemd/system'
MANAGED = '/var/lib/storageforge/managed'
USER = 'storageforge-clamav'
SCHEDULES = {'daily': '*-*-* 03:15:00', 'weekly': 'Sun *-*-* 03:15:00', 'monthly': '*-*-01 03:15:00'}
RESPONSE_MODES = ('report', 'confirm', 'auto')
SYSTEM_PATHS = ('/bin', '/sbin', '/lib', '/lib32', '/lib64', '/usr', '/boot', '/etc')
UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
QID_RE = names.HEX32
SIG_RE = re.compile(r'[A-Za-z0-9._:+-]{1,200}')
SIGNATURES_OLD = 7 * 86400
MAX_FOUND = 5000
EXCLUDE_DIRS = r'^/(proc|sys|dev|run)(/|$)'
PACKAGE_NAMES = {'apt-get': 'clamav clamav-freshclam', 'dnf': 'clamav clamav-update', 'yum': 'clamav clamav-update',
                 'zypper': 'clamav', 'pacman': 'clamav'}

SCAN_SCRIPT = r"""#!/bin/bash
# Written by StorageForge. Only reads: a detection is reported, never touched.
set -u
STATE=@STATE@ PATHS=@PATHS@ QUAR=@QUAR@ MAX=@MAX@
umask 022
run=$(cat /proc/sys/kernel/random/uuid) start=$(date +%s) raw=$(mktemp "$STATE/.raw.XXXXXX") out=$(mktemp "$STATE/.out.XXXXXX")
trap 'rm -f "$raw" "$out"' EXIT
mapfile -t roots <"$PATHS"
clamscan --recursive --infected --cross-fs=no --stdout "--exclude-dir=@EXCLUDE@" "--exclude-dir=^$QUAR(/|$)" \
  '--exclude-dir=/\.snapshots(/|$)' '--exclude-dir=/\.zfs(/|$)' "${roots[@]}" >"$raw" 2>/dev/null
rc=$?
scanned=$(sed -n 's/^Scanned files: *\([0-9][0-9]*\).*/\1/p' "$raw" | head -n 1)
version=$(clamscan --version 2>/dev/null | tr -d '\t\r' | head -n 1)
printf 'run\t%s\t%s\t%s\t%s\t%s\t%s\n' "$run" "$start" "$(date +%s)" "$rc" "${scanned:-0}" "$version" >"$out"
n=0
while IFS= read -r line; do
  [[ $line == *' FOUND' ]] || continue
  ((n++ < MAX)) || break
  sig=${line% FOUND}; path=${sig%: *}; sig=${sig##*: }
  printf 'found\t%s\t%s\n' "$(printf %s "$path" | base64 -w0)" "$(tr -cd 'A-Za-z0-9._:+-' <<<"$sig")" >>"$out"
done <"$raw"
chmod 0644 "$out"
mv -f "$out" "$STATE/last.tsv"
"""

SERVICE = """[Unit]
Description=StorageForge ClamAV scan (reports only)
After=network-online.target

[Service]
Type=oneshot
User=@USER@
ExecStart=@SCANNER@
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=@STATE@
Nice=19
IOSchedulingClass=idle
CPUWeight=10
OOMScoreAdjust=900
"""

TIMER = """[Unit]
Description=StorageForge ClamAV scan timer

[Timer]
OnCalendar=@CALENDAR@
RandomizedDelaySec=1800
Persistent=true

[Install]
WantedBy=timers.target
"""

INSTALL = r"""
STATE=@STATE@ SCANNER=@SCANNER@ PATHS=@PATHS@ UNITS=@UNITS@ MANAGED=@MANAGED@ U=@USER@
APPLY=0 REMOVE=0 RUN=0
for a in "$@"; do case $a in --apply) APPLY=1 ;; --uninstall) APPLY=1 REMOVE=1 ;; --run) RUN=1 ;; *) echo "unknown option: $a" >&2; exit 2 ;; esac; done

if ((RUN)); then
  systemctl start --no-block sf-clamav.service && echo "started the scan: its result appears after the next StorageForge scan of this host"
  exit
fi

if ((REMOVE)); then
  section "Remove the ClamAV scan"
  systemctl disable --now sf-clamav.timer 2>/dev/null || true
  if [[ -f $UNITS/sf-freshclam.timer ]]; then
    systemctl disable --now sf-freshclam.timer
    rm -f "$UNITS/sf-freshclam.timer" "$UNITS/sf-freshclam.service"
  fi
  rm -f "$UNITS/sf-clamav.service" "$UNITS/sf-clamav.timer" "$SCANNER" "$PATHS" "$MANAGED/clamav.sha256" "$STATE/last.tsv"
  systemctl daemon-reload 2>/dev/null || true
  ok "scan removed; the ClamAV package stays installed"
  q=$(find @QUAR@ -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
  ((q == 0)) || info "$q file(s) stay in quarantine at @QUAR@"
  finished; exit
fi

section "ClamAV"
mem=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null)
if ((${mem:-0} > 0 && ${mem:-0} < 2048)); then
  conflict "only ${mem} MiB of memory: ClamAV loads its signatures into about 1 GiB for each scan"
  ((APPLY == 0)) || exit 1
else
  ok "${mem:-unknown} MiB of memory"
fi
if command -v clamscan >/dev/null && command -v freshclam >/dev/null; then
  ok "clamscan: $(clamscan --version | head -n 1)"
elif ((APPLY)); then
  m=$(pm)
  case $m in
@CASES@
    *) conflict "no package manager I know: install ClamAV by hand and deploy again"; exit 1 ;;
  esac
  for p in $pkgs; do
    doing "install $p with $m"
    if ! install_pkg "$m" "$p"; then
      case "$m:$p" in dnf:clamav-update|yum:clamav-update) install_pkg "$m" clamav-freshclam ;; *) exit 1 ;; esac
    fi
  done
  command -v clamscan >/dev/null && command -v freshclam >/dev/null || { conflict "ClamAV scanner or freshclam missing after install"; exit 1; }
  ok "clamscan installed"
else
  missing "ClamAV scanner or updater missing: --apply installs it"
fi

for f in /etc/freshclam.conf /etc/clamav/freshclam.conf; do
  if ((APPLY)) && [[ ! -e $f && -f $f.sample ]]; then install -m 0644 "$f.sample" "$f"; fi
  if ((APPLY)) && [[ -f $f ]] && grep -q '^Example' "$f"; then sed -i 's/^Example/#Example/' "$f"; fi
done

section "Scan"
info "folders: $(printf '%s ' @ROOTS@)"
info "schedule: @SCHEDULE@"
if ((APPLY == 0)); then
  [[ -f $UNITS/sf-clamav.timer ]] && ok "scan timer is installed" || missing "scan timer: --apply installs it"
  [[ -r $STATE/last.tsv ]] && ok "last result: $(head -n 1 "$STATE/last.tsv" | cut -f4,5 --output-delimiter=' finished at, exit code ')"
  finished; exit
fi

id "$U" >/dev/null 2>&1 || { doing "create the account $U"; useradd -r -M -s /usr/sbin/nologin "$U" 2>&1 || useradd -r -M -s /sbin/nologin "$U"; }
mkdir -p "$STATE" "$MANAGED" "$(dirname "$PATHS")" "$(dirname "$SCANNER")" "$UNITS"
chown "$U" "$STATE"; chmod 0755 "$STATE"
install -m 0755 /dev/null "$SCANNER"
cat >"$SCANNER" <<'SF_SCANNER'
@SCAN_SCRIPT@SF_SCANNER
printf '%s\n' @ROOTS@ >"$PATHS"
chmod 0644 "$PATHS"
cat >"$UNITS/sf-clamav.service" <<'SF_SERVICE'
@SERVICE@SF_SERVICE
cat >"$UNITS/sf-clamav.timer" <<'SF_TIMER'
@TIMER@SF_TIMER
sha256sum "$SCANNER" "$PATHS" "$UNITS/sf-clamav.service" "$UNITS/sf-clamav.timer" >"$MANAGED/clamav.sha256"
chmod 0644 "$MANAGED/clamav.sha256"

updater=
for s in clamav-freshclam.service freshclam.service freshclam.timer clamav-freshclam.timer; do systemctl cat "$s" >/dev/null 2>&1 && { updater=$s; break; }; done
if [[ -n $updater ]]; then
  if [[ -f $UNITS/sf-freshclam.timer ]]; then
    systemctl disable --now sf-freshclam.timer
    rm -f "$UNITS/sf-freshclam.timer" "$UNITS/sf-freshclam.service"
    systemctl daemon-reload
  fi
  systemctl enable --now "$updater"
  ok "signature updates: $updater"
else
  cat >"$UNITS/sf-freshclam.service" <<'SF_UPDATE'
[Service]
Type=oneshot
ExecStart=/usr/bin/env freshclam --quiet
SF_UPDATE
  cat >"$UNITS/sf-freshclam.timer" <<'SF_UPDATE_TIMER'
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
SF_UPDATE_TIMER
  systemctl daemon-reload
fi
db=$(find /var/lib/clamav -maxdepth 1 \( -name '*.cvd' -o -name '*.cld' \) 2>/dev/null | head -n 1)
if [[ -z $db ]] && { [[ $updater != *.service ]] || ! systemctl is-active -q "$updater"; }; then
  doing "download signatures"; freshclam --quiet 2>&1 || { conflict "initial signature download failed"; exit 1; }
elif [[ -z $db ]]; then
  info "the signature service is downloading them; scans fail until it has"
fi
systemctl daemon-reload
if [[ -z $updater ]]; then systemctl enable --now sf-freshclam.timer; fi
systemctl enable --now sf-clamav.timer 2>&1
ok "scan timer on"
finished
"""

# The move into quarantine, shared by the ClamAV quarantine and the threat kill (secscripts.threat_kill_script). Each
# script carries this text, and each makes its own checks first: the caller has already refused a symlink, a path
# through a symlinked folder and a system path. Arguments: quarantine folder, quarantine id, path, the path in base64,
# signature. The meta file is what restore reads; QUARANTINED is printed only once the file has moved.
QUARANTINE_LIB = r"""
quarantine_move() {
  local quar=$1 qid=$2 path=$3 b64=$4 sig=$5 sha
  sha=$(sha256sum -- "$path" | cut -d' ' -f1)
  mkdir -p -m 0700 "$quar"; chmod 0700 "$quar"
  mkdir -m 0700 "$quar/$qid"
  printf 'b64=%s\nmode=%s\nowner=%s\nsignature=%s\nsha256=%s\nat=%s\n' \
    "$b64" "$(stat -c %a -- "$path")" "$(stat -c %u:%g -- "$path")" "$sig" "$sha" "$(date +%s)" >"$quar/$qid/meta"
  mv -- "$path" "$quar/$qid/file"
  chmod 000 "$quar/$qid/file"
  ok "moved $path to quarantine"
  echo "QUARANTINED $qid $sha"
}
"""

ACTION_HEAD = r"""
QUAR=@QUAR@ QID=@QID@ B64=@B64@
APPLY=0
for a in "$@"; do case $a in --apply) APPLY=1 ;; *) echo "unknown option: $a" >&2; exit 2 ;; esac; done
q=$QUAR/$QID
path=$(base64 -d <<<"$B64"; echo x); path=${path%x}
[[ $path == /* && $path != *'/../'* ]] || { conflict "not an absolute path"; exit 1; }
"""

QUARANTINE_BODY = r"""
SYSTEM=@SYSTEM@ SIG=@SIG@ KILL_OPEN=@KILL_OPEN@ SKIP_CLAMSCAN=@SKIP_CLAMSCAN@
if [[ -e $q/file ]]; then
  [[ ! -e $path ]] && { ok "already in quarantine"; echo "QUARANTINED $QID $(sed -n 's/^sha256=//p' "$q/meta")"; exit 0; }
  conflict "this quarantine id already holds a file, and $path exists too"; exit 1
fi
[[ ! -L $path ]] || { conflict "$path is a symlink now: scan again"; exit 1; }
[[ -f $path ]] || { conflict "$path is gone, or not a regular file"; exit 1; }
real=$(realpath -e -- "$path" 2>/dev/null) || real=''
[[ $real == "$path" ]] || { conflict "$path goes through a symlinked folder (it is ${real:-unreadable}): scan again"; exit 1; }
if ((SYSTEM == 0)); then
  case $path in /bin/*|/sbin/*|/lib/*|/lib32/*|/lib64/*|/usr/*|/boot/*|/etc/*)
    conflict "$path is a system path: moving it can stop this host from booting. Allow system paths to go ahead"; exit 1 ;;
  esac
fi
if ((SKIP_CLAMSCAN)); then
  info "detected as $SIG: skipping ClamAV re-check"
else
  rc=0; clamscan --no-summary --infected "$path" >/dev/null 2>&1 || rc=$?
  case $rc in
    1) ok "ClamAV still detects $path" ;;
    0) conflict "ClamAV no longer detects $path: it was left where it is"; exit 1 ;;
    *) conflict "ClamAV could not check $path (exit code $rc): it was left where it is"; exit 1 ;;
  esac
fi
links=$(stat -c %h "$path")
((links == 1)) || info "$path has $links hard links: the others stay where they are"
if command -v fuser >/dev/null && fuser -s "$path" 2>/dev/null; then
  if ((KILL_OPEN)); then
    pids=$(fuser "$path" 2>/dev/null | tr -s ' ' '\n' | grep -E '^[0-9]+$' | tr '\n' ' ')
    fuser -k -TERM "$path" >/dev/null 2>&1 || :
    sleep 0.2
    fuser -k -KILL "$path" >/dev/null 2>&1 || :
    doing "stopped process(es) holding $path open: ${pids:-unknown}"
    echo "KILLED ${pids:-1}"
  else
    info "a process has $path open. Moving the file does not stop that process: look at it yourself"
  fi
fi
if ((APPLY == 0)); then
  doing "would move $path to $q"; finished; exit 0
fi
quarantine_move "$QUAR" "$QID" "$path" "$B64" "$SIG"
"""

RESTORE_BODY = r"""
[[ -e $q/file ]] || { conflict "quarantine holds nothing under $QID"; exit 1; }
[[ $(sed -n 's/^b64=//p' "$q/meta") == "$B64" ]] || { conflict "that quarantined file came from another path"; exit 1; }
[[ ! -e $path && ! -L $path ]] || { conflict "$path exists again: restoring would overwrite it"; exit 1; }
[[ -d ${path%/*}/ ]] || { conflict "the folder of $path is gone: make it first"; exit 1; }
if ((APPLY == 0)); then
  doing "would move it back to $path"; finished; exit 0
fi
mode=$(sed -n 's/^mode=//p' "$q/meta") owner=$(sed -n 's/^owner=//p' "$q/meta")
[[ $mode =~ ^[0-7]{3,4}$ && $owner =~ ^[0-9]+:[0-9]+$ ]] || { conflict "the quarantine record is damaged: restore it by hand from $q"; exit 1; }
# owner and mode while the file is still in the root-only quarantine: after the move, the path is in a folder its owner can
# write, and a chown by path there follows whatever symlink was put in its place
chown -- "$owner" "$q/file"; chmod -- "$mode" "$q/file"
mv -T -- "$q/file" "$path"
rm -f "$q/meta"; rmdir "$q"
ok "restored"
echo "RESTORED $QID"
"""


def _head() -> str:
    return '#!/usr/bin/env bash\n# Written by StorageForge. With no flags it only reports.\nset -eu\n' + HELPERS


def default_paths(conn: Conn, host: str) -> list[str]:
    """The mounts scans walk: real local filesystems, each scanned without crossing into the next."""
    rows = conn.all("""SELECT m.mount_point FROM mounts m JOIN hosts h ON h.host_id = m.host_id
                       WHERE lower(h.hostname) = lower(:h) AND m.scan_state = 'indexed' ORDER BY m.mount_point""", {'h': host})
    return [r[0] for r in rows] or ['/']


def get_config(conn: Conn, host: str) -> dict:
    saved = alerts.get_setting(conn, f'clamav.host:{host.lower()}') or {}
    mode = saved.get('response_mode')
    return {
        'schedule': saved.get('schedule') or 'weekly',
        'paths': saved.get('paths') or default_paths(conn, host),
        'custom_paths': bool(saved.get('paths')),
        'auto_scan_changes': bool(saved.get('auto_scan_changes', False)),
        'response_mode': mode if mode in RESPONSE_MODES else 'report',
        'kill_open': bool(saved.get('kill_open', False)),
    }


def save_config(conn: Conn, host: str, body: dict, actor: str) -> dict:
    saved = alerts.get_setting(conn, f'clamav.host:{host.lower()}') or {}
    schedule = str(body['schedule'] if 'schedule' in body else (saved.get('schedule') or 'weekly'))
    if schedule not in SCHEDULES:
        raise ValueError('the schedule is daily, weekly or monthly')
    if 'paths' in body:
        paths = [str(p).strip() for p in body.get('paths') or [] if str(p).strip()]
        for p in paths:
            if not p.startswith('/') or '/../' in p + '/' or any(ord(c) < 32 for c in p) or len(p) > 1000:
                raise ValueError(f'not an absolute path: {p[:80]}')
    else:
        paths = saved.get('paths') or []
    mode = str(body['response_mode'] if body.get('response_mode') is not None else (saved.get('response_mode') or 'report'))
    if mode not in RESPONSE_MODES:
        raise ValueError('response_mode is report, confirm or auto')
    auto_scan = bool(body['auto_scan_changes']) if 'auto_scan_changes' in body else bool(saved.get('auto_scan_changes', False))
    kill_open = bool(body['kill_open']) if 'kill_open' in body else bool(saved.get('kill_open', False))
    alerts.set_setting(
        conn,
        f'clamav.host:{host.lower()}',
        {'schedule': schedule, 'paths': paths, 'auto_scan_changes': auto_scan, 'response_mode': mode, 'kill_open': kill_open},
        actor,
    )
    return get_config(conn, host)


def install_script(config: dict) -> str:
    cases = '\n'.join(f'    {m}) pkgs={shlex.quote(p)} ;;' for m, p in PACKAGE_NAMES.items())
    scan = SCAN_SCRIPT
    for k, v in (('@STATE@', STATE), ('@PATHS@', PATHS), ('@QUAR@', QUARANTINE), ('@MAX@', str(MAX_FOUND)), ('@EXCLUDE@', EXCLUDE_DIRS)):
        scan = scan.replace(k, v)
    service = SERVICE.replace('@USER@', USER).replace('@SCANNER@', SCANNER).replace('@STATE@', STATE)
    timer = TIMER.replace('@CALENDAR@', SCHEDULES[config['schedule']])
    body = INSTALL
    for k, v in (('@STATE@', STATE), ('@SCANNER@', SCANNER), ('@PATHS@', PATHS), ('@UNITS@', UNITS), ('@MANAGED@', MANAGED), ('@USER@', USER),
                 ('@QUAR@', QUARANTINE), ('@CASES@', cases), ('@SCHEDULE@', config['schedule']), ('@SCAN_SCRIPT@', scan), ('@SERVICE@', service),
                 ('@TIMER@', timer), ('@ROOTS@', ' '.join(shlex.quote(p) for p in config['paths']))):
        body = body.replace(k, v)
    return _head() + PACKAGES + body


def digest(conn: Conn, host: str) -> str:
    return hashlib.sha256(json.dumps(install_script(get_config(conn, host))).encode()).hexdigest()[:16]


def deploy_items(db, conn: Conn, host: str, mode: str, actor: str, run_now: bool = False, remove: bool = False) -> list[dict]:
    from . import deploy
    name = deploy.known(conn, host)
    if not name:
        raise ValueError(f'{host} has not been scanned')
    config = get_config(conn, name)
    text = install_script(config)
    if run_now:
        return [{'host': name, 'script': text, 'args': ['--run'], 'kind': 'clamav', 'ref': name, 'mode': 'apply'}]
    if mode != 'apply':
        return [{'host': name, 'script': text, 'args': [], 'kind': 'clamav', 'ref': name, 'mode': 'report'}]

    def mark(_res):
        with deploy.hook_conn(db) as c:
            if remove:
                deploy.forget_deployed(c, name, 'clamav')
            else:
                deploy.mark_deployed(c, name, 'clamav', 'clamav', digest(c, name), {'schedule': config['schedule'], 'paths': config['paths']}, actor)
    return [{'host': name, 'script': text, 'args': ['--uninstall' if remove else '--apply'], 'kind': 'clamav', 'ref': name, 'mode': 'apply', 'on_ok': mark}]


# ── results ─────────────────────────────────────────────────────────
def _signature_time(version: str) -> int | None:
    """From "ClamAV 1.0.7/27000/Sat Oct 31 08:30:00 2026"."""
    try:
        return int(dt.datetime.strptime(' '.join(version.rsplit('/', 1)[1].split()), '%a %b %d %H:%M:%S %Y').replace(tzinfo=dt.timezone.utc).timestamp())
    except (IndexError, ValueError):
        return None


def parse_report(text: str) -> tuple[dict, list[tuple[str, str, str]]] | None:
    """last.tsv: the run line, then (path_b64, path, signature) per detection. None if it cannot be read."""
    lines = (text or '').splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith('run\t')), None)   # the runner may print first
    if start is None:
        return None
    lines = lines[start:]
    head = lines[0].split('\t')
    try:
        if head[0] != 'run' or not UUID_RE.fullmatch(head[1]):
            return None
        run = {'run': head[1], 'start': int(head[2]), 'end': int(head[3]), 'rc': int(head[4]), 'scanned': int(head[5]),
               'version': head[6][:200] if len(head) > 6 else ''}
    except (IndexError, ValueError):
        return None
    if max(run['start'], run['end']) > time.time() + 600:      # a forged "clean" dated ahead would hide later runs
        return None
    found = []
    for line in lines[1:MAX_FOUND + 1]:
        f = line.split('\t')
        if len(f) != 3 or f[0] != 'found' or not SIG_RE.fullmatch(f[2]):
            continue
        try:
            raw = base64.b64decode(f[1], validate=True)
        except (binascii.Error, ValueError):
            continue
        if raw.startswith(b'/') and b'\0' not in raw and len(raw) <= 4096:
            found.append((f[1], raw.decode('utf-8', 'replace'), f[2]))
    return run, found


def _on_new_detections(conn: Conn, host: str, hits: list[tuple[str, str, str]], via: str, now: int):
    """Emit malware_detected security events and queue confirm runs if host response_mode is confirm."""
    if not hits:
        return
    from . import security
    cfg = get_config(conn, host)
    for b64, path, sig in hits:
        uid = str(uuid.uuid4())
        summary = f'{sig} found at {path}'
        detail = f'path_b64={b64};sig={sig}'
        security.record_event(conn, host, 'malware_detected', summary, detail, via, now, uid)
        if cfg['response_mode'] == 'confirm' and not is_system_path(path):
            eid = conn.scalar('SELECT event_id FROM security_events WHERE uuid = :u', {'u': uid})
            if eid is not None:
                actions = ['quarantine_file', 'kill_proc'] if cfg['kill_open'] else ['quarantine_file']
                already = conn.scalar(
                    """SELECT 1 FROM security_playbook_runs
                       WHERE lower(host) = lower(:h) AND outcome = 'pending' AND detail_json LIKE :p LIMIT 1""",
                    {'h': host, 'p': f'%"path_b64": "{b64}"%'},
                )
                if not already:
                    conn.execute(
                        """INSERT INTO security_playbook_runs (playbook_id, event_id, host, at, outcome, detail_json)
                           VALUES (0, :e, :h, :t, 'pending', :d)""",
                        {
                            'e': eid,
                            'h': host,
                            't': now,
                            'd': json.dumps({
                                'playbook': f'Malware policy ({host})',
                                'actions': actions,
                                'summary': summary,
                                'fields': {'path_b64': b64, 'path': path, 'sig': sig},
                            }),
                        },
                    )


def ingest(conn: Conn, host: str, text: str, via: str = 'scan') -> bool:
    """One host's last result. Returns False if already seen or unreadable. Only a finished run clears what it no longer
    reports: a scan cut short, or one that read nothing, must not close a detection."""
    parsed = parse_report(text)
    if not parsed:
        return False
    run, found = parsed
    if conn.scalar('SELECT count(*) FROM clamav_runs WHERE run_uuid = :u', {'u': run['run']}):
        return False
    now = int(time.time())
    complete = run['rc'] in (0, 1) and run['scanned'] > 0
    new_hits: list[tuple[str, str, str]] = []
    with conn.tx():
        conn.execute("""INSERT INTO clamav_runs (run_uuid, host, started_at, finished_at, exit_code, scanned, found, version, signatures_at, via, received_at)
                        VALUES (:u, :h, :s, :e, :rc, :n, :f, :v, :sa, :via, :t)""",
                     {'u': run['run'], 'h': host, 's': run['start'], 'e': run['end'], 'rc': run['rc'], 'n': run['scanned'], 'f': len(found),
                      'v': run['version'], 'sa': _signature_time(run['version']), 'via': via, 't': now})
        existing = {(r[1], r[2]): (r[0], r[3]) for r in conn.all("""SELECT detection_id, path_b64, signature, state FROM clamav_detections
                                                                      WHERE host = :h AND state IN ('open', 'gone')""", {'h': host})}
        seen = set()
        for b64, path, sig in found:
            seen.add((b64, sig))
            if (b64, sig) in existing:
                did, prev_state = existing[(b64, sig)]
                conn.execute("UPDATE clamav_detections SET state = 'open', last_seen = :t WHERE detection_id = :i", {'t': now, 'i': did})
                if prev_state == 'gone':
                    new_hits.append((b64, path, sig))
            else:
                conn.execute("""INSERT INTO clamav_detections (host, path_b64, path, signature, state, ignored, first_seen, last_seen)
                                VALUES (:h, :b, :p, :s, 'open', 0, :t, :t)""", {'h': host, 'b': b64, 'p': path, 's': sig, 't': now})
                new_hits.append((b64, path, sig))
        if complete:
            for key, (did, _) in existing.items():
                if key not in seen:
                    conn.execute("UPDATE clamav_detections SET state = 'gone' WHERE detection_id = :i AND state = 'open'", {'i': did})
    _on_new_detections(conn, host, new_hits, via, now)
    return True


def add_found(conn: Conn, host: str, text: str) -> int:
    """Detections from a scan of only some files: found\\tpath_b64\\tsignature lines. Unlike ingest this closes nothing,
    since it says nothing about the files it did not read. Returns how many are new."""
    now, new = int(time.time()), 0
    new_hits: list[tuple[str, str, str]] = []
    known = {(r[1], r[2]): (r[0], r[3]) for r in conn.all('SELECT detection_id, path_b64, signature, state FROM clamav_detections WHERE host = :h', {'h': host})}
    for line in (text or '').splitlines():
        f = line.split('\t')
        if len(f) != 3 or f[0] != 'found' or not SIG_RE.fullmatch(f[2]):
            continue
        try:
            raw = base64.b64decode(f[1], validate=True)
        except (binascii.Error, ValueError):
            continue
        if not raw.startswith(b'/') or b'\0' in raw or len(raw) > 4096:
            continue
        path = raw.decode('utf-8', 'replace')
        if (f[1], f[2]) in known:
            did, prev_state = known[(f[1], f[2])]
            conn.execute("UPDATE clamav_detections SET last_seen = :t, state = CASE WHEN state = 'gone' THEN 'open' ELSE state END WHERE detection_id = :i", {'t': now, 'i': did})
            if prev_state == 'gone':
                new_hits.append((f[1], path, f[2]))
        else:
            conn.execute("""INSERT INTO clamav_detections (host, path_b64, path, signature, state, ignored, first_seen, last_seen)
                            VALUES (:h, :b, :p, :s, 'open', 0, :t, :t)""", {'h': host, 'b': f[1], 'p': path, 's': f[2], 't': now})
            new += 1
            new_hits.append((f[1], path, f[2]))
    _on_new_detections(conn, host, new_hits, 'diff-scan', now)
    return new


def detections(conn: Conn, host: str | None = None, include_closed: bool = False) -> list[dict]:
    where = ["(lower(host) = lower(:h))"] if host else []
    if not include_closed:
        where.append("state IN ('open', 'quarantined')")
    out = conn.dicts(f"""SELECT detection_id AS id, host, path, signature, state, ignored, ignore_reason, quarantine_id, sha256, first_seen, last_seen,
                               handled_by, handled_at
                        FROM clamav_detections {'WHERE ' + ' AND '.join(where) if where else ''}
                        ORDER BY ignored, CASE state WHEN 'open' THEN 0 WHEN 'quarantined' THEN 1 ELSE 2 END, host, path LIMIT 2000""", {'h': host})
    for d in out:
        d['ignored'] = bool(d['ignored'])
        d['system_path'] = is_system_path(d['path'])
    return out


def is_system_path(path: str) -> bool:
    return any(path.startswith(p + '/') for p in SYSTEM_PATHS)


def last_run(conn: Conn, host: str) -> dict | None:
    return conn.one("""SELECT started_at, finished_at, exit_code, scanned, found, version, signatures_at FROM clamav_runs
                       WHERE lower(host) = lower(:h) ORDER BY finished_at DESC LIMIT 1""", {'h': host})


def recent_runs(conn: Conn, host: str | None = None, limit: int = 50) -> list[dict]:
    where = 'WHERE lower(host) = lower(:h)' if host else ''
    return conn.dicts(f"""SELECT run_uuid, host, started_at, finished_at, exit_code, scanned, found, version, signatures_at, via, received_at
                          FROM clamav_runs {where} ORDER BY finished_at DESC LIMIT :lim""", {'h': host, 'lim': max(1, min(int(limit), 200))})


def hosts(conn: Conn, host: str | None = None) -> list[dict]:
    from . import deploy
    marks = {d['host']: d for d in deploy.deployed(conn, kind='clamav')}
    out = []
    for (name,) in conn.all('SELECT hostname FROM hosts ORDER BY hostname'):
        if host and name.lower() != host.lower():
            continue
        out.append({'host': name, 'installed': name in marks, 'deploy_ready': deploy.ready(conn, name), 'config': get_config(conn, name), 'default_paths': default_paths(conn, name), 'last_run': last_run(conn, name)})
    return out


def problems(conn: Conn, now: float | None = None) -> dict:
    """One alert per signature per host, however many copies. Ignored ones stay quiet."""
    from . import deploy, jobs
    now = now if now is not None else time.time()
    out: dict = {}
    groups: dict = {}
    for host, path, sig in conn.all("SELECT host, path, signature FROM clamav_detections WHERE state = 'open' AND ignored = 0 ORDER BY path"):
        groups.setdefault((host, sig), []).append(path)
    for (host, sig), paths in groups.items():
        where = '; '.join(paths[:10]) + (f'; and {len(paths) - 10} more' if len(paths) > 10 else '')
        out[f'clamav:{host}:{sig}'] = ('clamav', f'{host}:{sig}', f'ClamAV found {sig} on {host}', where, 'crit')
    for d in deploy.deployed(conn, kind='clamav'):
        host, run = d['host'], last_run(conn, d['host'])
        if run and (run['exit_code'] not in (0, 1, 2) or not run['scanned']):
            out[f'clamav-failed:{host}'] = ('clamav-failed', host, f'ClamAV scan failed on {host}', f'exit code {run["exit_code"]}, {run["scanned"]} files scanned', 'crit')
        last = (run or {}).get('finished_at') or d['at']
        if now - last > 2 * jobs.period(d['detail'].get('schedule')) + 86400:
            out[f'clamav-stale:{host}'] = ('clamav-stale', host, f'No recent ClamAV result from {host}', 'the scan has not reported in twice its schedule; a StorageForge scan of the host reads it', 'warn')
        if run and run['signatures_at'] and now - run['signatures_at'] > SIGNATURES_OLD:
            out[f'clamav-signatures:{host}'] = ('clamav-signatures', host, f'ClamAV signatures are old on {host}', f'as of {run["version"]}', 'warn')
    return out


# ── acting on a detection ───────────────────────────────────────────
def get_detection(conn: Conn, did: int) -> dict:
    row = conn.one('SELECT detection_id AS id, host, path_b64 AS b64, path, signature, state, quarantine_id AS qid FROM clamav_detections '
                   'WHERE detection_id = :i', {'i': did})
    if not row:
        raise LookupError(f'no detection {did}')
    return row


def _action_script(body: str, qid: str, b64: str, **values) -> str:
    text = ACTION_HEAD.replace('@QUAR@', QUARANTINE).replace('@QID@', shlex.quote(qid)).replace('@B64@', shlex.quote(b64))
    for k, v in values.items():
        body = body.replace(f'@{k}@', shlex.quote(str(v)))
    return _head() + text + body


def quarantine_script(d: dict, qid: str, allow_system: bool = False, kill_open: bool = False) -> str:
    skip = 1 if str(d.get('signature') or '').startswith(('YARA:', 'THREAT:')) else 0
    return _action_script(
        QUARANTINE_LIB + QUARANTINE_BODY,
        qid,
        d['b64'],
        SYSTEM=1 if allow_system else 0,
        SIG=d['signature'],
        KILL_OPEN=1 if kill_open else 0,
        SKIP_CLAMSCAN=skip,
    )


def restore_script(d: dict) -> str:
    return _action_script(RESTORE_BODY, d['qid'], d['b64'])


def open_detection(conn: Conn, host: str, path: str, signature: str) -> int:
    """The open detection of this path on this host, or a new open one with this signature. Quiet, unlike add_found: no
    security event and no playbook run, since its callers are a threat kill and a playbook already acting on the file."""
    q = "SELECT detection_id FROM clamav_detections WHERE lower(host) = lower(:h) AND path = :p AND state = 'open' ORDER BY detection_id DESC LIMIT 1"
    did = conn.scalar(q, {'h': host, 'p': path})
    if not did:
        now = int(time.time())
        b64 = base64.b64encode(path.encode('utf-8', 'surrogateescape')).decode()
        conn.execute("""INSERT INTO clamav_detections (host, path_b64, path, signature, state, ignored, first_seen, last_seen)
                        VALUES (:h, :b, :p, :s, 'open', 0, :t, :t)""", {'h': host, 'b': b64, 'p': path, 's': signature, 't': now})
        did = conn.scalar(q, {'h': host, 'p': path})
    return did


def mark_quarantined(conn: Conn, did: int, qid: str, sha: str, actor: str):
    """A detection whose file a script moved to quarantine: it printed QUARANTINED qid sha."""
    conn.execute("""UPDATE clamav_detections SET state = 'quarantined', quarantine_id = :q, sha256 = :s, handled_by = :a, handled_at = :t
                    WHERE detection_id = :i""", {'q': qid, 's': sha, 'a': actor, 't': int(time.time()), 'i': did})


def quarantine(db, conn: Conn, did: int, actor: str, allow_system: bool = False, kill_open: bool | None = None) -> dict:
    from . import deploy
    d = get_detection(conn, did)
    if d['state'] != 'open':
        raise ValueError(f'this detection is {d["state"]}')
    do_kill = get_config(conn, d['host'])['kill_open'] if kill_open is None else bool(kill_open)
    qid = uuid.uuid4().hex
    res = deploy.run(db, d['host'], quarantine_script(d, qid, allow_system, kill_open=do_kill), ['--apply'], kind='clamav-action', ref=f'quarantine:{did}', mode='apply', actor=actor, timeout=600)
    output = res.get('output') or ''
    km = re.search(r'^KILLED (.+)$', output, re.M)
    killed = [int(x) for x in km[1].split() if x.isdigit()] if km else []
    m = re.search(rf'^QUARANTINED {qid} ([0-9a-f]{{64}})$', output, re.M)
    if res['status'] == 'ok' and m:
        mark_quarantined(conn, did, qid, m[1], actor)
        return {'ok': True, 'output': output, 'killed': killed}
    return {'ok': False, 'output': output, 'killed': killed, 'error': 'the file was not moved: see the output'}


def restore(db, conn: Conn, did: int, actor: str) -> dict:
    """Back where it was. Someone decided it is safe, so it is also ignored: the next scan would only report it again."""
    from . import deploy
    d = get_detection(conn, did)
    if d['state'] != 'quarantined' or not d['qid'] or not QID_RE.fullmatch(d['qid']):
        raise ValueError('this detection is not in quarantine')
    res = deploy.run(db, d['host'], restore_script(d), ['--apply'], kind='clamav-action', ref=f'restore:{did}', mode='apply', actor=actor, timeout=600)
    if res['status'] == 'ok' and f'RESTORED {d["qid"]}' in (res.get('output') or ''):
        conn.execute("""UPDATE clamav_detections SET state = 'open', ignored = 1, ignore_reason = 'restored from quarantine', quarantine_id = NULL,
                        handled_by = :a, handled_at = :t WHERE detection_id = :i""", {'a': actor, 't': int(time.time()), 'i': did})
        return {'ok': True, 'output': res['output']}
    return {'ok': False, 'output': res.get('output') or '', 'error': 'the file was not restored: see the output'}


def set_ignored(conn: Conn, did: int, ignored: bool, reason: str, actor: str):
    get_detection(conn, did)
    conn.execute("""UPDATE clamav_detections SET ignored = :g, ignore_reason = :r, handled_by = :a, handled_at = :t WHERE detection_id = :i""",
                 {'g': 1 if ignored else 0, 'r': reason[:500] if ignored else None, 'a': actor, 't': int(time.time()), 'i': did})


def collect(db, conn: Conn, host: str, actor: str) -> dict:
    """Read the host's last result now instead of waiting for its next scan."""
    from . import deploy
    res = deploy.run(db, host, f"set -eu\ncat {STATE}/last.tsv 2>/dev/null || echo 'no result yet'\n", kind='clamav-action', ref='collect', mode='report', actor=actor, timeout=120)
    if res['status'] != 'ok':
        return {'ok': False, 'error': 'could not read the result: see the deploy log'}
    return {'ok': True, 'new': ingest(conn, deploy.canonical(conn, host), res.get('output') or '', 'collect')}
