"""storageforge-job: the program StorageForge installs on hosts to run rsync, rsnapshot, git and backup jobs (restic, Borg,
Kopia) and to serve their sources. Deploys install and update it; it is static, and everything per job is in /etc/storageforge.

  on the host that runs a job (its destination):
    storageforge-job run <id> [level]     one run: window, bandwidth, pre, btrfs snapshot, post, transfer, report
    storageforge-job verify <id>          rsync --checksum dry run: report every file that differs
    storageforge-job cutover <id>         move steps: rename the source after a clean verify
    storageforge-job test <id>            can this host reach the source with the job's key?
    storageforge-job status               every job here as JSON lines (timers, last run)
    storageforge-job snapshots|ls|pack    rsnapshot jobs: list snapshots, list a folder in one, tar a path out of one
    storageforge-job snapshots|ls <id> ...   backup jobs: the job's own snapshots, or one folder of one, as the tool prints them
    storageforge-job restore <id> <snapshot> <path> <target>   backup jobs: path into target, a new folder under the job's folder
    storageforge-job restore-latest <id> <target>   backup jobs: the newest snapshot of the folder, whole, into target, an empty
                                          folder outside it (a restore test's scratch folder)
    storageforge-job init <id> [--look]   backup jobs: make the repository when none is there, never over one (--look: only say which)
    ... <verb> <id> --key-stdin            backup jobs whose key is released at each run: run, verify, dryrun, init, forget, test,
                                          snapshots, ls and restore read
                                          it from StorageForge's SF-SECRETS payload on stdin, into variables, never into a file
    storageforge-job forget <id> [--dry-run]   backup jobs: the job's retention now, or what it would delete
  on the source host, through the job key's forced SSH command (sudo, see deploy.py):
    storageforge-job --serve <id> "<ssh command>"
        pre | post | snap | unsnap | ping, rsync --server --daemon . (chrooted into the job's root: modules src and snap),
        git-upload-pack '<path>' (under the root only)
        hashes (hashes of the paths on stdin, under the root), stream-* (btrfs or ZFS snapshot streams of the root)
  on the host that holds a backup job's repository, through that job key's forced command: whatever the command, the one server its
  serve conf names (REPO_TOOL, read line by line and never run): rclone serve restic --stdio, rclone serve sftp --stdio (Kopia), or
  borg serve kept to the repository folder (BK-08)
  on the receiving host of a send, through that send's own key's forced command (receive/<id>.conf, a signed deploy wrote it):
    storageforge-job --serve r<owner>-<hash> "recv-<verb> ..."   scriptkit.RECEIVE_KIT: nothing else, and no path from the sender
  restores, on the source host (run through storageforge-run):
    storageforge-job unpack <id> <target>   tar on stdin into <target>, a new folder under the job's root
  maintenance, on the host that runs a job:
    storageforge-job dedupe <id>            duperemove over the destination, in the run window; logs what is shared
    storageforge-job with-lock <folder> [--shared] -- <command...>   wait for sync streams on that volume, then run it
"""

from .backuptools import BASH as BACKUP_KIT
from .pqpolicy import KEX_FOR, SHELL_FN
from .scriptkit import COMPRESS_KIT, RECEIVE_KIT, SPACE_KIT
from .syncindex import SYNC_PY

JOB_SCRIPT = r"""#!/bin/bash
# storageforge-job — runs StorageForge rsync/rsnapshot/git jobs and serves their sources.
# Installed by StorageForge deploys: do not edit, the next deploy replaces it. Job settings: /etc/storageforge.
set -uo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ETC=/etc/storageforge VAR=/var/lib/storageforge LOCKS=/run/lock TMPD=/run
if ((EUID != 0)); then   # tests only: root ignores these
  ETC=${STORAGEFORGE_JOB_ETC:-$ETC} VAR=${STORAGEFORGE_JOB_VAR:-$VAR} LOCKS=${STORAGEFORGE_JOB_VAR:-$LOCKS} TMPD=${STORAGEFORGE_JOB_VAR:-$TMPD}
fi
SELF=$(readlink -f "$0")
die() { echo "storageforge-job: $*" >&2; exit 2; }
@@KEX_FN@@
idok() { [[ $1 =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || die "bad job id: $1"; }
jesc() { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/}; s=${s//$'\t'/ }; printf '%s' "$s"; }
mins() { local h=${1%%:*} m=${1##*:}; echo $((10#$h * 60 + 10#$m)); }
in_window() { # "HH:MM-HH:MM" -> 0 if now is inside (windows may cross midnight)
  local a b now; a=$(mins "${1%-*}"); b=$(mins "${1#*-}"); now=$(mins "$(date +%H:%M)")
  if ((a <= b)); then ((now >= a && now < b)); else ((now >= a || now < b)); fi
}
until_end() { # window -> seconds until it ends
  local b now left; b=$(mins "${1#*-}"); now=$(mins "$(date +%H:%M)"); left=$(((b - now + 1440) % 1440))
  echo $((left * 60 - 10#$(date +%S)))
}
syncpy() { # the file index (syncindex.py). The heredoc is python's program, so its stdin moves to fd 3
  python3 -I - "$@" 3<&0 <<'SF_SYNC_PY'
@@SYNC_PY@@
SF_SYNC_PY
}

# ── receiving side of a send ──
@@RECEIVE_KIT@@
# ── source side: what a job key may do (forced command, as root) ──
serve_load() {
  idok "$1"; [[ -f $ETC/serve/$1.conf ]] || die "this host does not serve job $1"
  ROOT= FILE_PATTERN= SNAP=0 DEDUP=0 HASH=sha256 STREAM= ARCHIVE_CODEC= ARCHIVE_ONEFS=0 COMPRESS_ONLY=0; ARCHIVE_EXCLUDES=(); PRE=(); POST=()
  # shellcheck disable=SC1090
  source "$ETC/serve/$1.conf"
  SID=$1
}
@@COMPRESS_KIT@@
@@BACKUP_KIT@@
sf_compress_verified_stream() { # codec -> stdin raw tar -> stdout round-trip verified archive
  local codec=${1:-zstd-ultra} tmpd vp rc=0
  tmpd=$(mktemp -d "$TMPD/sf-comp.XXXXXX" 2>/dev/null || mktemp -d) || return 2
  mkfifo "$tmpd/v" || { rm -rf "$tmpd"; return 2; }
  if [[ $codec == xz-extreme ]]; then
    ( set -o pipefail; sf_idle xz -dc <"$tmpd/v" | tar -tf - >/dev/null ) & vp=$!
    ( set -o pipefail; sf_idle xz -9 -e -T0 -c | tee "$tmpd/v" ) || rc=$?
  elif [[ $codec == zstd-high ]]; then
    ( set -o pipefail; ( sf_idle zstd -dc --long=31 <"$tmpd/v" ) | tar -tf - >/dev/null ) & vp=$!
    ( set -o pipefail; sf_idle zstd -q -T0 -19 -c | tee "$tmpd/v" ) || rc=$?
  else
    ( set -o pipefail; ( sf_idle zstd -dc --long=31 <"$tmpd/v" ) | tar -tf - >/dev/null ) & vp=$!
    ( set -o pipefail; ( sf_idle zstd -q -T0 --ultra -22 --long=27 -c ) | tee "$tmpd/v" ) || rc=$?
  fi
  wait "$vp" || rc=9
  rm -rf "$tmpd"
  return "$rc"
}
sf_verify_stream_stdin() { # codec -> verifies compressed archive on stdin
  local codec=${1:-zstd-ultra}
  if [[ $codec == xz-extreme ]]; then
    ( set -o pipefail; sf_idle xz -dc | tar -tf - >/dev/null )
  else
    ( set -o pipefail; ( sf_idle zstd -dc --long=31 ) | tar -tf - >/dev/null )
  fi
}
subvol_of() { # path -> the btrfs subvolume root holding it (inode 256)
  local d; d=$(realpath -m "$1")
  [[ $(stat -f -c %T "$d" 2>/dev/null) == btrfs ]] || return 1
  while :; do
    [[ $(stat -c %i "$d" 2>/dev/null) == 256 ]] && { echo "$d"; return 0; }
    [[ $d == / ]] && return 1
    d=$(dirname "$d")
  done
}
snap_path() { # -> where the job's snapshot of ROOT is (or will be)
  local root sv; root=$(realpath -m "$ROOT"); sv=$(subvol_of "$root") || return 1
  echo "${sv%/}/.storageforge-snap/$SID${root#"${sv%/}"}"     # ${sv%/}: the subvolume can be / itself
}
under() { # path allowed... -> 0 if path is one of them or inside one
  local p a; p=$(realpath -m "$1"); shift
  for a; do [[ -n $a ]] || continue; a=$(realpath -m "$a"); [[ $p == "$a" || $p == "${a%/}"/* ]] && return 0; done
  return 1
}
run_cmds() { local c; for c; do echo "+ $c" >&2; bash -c "$c" >&2 || { echo "failed (exit $?): $c" >&2; return 1; }; done; }
stream_name_ok() { [[ $1 =~ ^sf-[0-9]{8}T[0-9]{6}$ ]] || die "bad stream snapshot name"; }
zfs_dataset_at() { zfs list -H -t filesystem -o name,mountpoint 2>/dev/null | awk -F'\t' -v m="$1" '$2 == m { print $1; exit }'; }
stream_source() { # -> STREAM_AT: the btrfs folder of this job's snapshots, or the ZFS dataset. Only a whole subvolume or
  # dataset can be sent, and sending one that merely holds the root would hand the job more than the folder it may read
  local root; root=$(realpath -m "$ROOT")
  if [[ $STREAM == btrfs ]]; then
    command -v btrfs >/dev/null || die "btrfs-progs is not installed"
    local sv; sv=$(subvol_of "$root") || die "$root is not on btrfs"
    [[ ${sv%/} == "${root%/}" ]] || die "$root is not the root of a btrfs subvolume, and only that can be sent"
    STREAM_AT="${sv%/}/.storageforge-snap/stream-$SID"
  else
    command -v zfs >/dev/null || die "zfs is not installed"
    STREAM_AT=$(zfs_dataset_at "$root"); [[ -n $STREAM_AT ]] || die "$root is not the mountpoint of a ZFS dataset"
  fi
}
stream_serve() { # "stream-<verb> [name] [parent]"
  [[ -n $STREAM ]] || die "job $SID does not stream snapshots"
  local verb name= parent= old d
  read -r verb name parent <<<"$1"
  [[ -z $name ]] || stream_name_ok "$name"
  [[ -z $parent || $parent == - ]] || stream_name_ok "$parent"
  [[ $parent == - ]] && parent=
  stream_source
  case $STREAM:$verb in
    btrfs:stream-snap)
      name=sf-$(date -u +%Y%m%dT%H%M%S); mkdir -p "$STREAM_AT"
      btrfs subvolume snapshot -r "$(realpath -m "$ROOT")" "$STREAM_AT/$name" >/dev/null || die "btrfs snapshot failed"
      echo "$name" ;;
    zfs:stream-snap)
      name=sf-$(date -u +%Y%m%dT%H%M%S); zfs snapshot "$STREAM_AT@$name" || die "zfs snapshot failed"; echo "$name" ;;
    btrfs:stream-has) [[ -d $STREAM_AT/$name ]] && echo yes || echo no ;;
    zfs:stream-has) zfs list -H -t snapshot -o name "$STREAM_AT@$name" >/dev/null 2>&1 && echo yes || echo no ;;
    btrfs:stream-send)
      btrfs filesystem sync "$(realpath -m "$ROOT")" >/dev/null 2>&1
      if [[ -n $parent ]]; then exec btrfs send -q -p "$STREAM_AT/$parent" "$STREAM_AT/$name"; else exec btrfs send -q "$STREAM_AT/$name"; fi ;;
    zfs:stream-send)
      if [[ -n $parent ]]; then exec zfs send -i "@$parent" "$STREAM_AT@$name"; else exec zfs send "$STREAM_AT@$name"; fi ;;
    btrfs:stream-size)
      if [[ -n $parent ]]; then echo 0; else du -sxb "$STREAM_AT/$name" | cut -f1; fi ;;
    zfs:stream-size)
      if [[ -n $parent ]]; then zfs send -nvP -i "@$parent" "$STREAM_AT@$name"; else zfs send -nvP "$STREAM_AT@$name"; fi 2>&1 | awk '$1 == "size" { print $2 }' ;;
    btrfs:stream-id) btrfs subvolume show "$STREAM_AT/$name" | awk '$1 == "UUID:" { print $2; exit }' ;;
    zfs:stream-id) zfs get -Hp -o value guid "$STREAM_AT@$name" ;;
    btrfs:stream-keep|btrfs:stream-clean)     # the newest verified one stays: the next send's parent
      for d in "$STREAM_AT"/sf-*; do [[ -d $d && $(basename "$d") != "$name" ]] && btrfs subvolume delete "$d" >/dev/null; done
      [[ -n $name ]] || rmdir "$STREAM_AT" 2>/dev/null; exit 0 ;;
    zfs:stream-keep|zfs:stream-clean)
      zfs list -H -t snapshot -d 1 -o name "$STREAM_AT" | while IFS= read -r old; do
        [[ ${old#*@} == sf-* && ${old#*@} != "$name" ]] && zfs destroy "$old"; done; exit 0 ;;
    *) die "not allowed: ${verb:0:40}" ;;
  esac
}
repo_load() { # id -> 0 when this host holds the repository of that backup job. Read line by line and never run, as recv_load reads a
  # receive conf, so nothing in it can be a command; a serve conf without REPO_TOOL keeps serve_load's reader
  local conf=$ETC/serve/$1.conf line
  REPO_TOOL= REPO_ROOT= REPO_APPEND=0
  [[ -f $conf ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    case $line in
      REPO_TOOL=*) REPO_TOOL=${line#REPO_TOOL=} ;; REPO_ROOT=*) REPO_ROOT=${line#REPO_ROOT=} ;; APPEND_ONLY=*) REPO_APPEND=${line#APPEND_ONLY=} ;;
    esac
  done <"$conf"
  [[ -n $REPO_TOOL ]]
}
repo_serve() { # id "ssh command": exactly the server the conf names, in its folder, whatever the command asks. Kopia's sftp subsystem
  # request, a shell, another folder: none of it is read, only logged
  local asked=${2//[$'\n\r\t']/ }
  case $REPO_TOOL in restic|borg|kopia) ;; *) die "job $1 has no repository server I know" ;; esac
  [[ $REPO_ROOT == /?* && /$REPO_ROOT/ != */../* && /$REPO_ROOT/ != */./* && $REPO_ROOT != *$'\r'* ]] || die "job $1: its repository folder is not an absolute path without .."
  [[ $REPO_APPEND =~ ^[01]$ ]] || die "job $1: its append-only setting is not 0 or 1"
  if ((EUID == 0)) && command -v logger >/dev/null; then
    logger -t storageforge-job -- "job $1: serves its $REPO_TOOL repository in $REPO_ROOT; the command asked for is not run: ${asked:0:80}"
  fi
  if [[ ! -e $REPO_ROOT ]]; then mkdir -p -- "$REPO_ROOT" && chmod 0700 -- "$REPO_ROOT" || die "could not make $REPO_ROOT"; fi
  [[ -d $REPO_ROOT ]] || die "$REPO_ROOT is not a folder"
  case $REPO_TOOL in
    restic) command -v rclone >/dev/null || die "rclone is not installed on $(uname -n): apply the plan again, which installs it"
      if ((REPO_APPEND)); then exec rclone serve restic --stdio --append-only "$REPO_ROOT"; else exec rclone serve restic --stdio "$REPO_ROOT"; fi ;;
    kopia) command -v rclone >/dev/null || die "rclone is not installed on $(uname -n): apply the plan again, which installs it"
      exec rclone serve sftp --stdio "$REPO_ROOT" ;;
    borg) command -v borg >/dev/null || die "borg is not installed on $(uname -n): install it from the Toolbox"
      if ((REPO_APPEND)); then exec borg serve "--restrict-to-path=$REPO_ROOT" "--restrict-to-repository=$REPO_ROOT" --append-only --umask=077
      else exec borg serve "--restrict-to-path=$REPO_ROOT" "--restrict-to-repository=$REPO_ROOT" --umask=077; fi ;;
  esac
}
serve() { # id "ssh command"
  if [[ $1 == r* ]]; then recv_serve "$1" "${2:-}"; exit $?; fi       # job ids start with p or x, and a send's with r
  if repo_load "$1"; then repo_serve "$1" "${2:-}"; exit 2; fi        # a backup job's repository: one server, nothing else
  serve_load "$1"
  local cmd=${2:-} sv snap
  if ((COMPRESS_ONLY)); then
    case $cmd in
      ping) echo pong; exit 0 ;;
      compress) sf_compress_verified_stream "${ARCHIVE_CODEC:-zstd-ultra}"; exit $? ;;
      verify-stream) sf_verify_stream_stdin "${ARCHIVE_CODEC:-zstd-ultra}"; exit $? ;;
      *) die "a remote compression agent key only compresses streams (no filesystem access)" ;;
    esac
  fi
  if [[ -n $FILE_PATTERN && $cmd != ping && $cmd != 'rsync --server --daemon .' ]]; then
    die "a single-file source only serves its selected file"
  fi
  case $cmd in
    ping) echo pong ;;
    stream-*) stream_serve "$cmd" ;;
    archive|archive-raw)
      [[ -n $ARCHIVE_CODEC ]] || die "job $SID does not serve an archive"
      snap=$( ((SNAP)) && snap_path || true)
      local target=${snap:-$(realpath -m "$ROOT")} parent base x ex=()
      [[ -e $target && ! -L $target ]] || die "archive source $target does not exist or is a symlink"
      parent=$(dirname -- "$target"); base=$(basename -- "$target")
      ((ARCHIVE_ONEFS)) && ex+=(--one-file-system)
      for x in "${ARCHIVE_EXCLUDES[@]}"; do [[ -n $x ]] && ex+=(--exclude="$x"); done
      if [[ $cmd == archive-raw ]]; then
        sf_idle tar -C "$parent" --numeric-owner --sparse ${ex[@]+"${ex[@]}"} -cf - -- "$base"; exit $?
      fi
      ( set -o pipefail; sf_idle tar -C "$parent" --numeric-owner --sparse ${ex[@]+"${ex[@]}"} -cf - -- "$base" | sf_compress_verified_stream "$ARCHIVE_CODEC" ); exit $? ;;
    verify-stream)
      [[ -n $ARCHIVE_CODEC ]] || die "job $SID does not serve an archive"
      sf_verify_stream_stdin "$ARCHIVE_CODEC"; exit $? ;;
    hashes)
      # the paths are only ever opened below this root and through no link (syncindex.py); the key can read these files anyway
      ((DEDUP)) || die "job $SID does not deduplicate"
      command -v python3 >/dev/null || die "python3 is not installed on $(uname -n)"
      snap=$( ((SNAP)) && snap_path || true)
      syncpy hashes "$VAR/index/$SID.source.db" "${snap:-$(realpath -m "$ROOT")}" "$HASH" ;;
    pre) run_cmds "${PRE[@]}" ;;
    post) run_cmds "${POST[@]}" ;;
    snap)
      ((SNAP)) || die "job $SID does not snapshot its source"
      command -v btrfs >/dev/null || die "btrfs-progs is not installed"
      sv=$(subvol_of "$ROOT") || die "$ROOT is not on btrfs"
      snap="${sv%/}/.storageforge-snap/$SID"
      mkdir -p "${sv%/}/.storageforge-snap"
      [[ -d $snap ]] && btrfs subvolume delete "$snap" >/dev/null
      btrfs subvolume snapshot -r "$sv" "$snap" >/dev/null || die "btrfs snapshot of $sv failed"
      snap_path ;;
    unsnap)
      sv=$(subvol_of "$ROOT") || exit 0
      [[ -d ${sv%/}/.storageforge-snap/$SID ]] && btrfs subvolume delete "${sv%/}/.storageforge-snap/$SID" >/dev/null
      rmdir "${sv%/}/.storageforge-snap" 2>/dev/null; exit 0 ;;
    'rsync --server --daemon .')
      # rsync's daemon mode over this SSH session, chrooted into the job's root: every path, filter or merge rule
      # (they come over the connection, not on this command line) and symlink a client sends resolves inside it, so
      # a job key reads that folder (module src) or its snapshot (module snap) and nothing else on this host.
      local conf chroot=yes rc; ((EUID)) && chroot=no     # tests run unprivileged and cannot chroot
      conf=$(mktemp "$TMPD/storageforge-serve.XXXXXX") || die "no temporary file"
      local rules="$conf.rules" root
      trap 'rm -f "$conf" "$rules"' EXIT
      root=$(realpath -m "$ROOT")
      if [[ -n $FILE_PATTERN ]]; then
        [[ $root == "$ROOT" && -f $ROOT ]] || die "source is missing or no longer a regular file"
        # Anchor the module to the open working directory. Serve exactly one basename even if the
        # receiver requests other paths. A merge file keeps spaces and wildcard literals intact.
        cd -P -- "$(dirname -- "$ROOT")" || die "cannot open the source directory"
        [[ $PWD == "$(dirname -- "$ROOT")" ]] || die "source directory moved"
        root=.
        printf '+ %s\n- *\n' "$FILE_PATTERN" >"$rules" || die "cannot write the source filter"
      fi
      snap=$( ((SNAP)) && snap_path || true)
      { printf 'use chroot = %s\nread only = yes\nwrite only = no\nlist = no\nnumeric ids = yes\n' "$chroot"
        ((EUID)) || printf 'uid = 0\ngid = 0\n'
        printf 'refuse options = delete* remove-* write-batch only-write-batch log-file*\n'
        printf '[src]\npath = %s\n' "$root"
        if [[ -n $FILE_PATTERN ]]; then
          printf 'filter = merge %s\nrefuse options = delete* remove-* write-batch only-write-batch log-file* copy-links copy-unsafe-links copy-dirlinks files-from\n' "$rules"
        fi
        [[ -n $snap && -d $snap ]] && printf '[snap]\npath = %s\n' "$snap"
      } >"$conf"
      rsync --server --daemon --config="$conf" .; exit $? ;;
    'rsync --server '*)
      die "this source serves jobs through rsync's daemon mode only: redeploy the plan, so the runner gets the same storageforge-job" ;;
    'git-upload-pack '*)
      path=${cmd#git-upload-pack }; path=${path#\'}; path=${path%\'}
      snap=$( ((SNAP)) && snap_path || true)     # a snapshot-first job clones from the snapshot of its root
      under "$path" "$ROOT" "$snap" || die "$path is outside this job's source"
      [[ -d $path/.git ]] && path=$path/.git     # --strict takes the repository itself, not its working copy
      under "$path" "$ROOT" "$snap" || die "$path is outside this job's source"     # again: that .git can be a link out
      printf '[safe]\n\tdirectory = *\n' >"$VAR/git-safe.conf"
      GIT_CONFIG_GLOBAL=$VAR/git-safe.conf exec git-upload-pack --strict "$path" ;;
    *) die "not allowed: ${cmd:0:80}" ;;
  esac
}

# ── runner side ──
load() {
  idok "$1"; [[ -f $ETC/jobs/$1.conf ]] || die "no job $1 on $(uname -n)"
  ID= NAME= METHOD= SRC_LOCAL=1 SRC_HOST= SRC_PORT=22 SRC= DST= DST_MOUNT=/ FLAGS= KEEP= LOWEST= WINDOW= BW_DAY= BW_NIGHT=
  SINGLE_FILE=0 COMPRESS= ARCHIVE_CODEC= COMPRESS_ON=source COMP_HOST= COMP_PORT=22 NIGHT= SNAP=0 HOOKS=0 REPORT_URL=; EXCLUDES=(); ONLY=(); ROUTES=()
  INDEXED_BYTES=0 DEDUP=0 DEDUP_HARDLINK=0 DEDUP_MIN=1048576 HASH=sha256 TRANSPORT=rsync PREFLIGHT=0 RESERVE_GB=1 LOCK_WAIT=3600
  TOOL= REPO_KIND=local REPO= REPO_HOST= REPO_PORT=22 BACKEND= BK_HOST= PRUNE=with-retention CHECK=weekly CHECK_DATA=0 KEY_MODE=file KEY_NAME= KEY_FILE=
  KEEP_LAST=0 KEEP_HOURLY=0 KEEP_DAILY=0 KEEP_WEEKLY=0 KEEP_MONTHLY=0 KEEP_YEARLY=0 APPEND_ONLY=0 ONE_FS=0 RETAIN_OF=; KOPIA_STORAGE=()
  RUN_CREDS=() RUN_RCLONE_REMOTE= SRC_KEX= COMP_KEX= REPO_KEX= SRC_KEX_UNTIL= COMP_KEX_UNTIL= REPO_KEX_UNTIL=
  # shellcheck disable=SC1090
  source "$ETC/jobs/$1.conf"
  if [[ -z $SRC_KEX$COMP_KEX$REPO_KEX ]]; then      # a conf that says nothing of key exchange: strict, never classical, and the log says why
    if ((!SRC_LOCAL)) || [[ -n $COMP_HOST || $REPO_KIND == host ]]; then
      echo "storageforge-job: this job's conf was written before the post-quantum policy: plan it again (until then its ssh is post-quantum only)" >&2
    fi
    SRC_KEX=strict COMP_KEX=strict REPO_KEX=strict
  fi
  KEY=$ETC/jobs/$ID.key
  COMP_KEY=$ETC/jobs/$ID.compress.key
  ROUTE_VIA= ROUTE_IFACE=
  # the key exchange of each destination, as StorageForge decided it when it wrote the conf (SRC_KEX, COMP_KEX), on this host's OpenSSH
  KEX_SRC= KEX_COMP=
  # (a prefer ends at its _UNTIL, by this host's clock)
  ((SRC_LOCAL)) || KEX_SRC=$(kex_for "$SRC_KEX" "$SRC_KEX_UNTIL")
  [[ -z $COMP_HOST ]] || KEX_COMP=$(kex_for "$COMP_KEX" "$COMP_KEX_UNTIL")
  ssh_options
  comp_ssh_options
  # a backup job whose key is released at each run takes it from stdin now, before any pre command could read it there
  if [[ $METHOD == backup ]]; then bk_key_take; fi
}
comp_ssh_options() {
  COMP_SSHO=()
  [[ -n $COMP_HOST ]] || return 0
  COMP_SSHO=("$KEX_COMP" -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o IdentitiesOnly=yes -i "$COMP_KEY" -p "${COMP_PORT:-22}")
  if [[ -s $ETC/jobs/$ID.compress.hostkey ]]; then
    COMP_SSHO+=(-o HostKeyAlias=storageforge-source -o "UserKnownHostsFile=$ETC/jobs/$ID.compress.hostkey" -o StrictHostKeyChecking=yes)
  else
    COMP_SSHO+=(-o "UserKnownHostsFile=$VAR/known_hosts" -o StrictHostKeyChecking=accept-new)
  fi
}
ssh_options() { # SSHO for the current route
  local wait=15; [[ $ROUTE_VIA == lan ]] && wait=4     # ssh keeps the first value of an option it is given twice
  SSHO=(${KEX_SRC:+"$KEX_SRC"} -o BatchMode=yes -o "ConnectTimeout=$wait" -o IdentitiesOnly=yes -i "$KEY" -p "$SRC_PORT")
  # The key StorageForge pinned when it scanned the source, when it has one. Deploying again after a rekey brings the new
  # key, so a source that was reinstalled needs no cleanup here. Without one, the job trusts its first connection.
  if [[ -s $ETC/jobs/$ID.hostkey ]]; then
    SSHO+=(-o HostKeyAlias=storageforge-source -o "UserKnownHostsFile=$ETC/jobs/$ID.hostkey" -o StrictHostKeyChecking=yes)
  elif ((${#ROUTES[@]} == 0)); then
    SSHO+=(-o "UserKnownHostsFile=$VAR/known_hosts" -o StrictHostKeyChecking=accept-new)
  else
    SSHO+=(-o HostKeyAlias=storageforge-source -o "UserKnownHostsFile=$VAR/known_hosts-$ID" -o StrictHostKeyChecking=accept-new)
  fi
  if ((${#ROUTES[@]})); then
    # One key, whichever address answers: a stranger holding the LAN address on another network fails this check, and the
    # job moves on to the mesh.
    SSHO+=(-o ServerAliveInterval=10 -o ServerAliveCountMax=3)
    [[ -n $ROUTE_IFACE ]] && SSHO+=(-o "BindInterface=$ROUTE_IFACE")
  fi
  # rsnapshot accepts a daemon source only as rsync://host/module (it rejects host::module) and passes no -e: this
  # makes rsync reach the source's chrooted daemon (see serve) over the same SSH command
  export RSYNC_CONNECT_PROG="ssh ${SSHO[*]} storageforge-deploy@%H rsync --server --daemon ."
}
resolve_route() { # first route that answers, in the plan's order (LAN before mesh) -> SRC_HOST and SSHO follow it
  ((${#ROUTES[@]})) && ((!SRC_LOCAL)) || return 0
  local r via addr iface
  for r in "${ROUTES[@]}"; do
    IFS='|' read -r via addr iface <<<"$r"
    if [[ -n $iface && ! -e /sys/class/net/$iface ]]; then echo "route $via: no interface $iface here" >&2; continue; fi
    ROUTE_VIA=$via ROUTE_IFACE=$iface; ssh_options
    if [[ $(ssh "${SSHO[@]}" "storageforge-deploy@$addr" ping 2>/dev/null </dev/null) == pong ]]; then
      SRC_HOST=$addr; emit route >&2; return 0
    fi
    echo "route $via ($addr) does not answer" >&2
  done
  ROUTE_VIA=; return 1
}
has() { [[ " $FLAGS " == *" $1 "* ]]; }
hook() { # verb -> runs it where the source is. A route that dropped gets one new try, on whichever route answers now
  if ((SRC_LOCAL)); then "$SELF" --serve "$ID" "$1"; return; fi
  ssh "${SSHO[@]}" "storageforge-deploy@$SRC_HOST" "$1"; local rc=$?
  if ((rc == 255 && ${#ROUTES[@]})) && resolve_route >&2; then
    ssh "${SSHO[@]}" "storageforge-deploy@$SRC_HOST" "$1"; rc=$?
  fi
  return "$rc"
}
url_host() { if [[ $SRC_HOST == *:* ]]; then printf '[%s]' "$SRC_HOST"; else printf '%s' "$SRC_HOST"; fi; }
src_spec() { # path -> what rsync reads: the path here, or a module of the source's chrooted rsync (see serve)
  if ((SINGLE_FILE)); then
    if ((SRC_LOCAL)); then printf '%s' "$SRC"; else printf 'rsync://storageforge-deploy@%s/src/*' "$(url_host)"; fi
  elif ((SRC_LOCAL)); then printf '%s/' "${1%/}"
  elif [[ ${1%/} == "${SRC%/}" ]]; then printf 'rsync://storageforge-deploy@%s/src/' "$(url_host)"
  else printf 'rsync://storageforge-deploy@%s/snap/' "$(url_host)"; fi
}
bwlimit() { # the LAN path runs unthrottled: a limit is there for the WAN link under the mesh
  [[ $ROUTE_VIA == lan ]] && return 0
  if [[ -n $NIGHT ]] && in_window "$NIGHT"; then echo "$BW_NIGHT"; else echo "$BW_DAY"; fi
}

# ── what other tools can watch: one JSON line per state on stdout, state.json on disk, and the API ──
EVENT_POSTED=0 EVENT_STATE= DEDUP_SAVED=0 DEDUP_FILES=0 RUN_TOTAL_BYTES=0 WATCH_PID=
dedup_ratio() { # transferred bytes -> 0.00-1.00 of the data this run did not have to send
  local total=$((DEDUP_SAVED + ${1:-0})) r=0
  ((total > 0)) && r=$((DEDUP_SAVED * 100 / total))
  ((r >= 100)) && echo 1.00 || printf '0.%02d' "$r"
}
fmt_rate() { # bytes_per_sec -> human speed ("48.2 MB/s")
  local bps=${1:-0}
  ((bps <= 0)) && return 0
  if ((bps >= 1073741824)); then awk -v b="$bps" 'BEGIN { printf "%.2f GB/s", b / 1073741824 }'
  elif ((bps >= 1048576)); then awk -v b="$bps" 'BEGIN { printf "%.1f MB/s", b / 1048576 }'
  elif ((bps >= 1024)); then awk -v b="$bps" 'BEGIN { printf "%.0f KB/s", b / 1024 }'
  else printf '%d B/s' "$bps"; fi
}
post_json() { # path payload timeout -> 0 when delivered, 1 otherwise (curl first, python3 fallback when curl is absent)
  [[ -n $REPORT_URL && -r $ETC/jobs/$ID.token ]] || return 1
  local url="${REPORT_URL%/}$1" line=$2 tm=${3:-10} tok hdr ok=1
  if command -v curl >/dev/null; then
    tok=$(<"$ETC/jobs/$ID.token"); hdr=$(mktemp) || return 1
    printf 'Authorization: Bearer %s\n' "$tok" >"$hdr"
    local ca=(); [[ -r $ETC/report-ca.pem ]] && ca=(--cacert "$ETC/report-ca.pem")
    curl -fsS --connect-timeout 3 -m "$tm" ${ca[@]+"${ca[@]}"} -H @"$hdr" -H 'Content-Type: application/json' --data-binary "$line" "$url" >/dev/null 2>&1 && ok=0
    rm -f "$hdr"
    return "$((ok != 0))"
  elif command -v python3 >/dev/null; then
    TOKEN_FILE=$ETC/jobs/$ID.token CA_FILE=$ETC/report-ca.pem TIMEOUT_S=$tm python3 - "$url" "$line" <<'PY' >/dev/null 2>&1 && return 0
import os, ssl, sys, urllib.request
t = open(os.environ['TOKEN_FILE']).read().strip()
ca = os.environ['CA_FILE'] if os.access(os.environ['CA_FILE'], os.R_OK) else None
r = urllib.request.Request(sys.argv[1], sys.argv[2].encode(), {'Authorization': 'Bearer ' + t, 'Content-Type': 'application/json'})
urllib.request.urlopen(r, timeout=int(os.environ.get('TIMEOUT_S', '10')), context=ssl.create_default_context(cafile=ca))
PY
  fi
  return 1
}
emit() { # state [percent] [speed] [transferred bytes] [detail]
  [[ $RUN_KIND == run && -n $RUN_UUID ]] || return 0      # verifies and dry runs are not the state of the sync
  local state=$1 pct=${2:-null} speed=${3:-} sent=${4:-0} det=${5:-} now line node= tb=null sb=null
  [[ $pct =~ ^[0-9]+$ ]] || pct=null
  [[ $sent =~ ^[0-9]+$ ]] || sent=0
  ((RUN_TOTAL_BYTES > 0)) && tb=$RUN_TOTAL_BYTES
  ((RUN_START > 0)) && sb=$RUN_START
  now=$(date +%s); ((SRC_LOCAL)) || node=$SRC_HOST
  line=$(printf '{"event":"sync","job":"%s","run":"%s","state":"%s","percent":%s,"speed":"%s","bytes":%s,"total_bytes":%s,"started_at":%s,"detail":"%s","dedup_ratio":%s,"route":"%s","node":"%s","at":%s}' \
    "$ID" "$RUN_UUID" "$state" "$pct" "$(jesc "$speed")" "$sent" "$tb" "$sb" "$(jesc "${det:0:300}")" "$(dedup_ratio "$sent")" "$ROUTE_VIA" "$(jesc "$node")" "$now")
  printf '%s\n' "$line"
  mkdir -p "$VAR/jobs/$ID" && chmod 0755 "$VAR/jobs/$ID" 2>/dev/null
  if printf '%s\n' "$line" >"$VAR/jobs/$ID/state.tmp"; then
    chmod 0644 "$VAR/jobs/$ID/state.tmp" 2>/dev/null
    mv -f "$VAR/jobs/$ID/state.tmp" "$VAR/jobs/$ID/state.json"
  fi
  # at most every 15 seconds for identical state, and never for long: a run does not wait on StorageForge
  [[ $state != "$EVENT_STATE" ]] || ((now - EVENT_POSTED >= 15)) || return 0
  EVENT_STATE=$state EVENT_POSTED=$now
  post_json /api/jobs/state "$line" 5 || true
  return 0
}
start_watch() { # state detail [file_to_stat]
  [[ $RUN_KIND == run && -n $RUN_UUID ]] || return 0
  stop_watch
  local st=$1 det=$2 file=${3:-}
  (
    local prev=0 prev_t=$SECONDS cur=0 now dt bps speed sp=
    trap '[[ -n $sp ]] && kill "$sp" 2>/dev/null; exit 0' TERM INT EXIT
    if [[ -n $file && -e $file ]]; then prev=$(stat -c %s -- "$file" 2>/dev/null || echo 0); fi
    while :; do
      sleep 5 </dev/null >/dev/null 2>&1 & sp=$!
      wait "$sp" 2>/dev/null || exit 0
      sp=
      now=$SECONDS; dt=$((now - prev_t)); ((dt <= 0)) && dt=1
      speed=
      if [[ -n $file ]]; then
        cur=$(stat -c %s -- "$file" 2>/dev/null || echo 0)
        [[ $cur =~ ^[0-9]+$ ]] || cur=0
        if ((cur > prev)); then
          bps=$(( (cur - prev) / dt ))
          speed=$(fmt_rate "$bps")
        fi
        prev=$cur; prev_t=$now
      fi
      emit "$st" null "$speed" "$cur" "$det"
    done
  ) </dev/null >/dev/null 2>&1 8>&- 9>&- &
  WATCH_PID=$!
}
stop_watch() {
  if [[ -n ${WATCH_PID:-} ]]; then
    kill "$WATCH_PID" 2>/dev/null || true
    wait "$WATCH_PID" 2>/dev/null || true
    WATCH_PID=
  fi
}
watch_rsync() { # log: rsync's output on stdin (--info=progress2 ends its lines in \r) -> progress events; the rest to the log and stdout
  local chunk line last=0 now sent
  while IFS= read -r -d $'\r' chunk || [[ -n $chunk ]]; do
    while IFS= read -r line; do
      if [[ $line =~ ^[[:space:]]*([0-9,]+)[[:space:]]+([0-9]+)%[[:space:]]+([0-9.]+[kKMGT]?B/s) ]]; then
        now=$SECONDS
        if ((now - last >= 10)); then last=$now; sent=${BASH_REMATCH[1]//,/}; emit transferring "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "$sent" "transferring files"; fi
      elif [[ -n $line ]]; then
        printf '%s\n' "$line" | tee -a "$1"
        now=$SECONDS
        if ((now - last >= 15)); then last=$now; emit transferring null '' 0 "scanning source tree"; fi
      fi
    done <<<"$chunk"
  done
}

# ── one lock per destination volume: sync streams share it; rsnapshot rotations and git take it alone ──
storage_lock() { # folder -> the lock file of its volume (the root filesystem's stays out of /)
  if [[ ${1%/} == '' ]]; then mkdir -p "$VAR/locks"; echo "$VAR/locks/.storage.lock"; else echo "${1%/}/.storage.lock"; fi
}
volume_lock() { # -s|-x: held on fd 8 until this run ends, and the kernel lets go if it dies
  local f; f=$(storage_lock "$DST_MOUNT")
  exec 8>>"$f" || return 1
  flock -w "$LOCK_WAIT" "$1" 8
}
with_lock() { # folder [--shared] -- command...: for what StorageForge does not run, such as a git auto-commit on a timer
  local dir=$1 mode=-x; shift
  [[ -d $dir ]] || die "no folder $dir"
  [[ ${1:-} == --shared ]] && { mode=-s; shift; }
  [[ ${1:-} == -- ]] && shift
  (($#)) || die "with-lock needs a command"
  exec 8>>"$(storage_lock "$(stat -c %m -- "$dir")")" || die "cannot open the lock for $dir"     # the volume's, as jobs take it
  flock -w "${LOCK_WAIT:-3600}" "$mode" 8 || { echo "storageforge-job: $dir is busy with a sync" >&2; exit 75; }
  exec "$@"
}

# ── room to receive: data and metadata, before a large transfer rather than halfway ──
headroom() { # folder bytes-needed -> 0, or why not on stdout
  local dir=$1 need=${2:-0} reserve=$((RESERVE_GB * 1024 * 1024 * 1024)) type u free unalloc msize mused meta
  type=$(stat -f -c %T "$dir" 2>/dev/null)
  case $type in
    btrfs)
      u=$(btrfs filesystem usage -b "$dir" 2>/dev/null) || { echo "btrfs filesystem usage failed on $dir"; return 1; }
      free=$(awk '/Free \(estimated\):/ { print $3; exit }' <<<"$u")
      unalloc=$(awk '/Device unallocated:/ { print $3; exit }' <<<"$u")
      msize=$(sed -n 's/^Metadata,[^:]*: *Size:\([0-9]*\).*/\1/p' <<<"$u" | head -1)
      mused=$(sed -n 's/^Metadata,.*Used:\([0-9]*\).*/\1/p' <<<"$u" | head -1)
      # new metadata comes from free space in its chunks, or from new chunks; unallocated counts half, for DUP or RAID1
      meta=$(( ${msize:-0} - ${mused:-0} + ${unalloc:-0} / 2 ))
      local want=$((need / 100)); ((want < 268435456)) && want=268435456
      ((meta >= want)) || { echo "$dir has $meta bytes of metadata room, under the $want this needs: balance or free space first"; return 1; } ;;
    zfs)
      local ds pool cap; ds=$(zfs list -H -o name "$dir" 2>/dev/null) || { echo "zfs list failed on $dir"; return 1; }
      free=$(zfs list -Hp -o avail "$ds"); pool=${ds%%/*}; cap=$(zpool list -Hp -o capacity "$pool" 2>/dev/null); cap=${cap%\%}
      ((${cap:-0} < 90)) || { echo "pool $pool is ${cap}% full; ZFS slows badly and can stall above 90%"; return 1; } ;;
    *)
      read -r free meta < <(df -B1 --output=avail,iavail "$dir" 2>/dev/null | tail -1)
      [[ -n $free ]] || { echo "cannot read free space on $dir"; return 1; }
      [[ $meta == 0 || $meta == - ]] || ((meta >= 1000)) || { echo "$dir has only $meta inodes left"; return 1; } ;;
  esac
  ((${free:-0} >= need + reserve)) || { echo "$dir has ${free:-0} bytes free; this needs $need plus the $RESERVE_GB GiB kept in reserve"; return 1; }
}
@@SPACE_KIT@@
preflight() { # bytes-needed -> reports and exits when there is no room
  local free why at=$DST
  if ((!PREFLIGHT)); then
    case $METHOD in copy|move|mirror|archive) ;; *) return 0 ;; esac
    if ! free=$(available_bytes "$DST"); then why="cannot read destination free space"
    elif ((free > 0 && free >= $1)); then return 0
    else why="$free bytes available, estimated $1 bytes needed"; fi
  else
    while [[ ! -e $at && $at == /?* ]]; do at=${at%/*}; at=${at:-/}; done      # an archive or file copy names a file the first run makes
    why=$(headroom "$at" "$1") && return 0
  fi
  ((snapped)) && hook unsnap
  ((HOOKS && !posted)) && hook post
  report 6 "not enough room: $why"; exit 6
}

# ── pre-transfer dedup: files already here under another name are made from local data, and rsync then skips them ──
dedup_stage() { # source path. Everything here only saves work: on any failure rsync copies as it would have anyway
  ((DEDUP)) || return 0
  command -v python3 >/dev/null || { echo "dedup skipped: no python3 here" >&2; return 0; }
  local w c m st db=$VAR/index/$ID.db a b
  w=$(mktemp) c=$(mktemp) m=$(mktemp)
  rsync_cmd "$1" -n -8 --out-format='%l %n'
  if "${RS[@]}" >"$w" 2>/dev/null </dev/null; then
    if ((SRC_LOCAL)) && st=$(syncpy clone "$1" "$DST" "$w" </dev/null); then
      read -r a b <<<"$st"; DEDUP_FILES=$((DEDUP_FILES + a)) DEDUP_SAVED=$((DEDUP_SAVED + b))
    fi
    syncpy candidates "$db" "$DST" "$w" "$DEDUP_MIN" </dev/null >"$c" || : >"$c"
    if [[ -s $c ]]; then
      if ((SRC_LOCAL)); then "$SELF" --serve "$ID" hashes <"$c" >"$m"
      else ssh "${SSHO[@]}" "storageforge-deploy@$SRC_HOST" hashes <"$c" >"$m"; fi
      if (($? == 0)) && st=$(syncpy apply "$db" "$DST" "$m" "$HASH" "$DEDUP_MIN" "$DEDUP_HARDLINK" </dev/null); then
        read -r a b _ <<<"$st"; DEDUP_FILES=$((DEDUP_FILES + a)) DEDUP_SAVED=$((DEDUP_SAVED + b))
      else echo "dedup skipped: the source gave no hashes" >&2; fi
    fi
  else echo "dedup skipped: rsync could not list the changes" >&2; fi
  rm -f "$w" "$c" "$m"
  ((DEDUP_FILES)) && echo "dedup: $DEDUP_FILES file(s), $DEDUP_SAVED bytes made from local data"
  return 0
}
transfer_need() { # source path -> bytes rsync would send
  rsync_cmd "$1" -n --stats
  "${RS[@]}" 2>/dev/null </dev/null | sed -n 's/^Total transferred file size: //p' | tail -1 | { read -r n _ && [[ $n =~ ^[0-9,]+$ ]] && num "$n"; }
}

# ── btrfs or ZFS snapshot streams instead of walking the tree ──
stream_received() { # name -> what the copy here says it was sent from
  if [[ $TRANSPORT == btrfs ]]; then btrfs subvolume show "$STREAM_DIR/$1" 2>/dev/null | awk '$1 == "Received" && $2 == "UUID:" { print $3; exit }'
  else zfs get -Hp -o value guid "$STREAM_DIR@$1" 2>/dev/null; fi
}
stream_list() { # names here, oldest first
  if [[ $TRANSPORT == btrfs ]]; then local d; for d in "$STREAM_DIR"/sf-*; do [[ -d $d ]] && basename "$d"; done
  else zfs list -H -t snapshot -d 1 -s creation -o name "$STREAM_DIR" 2>/dev/null | sed -n 's/^.*@\(sf-.*\)$/\1/p'; fi
}
stream_target() { # -> STREAM_DIR: a folder for btrfs, a child dataset for ZFS (receive never uses -F, nothing is overwritten)
  if [[ $TRANSPORT == btrfs ]]; then
    command -v btrfs >/dev/null || { echo "btrfs-progs is not installed here"; return 1; }
    [[ $(stat -f -c %T "$DST" 2>/dev/null) == btrfs ]] || { echo "$DST is not on btrfs"; return 1; }
    STREAM_DIR="${DST%/}/.storageforge-stream"; mkdir -p "$STREAM_DIR"
  else
    command -v zfs >/dev/null || { echo "zfs is not installed here"; return 1; }
    local ds; ds=$(zfs_dataset_at "$(realpath -m "$DST")")
    [[ -n $ds ]] || { echo "$DST is not the mountpoint of a ZFS dataset"; return 1; }
    STREAM_DIR="$ds/sf-$ID"
  fi
}
stream_run() { # -> rc, msg; pre and post are the caller's, the snapshot is taken here so post can run straight after it
  local why name parent= n id got size sent cnt attempt=0 r=()
  why=$(stream_target) || { rc=7 msg=$why; return; }
  stream_target
  if [[ $TRANSPORT == btrfs ]]; then   # a receive that was cut off: rw, with no received UUID. Only this job's own folder
    for n in $(stream_list); do [[ -n $(stream_received "$n") ]] || btrfs subvolume delete "$STREAM_DIR/$n" >/dev/null; done
  fi
  name=$(hook stream-snap 2>&1); [[ $name =~ ^sf-[0-9]{8}T[0-9]{6}$ ]] || { rc=7 msg="the source could not make a snapshot to send: ${name:0:300}"; return; }
  if ((HOOKS && !posted)); then hook post && posted=1; fi
  parent=$(stream_list | tail -1)
  if [[ -n $parent && $(hook "stream-has $parent") != yes ]]; then
    [[ $TRANSPORT == zfs ]] && { rc=7 msg="the source no longer has $parent, the last snapshot both sides share: a full ZFS receive would need $STREAM_DIR gone, which is yours to decide"; return; }
    echo "the source no longer has $parent: sending in full"; parent=
  fi
  size=$(hook "stream-size $name ${parent:--}"); [[ $size =~ ^[0-9]+$ ]] || size=0
  # btrfs cannot price an incremental send in advance: twice the last one is the guide
  if [[ -n $parent && $size == 0 ]]; then size=$(($(cat "$VAR/jobs/$ID/stream.bytes" 2>/dev/null || echo 0) * 2)); fi
  RUN_TOTAL_BYTES=$size
  preflight "$size"
  cnt=$(mktemp); local bw; bw=$(bwlimit); local limit=(cat)
  if [[ -n $bw ]]; then if command -v pv >/dev/null; then limit=(pv -q -L "${bw}k"); else echo "note: pv is not installed, so this stream is not limited to $bw KB/s"; fi; fi
  if [[ $TRANSPORT == btrfs ]]; then r=(btrfs receive -C "$STREAM_DIR"); else r=(zfs receive -u "$STREAM_DIR"); fi
  while :; do
    emit streaming null '' 0 "receiving $TRANSPORT snapshot $name"
    start_watch streaming "receiving $TRANSPORT snapshot $name"
    if ((SRC_LOCAL)); then "$SELF" --serve "$ID" "stream-send $name ${parent:--}"
    else ssh "${SSHO[@]}" "storageforge-deploy@$SRC_HOST" "stream-send $name ${parent:--}"; fi \
      | tee >(wc -c >"$cnt") | "${limit[@]}" | "${r[@]}"
    local st=("${PIPESTATUS[@]}"); rc=0; for n in "${st[@]}"; do ((n)) && rc=$n; done
    stop_watch
    ((rc == 0)) && break
    # this attempt's copy never verified, however whole it looks: it must not become the next send's parent
    [[ $TRANSPORT == btrfs && -d $STREAM_DIR/$name ]] && btrfs subvolume delete "$STREAM_DIR/$name" >/dev/null
    if ((${st[0]} == 255 && ${#ROUTES[@]} && attempt < 4)); then
      attempt=$((attempt + 1)); sleep $((attempt * 5))
      if resolve_route; then emit failover; continue; fi
    fi
    rm -f "$cnt"; msg="the snapshot stream failed (exit $rc); the last good copy is untouched"; return
  done
  sleep 1; sent=$(cat "$cnt" 2>/dev/null || echo 0); rm -f "$cnt"; BYTES=${sent:-0}
  id=$(hook "stream-id $name"); got=$(stream_received "$name")
  if [[ -z $id || $id != "$got" ]]; then rc=7 msg="sent $name, but its copy does not check out (source ${id:-unknown}, here ${got:-none}): it is kept, nothing older was removed"; return; fi
  mkdir -p "$VAR/jobs/$ID"; echo "$BYTES" >"$VAR/jobs/$ID/stream.bytes"
  # verified: the new one is the copy and the next send's parent, and what they replace can go
  if [[ $TRANSPORT == btrfs ]]; then
    ln -sfn ".storageforge-stream/$name" "${DST%/}/latest.tmp" && mv -T "${DST%/}/latest.tmp" "${DST%/}/latest"
    for n in $(stream_list); do [[ $n == "$name" ]] || btrfs subvolume delete "$STREAM_DIR/$n" >/dev/null; done
  else
    for n in $(stream_list); do [[ $n == "$name" ]] || zfs destroy "$STREAM_DIR@$n"; done
  fi
  hook "stream-keep $name"
  msg="snapshot $name received${parent:+ (incremental on $parent)}, ids match"
}
stream_verify() {
  local n id got; stream_target >/dev/null || { report 7 "$(stream_target)"; exit 7; }
  stream_target; n=$(stream_list | tail -1)
  [[ -n $n ]] || { report 1 "no snapshot has been received yet"; exit 1; }
  id=$(hook "stream-id $n"); got=$(stream_received "$n")
  if [[ -n $id && $id == "$got" ]]; then report 0 "$n matches the source's snapshot (the stream carries checksums)"; exit 0; fi
  report 1 "$n does not match the source's snapshot (source ${id:-unknown}, here ${got:-none})"; exit 1
}

# ── out-of-band extent dedup on archives ──
space_shared() { # folder -> total exclusive shared in bytes (btrfs), or just what df says is used
  sync -f "$1" 2>/dev/null     # data still in memory has no extents yet, and counts as nothing
  if [[ $(stat -f -c %T "$1" 2>/dev/null) == btrfs ]]; then
    btrfs filesystem du -s --raw "$1" 2>/dev/null | awk 'NR == 2 { print $1, $2, $3 }'
  else df -B1 --output=used "$1" 2>/dev/null | tail -1 | awk '{ print $1, 0, 0 }'; fi
}
dedupe_job() {
  load "$1"; RUN_KIND=dedupe; RUN_UUID=$(cat /proc/sys/kernel/random/uuid); RUN_START=$(date +%s)
  command -v duperemove >/dev/null || { report 127 "duperemove is not installed"; exit 127; }
  exec 9>"$LOCKS/storageforge-job-$ID.lock" || die "cannot open the job lock"
  flock -n 9 || { echo "another run of $ID is in progress"; exit 0; }
  if [[ -n $WINDOW ]] && ! in_window "$WINDOW"; then report 0 "skipped: outside the run window $WINDOW"; exit 0; fi
  dst_guard || { report 3 "$DST_MOUNT is not mounted"; exit 3; }
  volume_lock -x || { report 75 "$DST_MOUNT is busy with a sync: try again later"; exit 75; }
  mkdir -p "$VAR/index"; chmod 0700 "$VAR/index"
  local t0 e0 s0 t1 e1 s1 rc saved stop=()
  read -r t0 e0 s0 <<<"$(space_shared "$DST")"
  [[ -n $WINDOW ]] && stop=(timeout --signal=TERM "$(until_end "$WINDOW")")
  # the kernel compares the bytes before it shares any, and the hash file means a later run only reads what changed
  "${stop[@]}" duperemove -dr --hashfile="$VAR/index/$ID.dupehash" -- "$DST"; rc=$?
  read -r t1 e1 s1 <<<"$(space_shared "$DST")"
  # on disk, a folder takes its exclusive bytes plus its shared bytes once: two copies made one go 8->0 exclusive, 0->4 shared
  saved=$(( ${e0:-0} + ${s0:-0} - ${e1:-0} - ${s1:-0} )); ((saved < 0)) && saved=0
  [[ $(stat -f -c %T "$DST" 2>/dev/null) == btrfs ]] || saved=$(( ${t0:-0} > ${t1:-0} ? ${t0:-0} - ${t1:-0} : 0 ))
  local msg="duperemove: $saved bytes freed; ${s1:-0} of ${t1:-0} bytes shared"
  ((rc == 124)) && { rc=0; msg+=" (stopped at the end of the run window; the next run goes on)"; }
  ((rc == 0)) || msg="duperemove failed (exit $rc)"
  BYTES=$saved
  command -v python3 >/dev/null && syncpy metric "$VAR/index/$ID.db" dedupe \
    "{\"total\":${t1:-0},\"exclusive\":${e1:-0},\"shared\":${s1:-0},\"saved\":$saved,\"message\":\"$(jesc "$msg")\"}" </dev/null
  report "$rc" "$msg"; exit "$rc"
}
rsync_cmd() { # source-path extra... -> RS
  local src=$1; shift
  # a label belongs to the host holding the file: asking an SELinux destination to change one fails with exit 23
  # (rsnapshot's --delete-excluded makes these sender-only, so its config also names the receiver with -xr). -S: a sparse
  # file stays sparse, or a 1 GiB image holding nothing fills the destination
  RS=(rsync -aHAXS '--filter=-x_system.*' --filter=-x_security.selinux --numeric-ids --partial --partial-dir=.rsync-partial)
  has onefs && RS+=(-x)
  has checksum && RS+=(-c)
  has delete && RS+=(--delete-after)
  rsync_compress_flags "$COMPRESS"
  local bw; bw=$(bwlimit); [[ -n $bw ]] && RS+=(--bwlimit="$bw")
  ((SRC_LOCAL)) || RS+=(-e "ssh ${SSHO[*]}")
  ((${#ROUTES[@]})) && RS+=(--timeout=120)     # a path that went quiet ends the attempt, and the next one finds another
  local x; for x in "${EXCLUDES[@]}"; do RS+=(--exclude="$x"); done
  RS+=("${ONLY[@]}")
  has dirsonly && RS+=('--include=*/' '--exclude=*')
  has keepold && RS+=(--backup "--suffix=.sf-replaced-$(date +%Y%m%d)")
  # never --inplace: dedup can leave two names on one inode or shared extents, and only a write to a new file keeps them apart
  if ((SINGLE_FILE)); then
    RS+=(--no-recursive --no-dirs --no-links --no-devices --no-specials "$@" -- "$(src_spec "$src")" "$DST")
    return
  fi
  RS+=(--exclude=.storageforge-snap --exclude=.storage.lock --exclude='.sf-dedup-*' "$@" "$(src_spec "$src")" "${DST%/}/")
}
num() { tr -d ',' <<<"${1:-0}" | grep -o '^[0-9]*' || echo 0; }
dst_guard() {
  [[ $DST_MOUNT == / ]] || mountpoint -q "$DST_MOUNT" || return 1
  if ((SINGLE_FILE)); then
    [[ ! -L $DST && ( ! -e $DST || -f $DST ) ]] || { echo "$DST is not a regular file" >&2; return 1; }
    ((!SRC_LOCAL)) || [[ -f $SRC && ! -L $SRC ]] || { echo "$SRC is not a regular file" >&2; return 1; }
  fi
  return 0
}

RUN_KIND=run RUN_LEVEL= RUN_START=0 RUN_UUID= BYTES=0 FILES=0
report() { # rc message
  stop_watch
  local rc=$1 msg=$2 end line
  end=$(date +%s)
  ((DEDUP_SAVED)) && msg+=" · dedup kept $DEDUP_SAVED bytes off the network (ratio $(dedup_ratio "${BYTES:-0}"))"
  emit "$( ((rc == 0)) && echo finished || echo failed)" "$( ((rc == 0)) && echo 100 || echo null)" '' "${BYTES:-0}" "${msg:0:240}"
  line=$(printf '{"run":"%s","job":"%s","kind":"%s","level":"%s","start":%s,"end":%s,"rc":%s,"bytes":%s,"files":%s,"dedup_bytes":%s,"host":"%s","message":"%s"}' \
    "$RUN_UUID" "$ID" "$RUN_KIND" "$RUN_LEVEL" "$RUN_START" "$end" "$rc" "${BYTES:-null}" "${FILES:-0}" "$DEDUP_SAVED" "$(jesc "$(uname -n)")" "$(jesc "${msg:0:2000}")")
  mkdir -p "$VAR/jobs/$ID" && chmod 0755 "$VAR/jobs/$ID"
  printf '%s\n' "$line" >>"$VAR/jobs/$ID/runs.jsonl"; chmod 0644 "$VAR/jobs/$ID/runs.jsonl"
  if (($(wc -l <"$VAR/jobs/$ID/runs.jsonl") > 600)); then tail -n 500 "$VAR/jobs/$ID/runs.jsonl" >"$VAR/jobs/$ID/runs.tmp" && mv "$VAR/jobs/$ID/runs.tmp" "$VAR/jobs/$ID/runs.jsonl"; fi
  echo "result: rc=$rc ${msg}"
  [[ -n $REPORT_URL && -r $ETC/jobs/$ID.token ]] || return 0
  post_json /api/jobs/report "$line" 20 && return 0
  echo "could not report to $REPORT_URL; the next scan of $(uname -n) picks this run up" >&2
}
transfer_stats() { # rsync --stats output file -> BYTES FILES
  FILES=$(num "$(sed -n 's/^Number of regular files transferred: //p' "$1" | tail -1)")
  BYTES=$(num "$(sed -n 's/^Total transferred file size: //p' "$1" | tail -1)")
}
rsnapshot_conf() { # source -> path of a run-time config
  local src=$1 c lv cnt
  c=$(mktemp "$TMPD/storageforge-rsnapshot.XXXXXX")
  {
    printf 'config_version\t1.2\nsnapshot_root\t%s/\nno_create_root\t1\ncmd_rsync\t%s\n' "${DST%/}" "$(command -v rsync)"
    printf 'cmd_ssh\t%s\nssh_args\t%s\n' "$(command -v ssh)" "${SSHO[*]}"
    printf 'rsync_short_args\t-aHAXS\n'    # what a mirror keeps, and what verify compares
    printf 'rsync_long_args\t--delete --numeric-ids --delete-excluded --filter=-x_system.* --filter=-x_security.selinux --filter=-xr_system.* --filter=-xr_security.selinux%s\n' "$(has onefs && echo ' --one-file-system')"
    printf 'lockfile\t%s/storageforge-rsnapshot-%s.pid\n' "$TMPD" "$ID"
    for lv in $KEEP; do cnt=${lv#*=}; ((cnt > 0)) && printf 'retain\t%s\t%s\n' "${lv%=*}" "$cnt"; done
    local x; for x in "${EXCLUDES[@]}" .storageforge-snap .storage.lock; do printf 'exclude\t%s\n' "$x"; done
    printf 'backup\t%s\t%s/\n' "$(src_spec "$src")" "$(basename "${SRC%/}")"
  } >"$c"
  echo "$c"
}
run_job() { # id [level]
  load "$1"; RUN_LEVEL=${2:-}; RUN_KIND=run
  RUN_UUID=$(cat /proc/sys/kernel/random/uuid); RUN_START=$(date +%s)
  exec 9>"$LOCKS/storageforge-job-$ID.lock" || die "cannot open $LOCKS/storageforge-job-$ID.lock"
  flock -n 9 || { echo "another run of $ID is in progress"; exit 0; }
  echo "$NAME${RUN_LEVEL:+ ($RUN_LEVEL)} on $(uname -n)"
  if [[ $METHOD == rsnapshot && -n $RUN_LEVEL && $RUN_LEVEL != "$LOWEST" ]]; then   # higher levels only rotate
    dst_guard || { report 3 "$DST_MOUNT is not mounted"; exit 3; }
    volume_lock -x || { report 75 "$DST_MOUNT is busy with a sync: this rotation did not run"; exit 75; }
    local c; c=$(rsnapshot_conf "$SRC"); rsnapshot -c "$c" "$RUN_LEVEL"; local rc=$?; rm -f "$c"
    report "$rc" "rotated $RUN_LEVEL"; exit "$rc"
  fi
  if [[ -n $WINDOW ]] && ! in_window "$WINDOW"; then report 0 "skipped: outside the run window $WINDOW"; exit 0; fi
  dst_guard || { report 3 "$DST_MOUNT is not mounted: not copying onto the root filesystem"; exit 3; }
  # after the guard, so an unmounted disk does not get a lock file on the folder under it
  local lockmode=-s; [[ $METHOD == rsnapshot || $METHOD == git ]] && lockmode=-x
  volume_lock "$lockmode" || { report 75 "$DST_MOUNT is busy with another sync or rotation: this run did not start"; exit 75; }
  resolve_route || { report 8 "no route to the source answers: tried ${ROUTES[*]}"; exit 8; }
  local src=$SRC rc=0 msg= posted=0 snapped=0 log
  log=$(mktemp)
  emit starting null '' 0 "preparing $METHOD run"
  if ((HOOKS)); then
    echo "pre commands on the source"
    emit starting null '' 0 "running pre commands on source"
    if ! hook pre; then hook post; report 4 "a pre command failed; post commands ran, nothing copied"; exit 4; fi
  fi
  if [[ $TRANSPORT != rsync ]]; then
    mkdir -p "$DST"
    preflight 0
    stream_run
    ((HOOKS && !posted)) && { hook post || msg+=" (a post command failed)"; }
    rm -f "$log"; report "$rc" "$msg"; exit "$rc"
  fi
  if ((SNAP)); then
    echo "btrfs snapshot of the source"
    emit starting null '' 0 "taking btrfs snapshot on source"
    if src=$(hook snap) && [[ -n $src ]]; then snapped=1; echo "copying from $src"
    else ((HOOKS)) && hook post; report 5 "the btrfs snapshot of the source failed"; exit 5; fi
    if ((HOOKS)); then hook post && posted=1; fi       # the stack is only stopped for the snapshot itself
  fi
  local stop=()
  [[ -n $WINDOW ]] && stop=(timeout --signal=TERM "$(until_end "$WINDOW")")
  case $METHOD in
    copy|move|mirror)
      if ((SINGLE_FILE)); then mkdir -p -- "$(dirname -- "$DST")"
      else mkdir -p "$DST"; fi
      preflight 0
      ((DEDUP)) && emit starting null '' 0 "checking local blocks for dedup"
      dedup_stage "$src"
      if ! RUN_TOTAL_BYTES=$(transfer_need "$src"); then
        ((snapped)) && hook unsnap
        ((HOOKS && !posted)) && hook post
        report 6 "cannot estimate transfer size before copy"; exit 6
      fi
      preflight "$RUN_TOTAL_BYTES"
      local attempt=0
      while :; do
        rsync_cmd "$src" --stats --info=progress2 --no-inc-recursive
        echo "+ ${RS[*]}"
        emit transferring 0 '' 0 "starting rsync"
        : >"$log"
        ((${#stop[@]})) && stop=(timeout --signal=TERM "$(until_end "$WINDOW")")
        "${stop[@]}" "${RS[@]}" 2>&1 | watch_rsync "$log"; rc=${PIPESTATUS[0]}
        # the route went away mid-session (ssh 255, rsync's timeouts and broken streams): --partial-dir resumes on the next one
        case $rc in 10|12|30|35|255) ;; *) break ;; esac
        ((${#ROUTES[@]} && attempt < 5)) || break
        attempt=$((attempt + 1)); echo "connection lost (rsync exit $rc): looking for a route, try $attempt of 5"
        sleep $((attempt * 5))
        if resolve_route; then emit failover null '' 0 "switching route (attempt $attempt)"; else echo "no route answers yet"; fi
      done
      transfer_stats "$log"
      case $rc in 0) msg="copied $FILES files" ;; 24) rc=0; msg="copied $FILES files (some vanished while copying)" ;;
        124) msg="stopped at the end of the run window; the next run resumes" ;; *) msg="rsync failed (exit $rc): $(grep -v '^[[:space:]]*$' "$log" | tail -5 | paste -sd' | ' -)" ;; esac ;;
    rsnapshot)
      mkdir -p "$DST"
      preflight 0
      local c; c=$(rsnapshot_conf "$src")
      emit transferring null '' 0 "running rsnapshot ${RUN_LEVEL:-$LOWEST}"
      start_watch transferring "running rsnapshot ${RUN_LEVEL:-$LOWEST}"
      "${stop[@]}" rsnapshot -c "$c" -V "${RUN_LEVEL:-$LOWEST}" 2>&1 | tee "$log"; rc=${PIPESTATUS[0]}
      stop_watch
      rm -f "$c"
      case $rc in 0) msg="snapshot ${RUN_LEVEL:-$LOWEST}.0 taken" ;; 2) rc=0; msg="snapshot taken with warnings" ;;
        124) msg="stopped at the end of the run window" ;; *) msg="rsnapshot failed (exit $rc): $(grep -v '^[[:space:]]*$' "$log" | tail -5 | paste -sd' | ' -)" ;; esac ;;
    git)
      local url; if ((SRC_LOCAL)); then url=$src; else url="ssh://storageforge-deploy@$(url_host):$SRC_PORT${src}"; fi
      export GIT_SSH_COMMAND="ssh ${SSHO[*]}"
      printf '[safe]\n\tdirectory = *\n' >"$VAR/git-safe.conf"; export GIT_CONFIG_GLOBAL=$VAR/git-safe.conf
      # the archive remembers the address of its first clone, and today's route may be another
      if [[ -d $DST ]] && ((${#ROUTES[@]})); then git -C "$DST" remote set-url origin "$url"; fi
      emit transferring null '' 0 "syncing git mirror"
      start_watch transferring "syncing git mirror"
      if [[ -d $DST ]]; then git -C "$DST" remote update --prune 2>&1 | tee "$log"; rc=${PIPESTATUS[0]}
      else mkdir -p "$(dirname "$DST")"; git clone --mirror "$url" "$DST" 2>&1 | tee "$log"; rc=${PIPESTATUS[0]}; fi
      stop_watch
      ((rc == 0)) && msg="archive up to date" || msg="git failed (exit $rc): $(grep -v '^[[:space:]]*$' "$log" | tail -5 | paste -sd' | ' -)" ;;
    backup) backup_run ;;
    archive)
      mkdir -p -- "$(dirname -- "$DST")"
      preflight "$INDEXED_BYTES"
      local part="$DST.sf-part.$$" codec=${ARCHIVE_CODEC:-zstd-ultra} comp_on=${COMPRESS_ON:-source} sum where_lbl part_bytes=0 tail_err
      if [[ -n $COMP_HOST ]]; then where_lbl="remote compression agent $COMP_HOST"
      elif [[ $comp_on == source ]] && ((!SRC_LOCAL)); then where_lbl="sender $SRC_HOST"
      else where_lbl="receiver $(uname -n)"; fi
      rm -f -- "$part" "$part.sha"
      emit archiving null '' 0 "compressing ($codec on $where_lbl)"
      start_watch archiving "compressing ($codec on $where_lbl)" "$part"
      if [[ -n $COMP_HOST ]]; then
        ( set -o pipefail
          { if ((SRC_LOCAL)); then "$SELF" --serve "$ID" archive-raw; else ssh "${SSHO[@]}" "storageforge-deploy@$(url_host)" archive-raw; fi; } \
            | ssh "${COMP_SSHO[@]}" "storageforge-deploy@$COMP_HOST" compress \
            | tee "$part" | sha256sum | awk '{print $1}' >"$part.sha" ) 2>"$log"; rc=$?
      elif [[ $comp_on == source ]] && ((!SRC_LOCAL)); then
        ( set -o pipefail
          ssh "${SSHO[@]}" "storageforge-deploy@$(url_host)" archive \
            | tee "$part" | sha256sum | awk '{print $1}' >"$part.sha" ) 2>"$log"; rc=$?
      else
        ( set -o pipefail
          { if ((SRC_LOCAL)); then "$SELF" --serve "$ID" archive-raw; else ssh "${SSHO[@]}" "storageforge-deploy@$(url_host)" archive-raw; fi; } \
            | sf_compress_verified_stream "$codec" \
            | tee "$part" | sha256sum | awk '{print $1}' >"$part.sha" ) 2>"$log"; rc=$?
      fi
      stop_watch
      part_bytes=$(stat -c %s -- "$part" 2>/dev/null || echo 0)
      [[ $part_bytes =~ ^[0-9]+$ ]] || part_bytes=0
      sum=$(cat "$part.sha" 2>/dev/null || true)
      rm -f -- "$part.sha"
      if ((rc == 0)) && [[ -s $part && -n $sum ]]; then
        mv -f -- "$part" "$DST" || rc=9
        printf '%s  %s\n' "$sum" "$(basename -- "$DST")" >"$DST.sha256"
        BYTES=$(stat -c %s -- "$DST" 2>/dev/null || echo 0)
        FILES=1
        msg="archived -> $DST ($BYTES bytes, $codec verified on $where_lbl)"
      else
        ((rc == 0)) && rc=9
        rm -f -- "$part"
        tail_err=$(grep -v '^[[:space:]]*$' "$log" 2>/dev/null | tail -n 6 | paste -sd' | ' - || true)
        if ((part_bytes > 0)); then
          msg="archive failed (exit $rc, after writing $part_bytes bytes)${tail_err:+: $tail_err}"
        else
          msg="archive failed (exit $rc)${tail_err:+: $tail_err}"
        fi
      fi ;;
  esac
  ((snapped)) && hook unsnap
  ((HOOKS && !posted)) && { hook post || msg+=" (a post command failed)"; }
  rm -f "$log"
  report "$rc" "$msg"
  exit "$rc"
}
verify_job() {
  load "$1"; RUN_KIND=verify; RUN_UUID=$(cat /proc/sys/kernel/random/uuid); RUN_START=$(date +%s)
  exec 9>"$LOCKS/storageforge-job-$ID.lock" || die "cannot open the job lock"; flock 9
  dst_guard || { report 3 "$DST_MOUNT is not mounted"; exit 3; }
  volume_lock -s || { report 75 "$DST_MOUNT is busy: verify did not run"; exit 75; }
  resolve_route || { report 8 "no route to the source answers"; exit 8; }
  [[ $METHOD == backup ]] && backup_verify
  [[ $TRANSPORT == rsync ]] || stream_verify
  local target=$DST
  if [[ $METHOD == rsnapshot ]]; then target="${DST%/}/$LOWEST.0/$(basename "${SRC%/}")"; fi
  [[ $METHOD == git ]] && { report 0 "nothing to verify for git archives (git checks objects itself)"; exit 0; }
  if [[ $METHOD == archive ]]; then
    [[ -f $DST && ! -L $DST ]] || { report 1 "no archive at $DST yet"; exit 1; }
    if [[ -f "$DST.sha256" ]]; then
      local want got
      want=$(awk '{print $1; exit}' "$DST.sha256")
      got=$(sha256sum <"$DST" | awk '{print $1}')
      [[ -z $want || $want == "$got" ]] || { report 1 "archive sha256 mismatch on $DST"; exit 1; }
    fi
    local tool=zstd; [[ ${ARCHIVE_CODEC:-zstd-ultra} == xz-extreme ]] && tool=xz
    if command -v "$tool" >/dev/null && command -v tar >/dev/null; then
      sf_verify_stream_stdin "${ARCHIVE_CODEC:-zstd-ultra}" <"$DST" || { report 1 "archive $DST failed $tool decompression check"; exit 1; }
    elif [[ -n $COMP_HOST ]]; then
      ssh "${COMP_SSHO[@]}" "storageforge-deploy@$COMP_HOST" verify-stream <"$DST" || { report 1 "archive $DST failed remote decompression check on $COMP_HOST"; exit 1; }
    elif [[ ${COMPRESS_ON:-source} == source ]] && ((!SRC_LOCAL)); then
      ssh "${SSHO[@]}" "storageforge-deploy@$(url_host)" verify-stream <"$DST" || { report 1 "archive $DST failed remote decompression check on $SRC_HOST"; exit 1; }
    else
      report 1 "$tool is not installed to verify $DST"; exit 1
    fi
    report 0 "archive $DST verified (lossless decompression + sha256)"; exit 0
  fi
  local out n err rc=0
  local saved_delete=$FLAGS; FLAGS="$FLAGS checksum"; FLAGS=${FLAGS/delete/}
  local DST=$target; rsync_cmd "$SRC" -n -i
  FLAGS=$saved_delete
  echo "+ ${RS[*]}"
  # The list is on stdout. ssh warnings are on stderr, so stderr counts only when rsync itself failed
  err=$(mktemp) || die "cannot make a temporary file"
  out=$("${RS[@]}" 2>"$err") || rc=$?
  if ((rc != 0 && rc != 24)); then
    cat "$err" >&2; n=$(tail -n 3 "$err" | paste -sd' '); rm -f "$err"
    report 1 "could not compare with the source (rsync exit $rc): $n"
    exit 1
  fi
  rm -f "$err"
  out=$(grep -v '^\.d' <<<"$out" | grep -v '^cd' | grep -v '^skipping' || true)
  n=$(grep -c . <<<"$out" || true)
  if ((n == 0)); then report 0 "every file matches the source (checksums)"; exit 0; fi
  echo "$out" | head -50
  report 1 "$n file(s) differ from the source, e.g. $(head -3 <<<"$out" | cut -c13- | paste -sd' ')"
  exit 1
}
dryrun_job() { # what the next run would transfer, from this host, changing nothing (no pre/post, no snapshot)
  load "$1"
  echo "$NAME: dry run on $(uname -n) (pre/post commands and snapshots are not run)"
  if ((SINGLE_FILE)); then dst_guard || exit 3; fi
  dst_guard || echo "note: $DST_MOUNT is not mounted now; a real run would wait for it"
  if [[ -n $WINDOW ]]; then in_window "$WINDOW" && echo "inside the run window $WINDOW" || echo "outside the run window $WINDOW: a scheduled run now would skip"; fi
  resolve_route || { echo "no route to the source answers: ${ROUTES[*]}" >&2; exit 1; }
  [[ -z $ROUTE_VIA ]] || echo "route now: $ROUTE_VIA ($SRC_HOST${ROUTE_IFACE:+ on $ROUTE_IFACE})"
  if [[ $METHOD != backup || $TOOL != kopia ]]; then local bw; bw=$(bwlimit); echo "bandwidth limit now: ${bw:-none}${bw:+ KB/s}"; fi
  if ((PREFLIGHT)); then local why; why=$(headroom "$DST_MOUNT" 0) && echo "room to receive: ok" || echo "room to receive: $why"; fi
  [[ $METHOD == backup ]] && backup_dryrun
  if [[ $TRANSPORT != rsync ]]; then
    echo "transport: $TRANSPORT snapshot stream"; hook "stream-has sf-00000000T000000" >/dev/null && echo "the source can stream" || exit 1
    stream_target && echo "stream target: $STREAM_DIR"; exit $?
  fi
  ((SRC_LOCAL)) || { hook ping >/dev/null && echo "source reachable with the job key" || { echo "cannot reach $SRC_HOST with the job key" >&2; exit 1; }; }
  local out rc
  case $METHOD in
    git) export GIT_SSH_COMMAND="ssh ${SSHO[*]}"
      if [[ -d $DST ]]; then git -C "$DST" fetch --dry-run --prune origin 2>&1; else echo "would clone into $DST (first run)"; fi
      exit 0 ;;
    archive)
      local where_lbl="receiver $(uname -n)"
      [[ -n $COMP_HOST ]] && where_lbl="remote compression agent $COMP_HOST"
      [[ -z $COMP_HOST && ${COMPRESS_ON:-source} == source && $SRC_LOCAL -eq 0 ]] && where_lbl="sender $SRC_HOST"
      [[ -z $COMP_HOST ]] || { ssh "${COMP_SSHO[@]}" "storageforge-deploy@$COMP_HOST" ping >/dev/null && echo "remote compression agent $COMP_HOST reachable with its job key" || { echo "cannot reach compression agent $COMP_HOST with its job key" >&2; exit 1; }; }
      echo "would compress $SRC (${ARCHIVE_CODEC:-zstd-ultra} on $where_lbl, lossless) -> $DST (+ $DST.sha256)"
      exit 0 ;;
    rsnapshot) local DST="${DST%/}/$LOWEST.0/$(basename "${SRC%/}")"; [[ -d $DST ]] || echo "no snapshot yet: the first one copies everything" ;;
  esac
  rsync_cmd "$SRC" -n --stats
  echo "+ ${RS[*]}"
  out=$("${RS[@]}" 2>&1); rc=$?
  grep -E '^(Number of files|Number of created files|Number of deleted files|Number of regular files transferred|Total file size|Total transferred file size)' <<<"$out"
  ((rc == 0 || rc == 24)) || { tail -5 <<<"$out" >&2; exit "$rc"; }
}
cutover_job() {
  load "$1"
  [[ $METHOD == move ]] || die "only move jobs cut over"
  local when old src=${SRC%/}; when=$(date +%Y%m%d); old="$src.migrated-$when"
  "$SELF" verify "$ID" >/dev/null || die "the copy does not match the source yet: run it again, then verify"
  if ((SRC_LOCAL)); then
    [[ -e $old ]] && die "$old already exists"
    mv -- "$src" "$old" && echo "renamed $src to $old"
    has link && ln -s -- "${DST%/}" "$src" && echo "linked $src -> ${DST%/}"
  else
    die "the source is on another host: rename $src there by hand (StorageForge keeps that host read-only)"
  fi
}
status_one() { # id [with_journal]
  local id=$1 want_j=${2:-0} t u en act next uact usub upid ures uexit ustart st last runs_json jlines
  idok "$id"; [[ -f $ETC/jobs/$id.conf ]] || die "no job $id on $(uname -n)"
  t=sf-job-$id.timer u=sf-job-$id.service
  en=$(systemctl is-enabled "$t" 2>/dev/null | head -1 || true); act=$(systemctl is-active "$t" 2>/dev/null | head -1 || true)
  en=${en:-none} act=${act:-none}
  next=$(systemctl show "$t" -p NextElapseUSecRealtime --value 2>/dev/null || true)
  uact=$(systemctl is-active "$u" 2>/dev/null | head -1 || true); uact=${uact:-none}
  usub=$(systemctl show "$u" -p SubState --value 2>/dev/null || true)
  upid=$(systemctl show "$u" -p MainPID --value 2>/dev/null || true)
  [[ $upid =~ ^[0-9]+$ ]] || upid=0
  ures=$(systemctl show "$u" -p Result --value 2>/dev/null || true)
  uexit=$(systemctl show "$u" -p ExecMainStatus --value 2>/dev/null || true)
  [[ $uexit =~ ^[0-9]+$ ]] || uexit=0
  ustart=$(systemctl show "$u" -p ExecMainStartTimestamp --value 2>/dev/null || true)
  st=$(cat "$VAR/jobs/$id/state.json" 2>/dev/null | head -n 1 || true)
  [[ $st == \{*\} ]] || st=null
  last=$(tail -n 1 "$VAR/jobs/$id/runs.jsonl" 2>/dev/null || true)
  [[ $last == \{*\} ]] || last=null
  runs_json=$(tail -n 20 "$VAR/jobs/$id/runs.jsonl" 2>/dev/null | grep '^\{' | paste -sd',' - || true)
  jlines=
  if ((want_j)) || [[ $uact == active || $uact == activating || $uact == failed ]]; then
    jlines=$(journalctl -u "$u" -n 15 --no-pager -o short-iso 2>/dev/null || true)
  fi
  printf '{"job":"%s","timer":"%s","active":"%s","next":"%s","unit_active":"%s","unit_sub":"%s","unit_pid":%s,"unit_result":"%s","unit_exit":%s,"unit_started":"%s","state":%s,"last":%s,"runs":[%s],"journal":"%s"}\n' \
    "$id" "$(jesc "$en")" "$(jesc "$act")" "$(jesc "$next")" "$(jesc "$uact")" "$(jesc "$usub")" "$upid" "$(jesc "$ures")" "$uexit" "$(jesc "$ustart")" "$st" "$last" "$runs_json" "$(jesc "${jlines:0:4000}")"
}
status_all() {
  if [[ -n ${1:-} ]]; then status_one "$1" 1; return; fi
  local f
  for f in "$ETC"/jobs/*.conf; do
    [[ -e $f ]] || continue
    status_one "$(basename "$f" .conf)" 0
  done
}
snap_ok() { [[ $1 =~ ^[a-z]+\.[0-9]+$ ]] || die "bad snapshot name"; }
rel_ok() { [[ $1 != *..* && $1 != /* ]] || die "bad path"; }
snapshots() {
  load "$1"
  if [[ $METHOD == backup ]]; then backup_snapshots; return; fi
  [[ $METHOD == rsnapshot ]] || die "not an rsnapshot job"
  local d; for d in "${DST%/}"/*.[0-9]*; do [[ -d $d ]] || continue
    printf '{"name":"%s","time":%s}\n' "$(basename "$d")" "$(stat -c %Y "$d")"; done
}
snap_base() { echo "${DST%/}/$1/$(basename "${SRC%/}")"; }
ls_snap() { # id snapshot relpath
  load "$1"
  if [[ $METHOD == backup ]]; then backup_ls "$2" "${3:-}"; return; fi
  snap_ok "$2"; rel_ok "${3:-}"
  local d; d="$(snap_base "$2")/${3:-}"; [[ -d $d ]] || die "no such folder in $2"
  find "$d" -mindepth 1 -maxdepth 1 -printf '%y\t%s\t%T@\t%f\n' | sort -t$'\t' -k4 | head -2000
}
pack() { # id snapshot relpath -> tar on stdout
  load "$1"; snap_ok "$2"; rel_ok "$3"; [[ -n $3 ]] || die "pick a file or folder"
  local base; base=$(snap_base "$2")
  [[ -e $base/$3 ]] || die "$3 is not in $2"
  echo "$(du -sb "$base/$3" | cut -f1)" >&2
  tar -C "$(dirname -- "$base/$3")" --sparse -cf - -- "$(basename -- "$3")"     # or a sparse file comes back at its full size
}
restore_clean() { # folder -> device nodes, pipes and sockets removed and setuid and setgid cleared, each counted (unpack, backup_restore)
  local n d
  d=$(find "$1" -xdev \( -type b -o -type c -o -type p -o -type s \) -print -delete | wc -l)
  ((d)) && echo "removed $d device node(s), pipe(s) or socket(s) from the restore"
  n=$(find "$1" -xdev -type f -perm /6000 -print -exec chmod ug-s {} + | wc -l)
  ((n)) && echo "removed setuid/setgid from $n restored file(s); set them again by hand if they need it"
  return 0
}
unpack() { # id target -> extracts tar from stdin into target (a new folder under the job's root)
  serve_load "$1"; local t=$2
  under "$t" "$ROOT" || die "$t is outside this job's source"
  [[ -e $t ]] && die "$t already exists"
  mkdir -p -- "$(dirname -- "$t")" && mkdir -m 0700 -- "$t" || return
  local rc; tar -C "$t" -xpf -; rc=$?
  # The archive comes from the backup host. GNU tar already refuses ../, absolute names and writes through links, but
  # as root it keeps setuid/setgid bits and makes device nodes (it has no option against either): a backup host that
  # was taken over could restore a setuid-root binary or a world-writable /dev/sda here. $t stays 0700 until both are
  # gone, so no one else can reach them while a long restore runs, or after one that was killed. Cleaned whether or
  # not tar finished, since a failed extraction can still have written some files.
  restore_clean "$t"
  chmod 0755 -- "$t"
  ((rc == 0)) && echo "restored into $t"
  ((rc == 0)) || rmdir -- "$t" 2>/dev/null       # nothing arrived: no empty folder left beside the original
  return "$rc"
}

# ── backup jobs: restic, Borg and Kopia, through the bk_* functions above. The runner is the host that holds the folder ──
backup_load() { load "$1"; [[ $METHOD == backup ]] || die "job $ID is not a backup job"; bk_paths; }
backup_reach() { # -> 0 when the repository can be reached: the first route that answers, for a repository on another host with routes.
  # Otherwise 8, with why in BK_WHY
  BK_WHY=; bk_route
}
backup_ready() { # -> 0 when the repository key is here, or why not on stdout
  if [[ $KEY_MODE == run ]]; then      # released at each run: only what came on stdin, never a file left on the host
    [[ -n ${BK_KEY+x} && -z ${BK_KEY_WHY:-} ]] && return 0
    echo "${BK_KEY_WHY:-the repository key of job $ID did not come on stdin}"; return 1
  fi
  [[ -r $BK_KEYFILE ]] && return 0
  if [[ -n ${KEY_FILE:-} ]]; then
    echo "the password file $KEY_FILE of job $ID is not on $(uname -n), or root cannot read it: it is this host's own file, which StorageForge never brings"
    return 1
  fi
  echo "the repository key of job $ID is not on $(uname -n) ($BK_KEYFILE): apply the plan from StorageForge, which brings it from the vault"
  return 1
}
backup_connect() { # Kopia keeps its connection in the job's own config file; the first run after a deploy that did not make it connects
  [[ $TOOL == kopia && ! -s $BK_KOPIA/repository.config ]] || return 0
  local st; st=$(bk exists 2>&1) || { echo "cannot tell whether a Kopia repository is at $REPO: ${st:0:300}"; return 2; }
  case $st in
    opens) return 0 ;;
    absent) echo "no Kopia repository is at $REPO: apply the plan from StorageForge, which makes it" ;;
    *) echo "a repository is at $REPO and $BK_KEY_LABEL does not open it" ;;
  esac
  return 3
}
backup_tool_run() { # id [snapshot folder] -> the tool's backup, its output on stdout. A btrfs snapshot of the folder is backed up in a
  # mount namespace of its own, where it is bound over the folder: the repository keeps the folder's own path, so a snapshot of a
  # snapshot looks like any other, and browse and restore find it there. The bind ends with the namespace, whatever happens
  backup_load "$1"
  local kin=(); [[ $KEY_MODE == run ]] && kin=(--key-stdin)
  if [[ -n ${2:-} ]]; then exec unshare --mount --propagation private -- "$SELF" bk-backup-ns "$1" "$2" ${kin[@]+"${kin[@]}"} < <(bk_payload_out); fi
  backup_reach || exit 8
  bk backup
}
backup_tool_run_ns() { # id snapshot folder: only inside the namespace backup_tool_run made
  backup_load "$1"
  local snap=$2
  [[ $snap == */.storageforge-snap/"$ID" || $snap == */.storageforge-snap/"$ID"/* ]] && [[ -d $snap && ! -L $snap ]] || die "$snap is not a snapshot of job $ID"
  mount --bind -- "$snap" "$SRC" || die "could not show the snapshot at $SRC"
  backup_reach || exit 8
  bk backup
}
backup_run() { # one run's backup and retention -> rc msg BYTES FILES (run_job did the window, the lock, pre and the snapshot)
  local out err bw kin=()
  bk_paths
  if ! msg=$(backup_ready); then rc=3; return; fi
  [[ $KEY_MODE == run ]] && kin=(--key-stdin)
  if [[ -n $RETAIN_OF ]]; then msg="retention of job $RETAIN_OF"; rc=0; backup_retention || rc=$?; return 0; fi
  if ! backup_reach; then rc=8 msg=$BK_WHY; return 0; fi
  if ! msg=$(backup_connect); then rc=3; return; fi
  bw=$(bwlimit); err=$(mktemp)
  emit transferring null '' 0 "running $TOOL backup"
  start_watch transferring "running $TOOL backup"
  # a key released at each run goes to the backup's own process the way it came, on its stdin, never as a word or a file
  out=$(BK_BW=$bw BK_RUN_DIR=${BK_RUN:-} "${stop[@]}" "$SELF" bk-backup "$ID" "$( ((snapped)) && printf '%s' "$src")" ${kin[@]+"${kin[@]}"} 2>"$err" < <(bk_payload_out)); rc=$?
  stop_watch
  bk_summary "$out"
  case $TOOL:$rc in
    *:0) msg="snapshot ${BK_SNAP:-} saved: $FILES files read${BYTES:+, $BYTES bytes added}" ;;
    restic:3) rc=0; msg="snapshot ${BK_SNAP:-} saved, without some files it could not read: $(tail -n 3 "$err" | tr '\n' ' ')" ;;
    borg:1) rc=0; msg="snapshot ${BK_SNAP:-} saved with warnings: $(tail -n 3 "$err" | tr '\n' ' ')" ;;
    *:124) msg="stopped at the end of the run window: no snapshot was saved, the next run starts again" ;;
    *) msg="$TOOL backup failed (exit $rc): $(tail -n 5 "$err" | paste -sd' | ' -)" ;;
  esac
  rm -f "$err"
  ((rc == 0)) || return 0
  emit pruning null '' "${BYTES:-0}" "applying $TOOL retention"
  backup_retention || rc=$?
}
backup_retention() { # after a saved snapshot: this job's retention, and the space given back when it is time. Adds to msg
  local out rc=0 n
  if ((APPEND_ONLY)); then msg+=" (append-only: retention runs on the repository host)"; return 0; fi
  if [[ $TOOL != kopia ]]; then       # Kopia applies its retention after each snapshot by itself
    bk_keep || return 0
    out=$(bk forget 2>&1) || rc=$?
    if ((rc)); then msg+="; retention failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')"; return "$rc"; fi
    n=$(bk_removed <<<"$out" | grep -c . || true)
    msg+=", ${n:-0} snapshot(s) deleted by retention"
    [[ $PRUNE == weekly ]] || return 0  # forget --prune, or prune and compact, gave the space back already
  fi
  if [[ $TOOL == kopia && $PRUNE == with-retention ]]; then
    :
  else
    [[ -n $(find "$BK_STATE/pruned" -mmin -10080 2>/dev/null) ]] && return 0
  fi
  out=$(bk prune 2>&1) || rc=$?
  if ((rc == 0)); then mkdir -p -- "$BK_STATE" && touch -- "$BK_STATE/pruned"; msg+=", space given back"
  elif [[ $TOOL == kopia && $out == *"maintenance must be run by"* ]]; then msg+=" (Kopia's full maintenance is left to the repository's owner)"; rc=0
  else msg+="; giving space back failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')"; fi
  return "$rc"
}
backup_retention_dry() { # what retention would delete now, changing nothing: one line per snapshot
  local out rc=0 keeps id t n=0
  if ((APPEND_ONLY)); then echo "append-only: this host cannot delete its own backups; retention runs on the repository host"; return 0; fi
  if [[ $TOOL != kopia ]] && ! bk_keep; then echo "retention keeps every snapshot: the repository only grows"; return 0; fi
  out=$(bk forget --dry-run 2>&1) || rc=$?
  ((rc == 0)) || { echo "the dry run of the retention failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')" >&2; return "$rc"; }
  keeps=$(bk_keep_text)
  while IFS=$'\t' read -r id t; do
    [[ -n $id ]] || continue
    echo "would delete snapshot $id of ${t:-an unknown time} (keeps $keeps)"; n=$((n + 1))
  done < <(bk_removed <<<"$out")
  ((n)) || echo "retention would delete nothing now (keeps $keeps)"
  return 0
}
backup_dryrun() { # what the next run would read and what its retention would delete, changing nothing
  bk_paths
  local why out rc=0
  why=$(backup_ready) || { echo "$why" >&2; exit 3; }
  if [[ -n $RETAIN_OF ]]; then echo "the retention of job $RETAIN_OF, in its repository at $REPO"; backup_retention_dry; exit $?; fi
  backup_reach || exit 8
  why=$(backup_connect) || { echo "$why" >&2; exit 3; }
  echo "would back up $SRC with $TOOL into $REPO"
  BK_BW=$(bwlimit)
  out=$(bk backup --dry-run 2>&1) || rc=$?
  case $TOOL in
    restic) echo "would read $(bk_jfield total_files_processed "$out") files ($(bk_jfield total_bytes_processed "$out") bytes) and add about $(bk_jfield data_added "$out") bytes to the repository" ;;
    borg) echo "would read $(grep -c . <<<"$out" || true) files and folders"; head -n 5 <<<"$out" ;;
    kopia) tail -n 10 <<<"$out" ;;
  esac
  case $TOOL:$rc in *:0|restic:3|borg:1) ;; *) echo "the dry run of the backup failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')" >&2; exit "$rc" ;; esac
  backup_retention_dry; exit $?
}
backup_verify() { # the tool's check of the repository, as a verify run
  bk_paths
  local why out rc=0
  why=$(backup_ready) || { report 3 "$why"; exit 3; }
  backup_reach || { report 8 "$BK_WHY"; exit 8; }
  why=$(backup_connect) || { report 3 "$why"; exit 3; }
  out=$(bk check 2>&1) || rc=$?
  local pct=$CHECK_DATA; [[ $TOOL == borg && $CHECK_DATA -gt 0 ]] && pct=100
  if ((rc == 0)); then report 0 "the $TOOL repository at $REPO checks out$( ((CHECK_DATA)) && printf ', with %s%% of its data read' "$pct")"
  else report "$rc" "$TOOL check failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')"; fi
  exit "$rc"
}
backup_test() { # after an apply: the repository opens with the key the deploy brought
  bk_paths
  local why st
  why=$(backup_ready) || { echo "$why" >&2; exit 1; }
  backup_reach || exit 1
  st=$(bk exists) || exit 1
  case $st in
    opens) echo "the $TOOL repository at $REPO opens with $BK_KEY_LABEL" ;;
    absent) echo "no $TOOL repository is at $REPO: apply the plan again" >&2; exit 1 ;;
    *) echo "a repository is at $REPO and $BK_KEY_LABEL does not open it" >&2; exit 1 ;;
  esac
}
backup_init() { # id [--look]: the repository made when none is there, never over one; Kopia's policy set from the job. --look only says
  # absent, opens or closed
  backup_load "$1"
  local why
  why=$(backup_ready) || { echo "$why" >&2; exit 3; }
  backup_reach || exit 8
  if [[ ${2:-} == --look ]]; then bk exists; exit $?; fi
  exec 9>"$LOCKS/storageforge-job-$ID.lock" || die "cannot open the job lock"
  flock -w 600 9 || die "a run of $ID has held its lock for ten minutes: apply again when it is done"
  bk_init || exit $?
  if [[ $TOOL == kopia ]]; then
    local out; out=$(bk policy 2>&1) || { echo "could not set Kopia's policy on $SRC: $(tail -n 3 <<<"$out" | tr '\n' ' ')" >&2; exit 2; }
    echo "Kopia's policy on $SRC keeps $(bk_keep_text)"
  fi
}
backup_forget() { # id [--dry-run]: the job's retention now, or what it would delete
  backup_load "$1"
  local why out rc=0 n
  why=$(backup_ready) || { echo "$why" >&2; exit 3; }
  if [[ ${2:-} == --dry-run ]] && ((APPEND_ONLY)); then backup_retention_dry; exit $?; fi
  ((APPEND_ONLY)) && die "job $ID is append-only: this host cannot delete its own backups; retention runs on the repository host"
  backup_reach || exit 8
  why=$(backup_connect) || { echo "$why" >&2; exit 3; }
  if [[ ${2:-} == --dry-run ]]; then backup_retention_dry; exit $?; fi
  exec 9>"$LOCKS/storageforge-job-$ID.lock" || die "cannot open the job lock"
  flock -w 600 9 || die "a run of $ID is in progress"
  if [[ $TOOL != kopia ]] && ! bk_keep; then echo "retention keeps every snapshot: nothing to delete"; exit 0; fi
  out=$(bk forget 2>&1) || rc=$?
  ((rc == 0)) || { echo "retention failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')" >&2; exit "$rc"; }
  n=$(bk_removed <<<"$out" | grep -c . || true)
  echo "${n:-0} snapshot(s) deleted by retention"
}
backup_open() { # the repository opened for a listing or a restore, or why not on stderr, and the program ends
  bk_paths
  local why
  why=$(backup_ready) || { echo "$why" >&2; exit 3; }
  backup_reach || { [[ -n ${BK_WHY:-} ]] && echo "$BK_WHY" >&2; exit 8; }
  why=$(backup_connect) || { echo "$why" >&2; exit 3; }
}
backup_mine() { # snapshot -> dies unless it has this tool's shape and, for Borg, is an archive of this job's (sf-<id>.<time>)
  bk_snap_ok "$1"
  [[ $TOOL != borg || $1 == "sf-$BK_OF."* ]] || die "$1 is not an archive of job $BK_OF"
}
backup_snapshots() { # the job's own snapshots as the tool prints them in JSON: the controller reads them (backuptools.parse_snapshots)
  backup_open
  bk snapshots
}
backup_ls() { # snapshot rel -> one folder of the snapshot as the tool lists it (backuptools.parse_listing); Borg's cut to the children
  bk_paths; backup_mine "$1"; bk_rel_ok "$2"
  backup_open
  bk ls "$1" "$2"
}
backup_restore() { # id snapshot rel target: rel of the snapshot into target, a new folder beside the original, never over anything.
  # The tool restores into a folder of its own inside target (restic and Borg put the whole path there), then what was asked for takes
  # its own name in target, and target is cleaned as unpack cleans before it opens. A restore that fails leaves nothing behind
  backup_load "$1"
  local snap=$2 rel=${3#/} t=$4 stage got rc=0
  rel=${rel%/}
  backup_mine "$snap"; bk_rel_ok "$rel"; [[ -n $rel ]] || die "pick a file or folder to restore"
  [[ $t == /* && $t != *$'\n'* ]] || die "the restore target is not an absolute path"
  under "$t" "$SRC" || die "$t is outside this job's folder $SRC"
  [[ -e $t || -L $t ]] && die "$t already exists: a restore never goes over anything"
  backup_open
  mkdir -p -- "$(dirname -- "$t")" && mkdir -m 0700 -- "$t" || die "could not make $t"
  stage=$t/.storageforge-restore-$$
  mkdir -m 0700 -- "$stage" || { rmdir -- "$t"; die "could not make $stage"; }
  if [[ $TOOL == kopia ]]; then got=$stage/item; bk restore "$snap" "$rel" "$got" >&2 || rc=$?
  else got=$stage$(bk_inside "$rel"); bk restore "$snap" "$rel" "$stage" >&2 || rc=$?; fi
  if ((rc == 0)) && [[ -e $got || -L $got ]]; then mv -- "$got" "$t/${rel##*/}" || rc=$?
  elif ((rc == 0)); then echo "storageforge-job: $rel is not in snapshot $snap" >&2; rc=4
  else echo "storageforge-job: $TOOL could not restore $rel from snapshot $snap (exit $rc): nothing was kept" >&2; fi
  rm -rf -- "$stage"        # the folders the tool made on the way, or what a restore that failed wrote
  restore_clean "$t"
  chmod 0755 -- "$t"
  if ((rc == 0)); then echo "restored into $t"; else rmdir -- "$t" 2>/dev/null; fi
  return "$rc"
}

backup_restore_latest() { # id target: the newest snapshot of the job's folder, whole, into target, an empty folder of root's that the
  # caller made outside the folder (a restore test's scratch folder, steps_restoretest.py): the folder lands at target<its own path>, as
  # restic and Borg restore it, and target is cleaned as unpack cleans. The first line says which snapshot, and when it was taken
  backup_load "$1"
  local t=$2 out snap when rc=0
  [[ -z ${RETAIN_OF:-} ]] || die "job $ID is the retention of $RETAIN_OF: it has no snapshots of its own"
  [[ $t == /* && $t != *$'\n'* && -d $t && ! -L $t ]] || die "the restore target is not a folder here"
  under "$t" "$SRC" && die "$t is inside this job's folder $SRC"
  [[ -z $(ls -A -- "$t") ]] || die "$t is not empty: a restore never goes over anything"
  backup_open
  out=$(bk snapshots) || { echo "storageforge-job: could not list the snapshots of job $ID" >&2; exit 3; }
  case $TOOL in      # each tool lists the oldest first: the last one is the newest
    restic) snap=$(bk_jlast id "$out"); when=$(bk_jlast time "$out") ;;
    borg) snap=$(bk_jlast name "$out"); when=$(bk_jlast time "$out") ;;
    kopia) snap=$(bk_jlast obj "$out"); when=$(bk_jlast startTime "$out") ;;
  esac
  [[ -n $snap && -n $when ]] || { echo "storageforge-job: no snapshot of job $ID in the repository" >&2; exit 4; }
  backup_mine "$snap"
  [[ $when =~ ^[0-9T:.+Z\ -]{10,40}$ ]] || die "bad snapshot time"
  echo "snapshot $snap of $when"
  case $TOOL in
    restic) bk_restic restore "$snap" "--target=$t" "--include=$SRC" >&2 || rc=$? ;;
    borg) ( cd -- "$t" && bk_borg extract "::$snap" "pp:${SRC#/}" ) >&2 || rc=$? ;;
    kopia) { mkdir -p -- "$t${SRC%/*}" && bk_kopia snapshot restore "$snap" "$t$SRC"; } >&2 || rc=$? ;;
  esac
  restore_clean "$t"
  ((rc == 0)) || { echo "storageforge-job: $TOOL could not restore snapshot $snap (exit $rc)" >&2; exit "$rc"; }
  [[ -d $t$SRC ]] || { echo "storageforge-job: snapshot $snap holds no $SRC" >&2; exit 4; }
  echo "restored $SRC into $t"
}
bk_jlast() { # key text -> the last string value of that key in what the tool printed as JSON
  grep -oE "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" <<<"$2" | tail -n 1 | sed -E 's/^"[^"]*"[[:space:]]*:[[:space:]]*"//; s/"$//'
}
BK_STDIN=0
case ${1:-} in     # --key-stdin: a backup job's key comes on stdin (key mode run, from StorageForge's signed run), wherever it is given
  run|verify|dryrun|init|forget|test|snapshots|ls|restore|bk-backup|bk-backup-ns)
    _args=(); for _a; do if [[ $_a == --key-stdin ]]; then BK_STDIN=1; else _args+=("$_a"); fi; done; set -- ${_args[@]+"${_args[@]}"} ;;
esac
case ${1:-} in
  --serve) idok "${2:-}"; serve "$2" "${3:-}" ;;
  run) run_job "${2:?job id}" "${3:-}" ;;
  verify) verify_job "${2:?job id}" ;;
  dryrun) dryrun_job "${2:?job id}" ;;
  cutover) cutover_job "${2:?job id}" ;;
  test) load "${2:?job id}"
        if [[ $METHOD == backup ]]; then backup_test
        elif ((SRC_LOCAL)); then echo "source is on this host"; else
          resolve_route || { echo "no route to the source answers: ${ROUTES[*]}" >&2; exit 1; }
          hook ping >/dev/null && echo "reached $SRC_HOST with the job key" || { echo "cannot reach storageforge-deploy@$SRC_HOST with the job key" >&2; exit 1; }
        fi
        if [[ -n $COMP_HOST ]]; then
          ssh "${COMP_SSHO[@]}" "storageforge-deploy@$COMP_HOST" ping >/dev/null && echo "reached compression agent $COMP_HOST with its job key" || { echo "cannot reach storageforge-deploy@$COMP_HOST with its job key" >&2; exit 1; }
        fi ;;
  status) status_all "${2:-}" ;;
  snapshots) snapshots "${2:?job id}" ;;
  ls) ls_snap "${2:?job id}" "${3:?snapshot}" "${4:-}" ;;
  pack) pack "${2:?job id}" "${3:?snapshot}" "${4:?path}" ;;
  unpack) unpack "${2:?job id}" "${3:?target}" ;;
  restore) backup_restore "${2:?job id}" "${3:?snapshot}" "${4:-}" "${5:?target}" ;;
  restore-latest) backup_restore_latest "${2:?job id}" "${3:?target}" ;;
  dedupe) dedupe_job "${2:?job id}" ;;
  init) backup_init "${2:?job id}" "${3:-}" ;;
  forget) backup_forget "${2:?job id}" "${3:-}" ;;
  bk-backup) backup_tool_run "${2:?job id}" "${3:-}" ;;
  bk-backup-ns) backup_tool_run_ns "${2:?job id}" "${3:?snapshot}" ;;
  with-lock) shift; with_lock "$@" ;;
  version) echo "storageforge-job 1" ;;
  *) echo "usage: storageforge-job run|verify|cutover|test|status|snapshots|ls|pack|unpack|restore|restore-latest|dedupe|init|forget|with-lock|version ..." >&2; exit 2 ;;
esac
""".replace('@@SPACE_KIT@@', SPACE_KIT).replace('@@SYNC_PY@@', SYNC_PY.strip('\n')).replace('@@RECEIVE_KIT@@', RECEIVE_KIT.rstrip('\n')).replace('@@COMPRESS_KIT@@', COMPRESS_KIT.rstrip('\n')).replace('@@BACKUP_KIT@@', BACKUP_KIT.strip('\n')).replace('@@KEX_FN@@', (SHELL_FN + KEX_FOR).rstrip('\n'))
