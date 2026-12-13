#!/bin/bash
# storageforge-files-helper: what SF Files may do on this host, and nothing else. Written by StorageForge (SF Files, the
# files-access step or `storageforge-files host-script`); whole by itself: bash and coreutils/findutils; saves also need flock and Python 3.
#
# It is the forced command of the sf-files account's certificate line, run as root through one sudoers line. It reads ONE request
# on standard input, never from its command line, so no value it is given is ever parsed by a shell:
#
#   list <base64 path> <cap>             the folder's entries, not recursive, at most cap (and at most 10000)
#   stat <base64 path>                   the path itself, a symlink reported as a link and never followed
#   read <base64 path> <offset> <length> bytes of one regular file
#   write <base64 path> <size> <sha256 | new>   then exactly size bytes: the file replaced (or made, with new), only when its
#                                        content is still the one whose SHA-256 the caller loaded; the old one kept in the trash
#
# and answers "OK <op> [...]" then the data, or "ERR <code>" and one line saying why. Entries are NUL-separated fields, five a record:
# type (find's %y), size, mtime, name, symlink target. Only paths under a root in /etc/storageforge-files/roots (one absolute path a
# line; none: nothing is served), never through a symlink, never /proc, /sys, /dev or /run, never a secret (the deny list below).
# A write is the guarded write path of the design: the same roots, deny list, no-symlink and hard-link rules as a read; the hash taken
# at load checked against the file now; a temporary file in the same folder, fsynced, given the old file's owner and mode, renamed
# over it in one step; the old file copied first to <root>/.storageforge-trash/<date>/<its whole path>. Nothing else writes.
set -u
export LC_ALL=C
umask 077
ROOTS=/etc/storageforge-files/roots
MAX_LIST=10000
MAX_READ=17179869184     # 16 GiB at most a request; /etc/storageforge-files/max-read (a number of bytes) sets this host's own
LIMITS=/etc/storageforge-files/max-read
if [ -f "$LIMITS" ]; then
  own=$(head -c 32 "$LIMITS" | tr -d ' \n')
  if [[ $own =~ ^[0-9]{1,15}$ ]]; then MAX_READ=$own; fi
fi
FREE_RESERVE=67108864   # bytes a save leaves free on a disk, beside what it writes; /etc/storageforge-files/free-reserve sets it
TRASH_DAYS=30           # days the trash keeps a day's old files; /etc/storageforge-files/trash-days sets it
for setting in /etc/storageforge-files/free-reserve:FREE_RESERVE /etc/storageforge-files/trash-days:TRASH_DAYS; do
  f=${setting%%:*}
  if [ -f "$f" ]; then
    own=$(head -c 32 "$f" | tr -d ' \n')
    if [[ $own =~ ^[0-9]{1,16}$ ]]; then printf -v "${setting##*:}" '%s' "$own"; fi
  fi
done
OPEN_WAIT=10      # seconds an open may block (a FIFO swapped in after the regular-file check) before the helper ends itself

die() { printf 'ERR %s\n%s\n' "$1" "$2"; exit 3; }

room_for() {   # room_for FOLDER BYTES: the disk of FOLDER has BYTES free beside the reserve, or the save is refused
  local avail
  avail=$(df -B1 --output=avail -- "$1" 2>/dev/null | tail -n 1 | tr -d ' ')
  [[ $avail =~ ^[0-9]+$ ]] || die io 'how much room the disk has could not be told'
  (( avail >= $2 + FREE_RESERVE )) || die nospace 'the disk is too full for this save'
}

trash_copy() {   # fd 3 (the old file) copied into <root>/.storageforge-trash/<date>/<its path>; prints that path. Run in a subshell.
  # Every folder of the trash is walked one at a time, and each must be a real folder of root's own, 0700, or is made as one: a
  # symlink or a folder of someone else's planted on the way is refused, never followed. The copy is a new file (O_EXCL) made in the
  # last of them, from the fd already open, not from a name.
  local rel here comp base
  # a subshell keeps no EXIT trap of its parent's: a half-made copy is removed by its own
  trap 'if [ -n "${partial:-}" ]; then rm -f -- "$partial"; fi' EXIT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  trap 'exit 130' INT
  cd -P -- "$ROOT" 2>/dev/null && [ "$(pwd -P)" = "$ROOT" ] || die io 'the root cannot be opened'
  rel=".storageforge-trash/$(date +%F)$P"
  here=${ROOT%/}
  IFS=/ read -r -a parts <<< "${rel%/*}"
  for comp in "${parts[@]}"; do
    [ -n "$comp" ] || continue
    if [ -L "$comp" ]; then die denied 'a symlink in the trash'; fi
    if [ ! -e "$comp" ]; then
      mkdir -m 0700 -- "$comp" 2>/dev/null || die io 'no trash folder'
    fi
    # Include every parent entry, even after a previous failed save.
    sync . || die io 'the trash path could not be flushed'
    [ -d "$comp" ] && [ ! -L "$comp" ] && [ -O "$comp" ] && [ "$(stat -c %a -- "$comp")" = 700 ] \
      || die denied 'a trash folder that is not root'"'"'s own, 0700'
    cd -P -- "$comp" 2>/dev/null || die io 'the trash cannot be opened'
    # The name checked above is not authoritative: validate the directory
    # actually entered before pruning, making children or copying any data.
    [ -O . ] && [ "$(stat -c %a .)" = 700 ] || die denied 'the opened trash folder is not private'
    here="$here/$comp"
    [ "$(pwd -P)" = "$here" ] || die symlink 'the trash moved while it was opened'
    if [ "$comp" = .storageforge-trash ]; then     # the trash's own folder: days older than TRASH_DAYS go (rm never follows a link)
      oldest=$(date -d "-$TRASH_DAYS days" +%F)
      for day in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]; do
        if [ -d "$day" ] && [ ! -L "$day" ] && [[ $day < $oldest ]]; then rm -rf -- "$day"; fi
      done
      room_for . "$(stat -L -c %s /proc/self/fd/3)"
    fi
  done
  base=${rel##*/}
  [ ! -e "$base" ] && [ ! -L "$base" ] || base="$base.$(date +%H%M%S).$$"
  partial=$base
  set -o noclobber
  { exec 6> "$base"; } 2>/dev/null || { partial=; die io 'the old file could not be kept'; }
  set +o noclobber
  [ -f /proc/self/fd/6 ] && [ "$(stat -L -c '%h %s' /proc/self/fd/6)" = "1 0" ] || die io 'the trash copy is not the one made'
  cat /proc/self/fd/3 >&6 || die io 'the old file could not be kept'
  touch -r /proc/self/fd/3 /proc/self/fd/6 2>/dev/null || true
  sync /proc/self/fd/6 || die io 'the backup could not be flushed'
  sync . || die io 'the backup could not be flushed'
  partial=
  printf '%s' "$here/$base"
}

unwatch() {   # the open's watchdog stopped, and its sleep with it
  if [ -n "${watchdog:-}" ]; then kill -TERM -- "-$watchdog" 2>/dev/null; wait "$watchdog" 2>/dev/null; watchdog=; fi
}

stage='' tmp=''
# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() {   # the payload is always addressed through the private directory fd
  unwatch
  if [ -n "${tmp:-}" ]; then rm -f -- "$tmp"; fi
  if [ -n "${stage:-}" ] && [ ! -L "$stage" ] && [ "$stage" -ef /proc/self/fd/7 ]; then
    rmdir -- "$stage" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

open3() {   # the regular file P opened as fd 3, and checked once it is open: not moved, not a FIFO, not a hard link of another owner
  # A path checked as a regular file can be swapped for a FIFO before it is opened, and opening a FIFO blocks until a writer comes.
  # A watchdog ends this helper with SIGALRM if the open has not returned in OPEN_WAIT seconds. It is a subshell of its own, its
  # output away from the session's pipe; killed once the open returns, it never signals anything else.
  # The watchdog is a process group of its own (set -m), stopped whole, its sleep with it, so no sleeper outlives this helper; and it
  # is stopped on every way out of the helper (unwatch, in the EXIT trap too), so it never signals an id no longer this helper's.
  set -m
  ( sleep "$OPEN_WAIT"; kill -ALRM $$ ) </dev/null >/dev/null 2>&1 &
  watchdog=$!
  set +m
  exec 3< "$P" || die denied 'the file cannot be opened'
  unwatch
  [ "$(readlink /proc/self/fd/3)" = "$P" ] || die symlink 'the file moved while it was opened'
  [ -f /proc/self/fd/3 ] || die notfile 'not a regular file'
  # a hard link to a file of another owner is how a name under the roots can reach something outside them (with
  # fs.protected_hardlinks on, which the setup requires, only that file's owner or root could have made it)
  read -r links owner <<< "$(stat -L -c '%h %u' /proc/self/fd/3)"
  if [ "${links:-1}" -gt 1 ] && [ "$owner" != "$(stat -c %u -- "$ROOT")" ]; then
    die denied 'a hard link to a file of another owner than its root'
  fi
}

decode() {   # base64 → the path in P; refused when it does not decode, holds a NUL byte or is not a clean absolute path
  local b64=$1 n
  [[ $b64 =~ ^[A-Za-z0-9+/]{1,8192}={0,2}$ ]] || die bad 'the path is not base64'
  n=$(printf '%s' "$b64" | base64 -d 2>/dev/null | wc -c) || die bad 'the path is not base64'
  P=$(printf '%s' "$b64" | base64 -d 2>/dev/null; printf x)
  P=${P%x}
  [ "${#P}" -eq "$n" ] || die bad 'the path holds a NUL byte'
  [ "$n" -le 4096 ] || die bad 'the path is too long'
  case "$P" in /*) ;; *) die bad 'the path is not absolute' ;; esac
  case "$P" in *//*) die bad 'the path is not clean' ;; esac
  case "$P/" in */./*|*/../*) die bad "the path has . or .. in it" ;; esac
  if [ "$P" != / ]; then case "$P" in */) die bad 'the path is not clean' ;; esac; fi
}

denied() {   # never served, whatever the roots say
  case "$1/" in /proc/*|/sys/*|/dev/*|/run/*) return 0 ;; esac
  case "$1" in
    */.sff-write.*) return 0 ;;
    /etc/shadow|/etc/shadow-|/etc/gshadow|/etc/gshadow-|/etc/sudoers|/etc/sudoers.d|/etc/sudoers.d/*) return 0 ;;
    /etc/ssh/ssh_host_*|*/.ssh|*/.ssh/*) return 0 ;;
    /etc/storageforge|/etc/storageforge/*|/etc/storageforge-*|/var/lib/storageforge|/var/lib/storageforge/*|/var/lib/storageforge-*) return 0 ;;
    # secret stores: private keys, keytabs, VPN and Wi-Fi secrets, and the credential files of the usual tools
    /etc/ssl/private|/etc/ssl/private/*|/etc/pki/*/private|/etc/pki/*/private/*|/etc/krb5.keytab|/etc/*.keytab) return 0 ;;
    /etc/wireguard|/etc/wireguard/*|/etc/letsencrypt|/etc/letsencrypt/*|/etc/openvpn|/etc/openvpn/*) return 0 ;;
    /etc/NetworkManager/system-connections|/etc/NetworkManager/system-connections/*|/etc/ipsec.secrets|/etc/ipsec.d/private|/etc/ipsec.d/private/*) return 0 ;;
    /etc/security/opasswd|/etc/master.passwd) return 0 ;;
    */.gnupg|*/.gnupg/*|*/.aws|*/.aws/*|*/.kube|*/.kube/*|*/.docker|*/.docker/*|*/.netrc|*/.pgpass|*/.password-store|*/.password-store/*) return 0 ;;
    */.config/gcloud|*/.config/gcloud/*|*/.azure|*/.azure/*|*/.vault-token) return 0 ;;
  esac
  return 1
}

in_roots() {
  local r
  [ -f "$ROOTS" ] || return 1
  while IFS= read -r r || [ -n "$r" ]; do
    case "$r" in /*) ;; *) continue ;; esac
    [ "$r" = / ] || r=${r%/}
    if [ "$r" = / ] || [ "$1" = "$r" ]; then ROOT=$r; return 0; fi
    case "$1" in "$r"/*) ROOT=$r; return 0 ;; esac
  done < "$ROOTS"
  return 1
}

allowed() {
  in_roots "$1" || die denied 'outside what this host serves'
  if denied "$1"; then die denied 'this path is never served'; fi
}

no_symlinks() {   # the path as given is the path as it resolves: no symlink anywhere on the way
  local real
  real=$(realpath -e -- "$1" 2>/dev/null) || die notfound 'no such path'
  [ "$real" = "$1" ] || die symlink 'the path goes through a symlink'
}

record() {   # find's fields for what it is given, NUL-separated
  find -P "$@" -printf '%y\0%s\0%T@\0%f\0%l\0'
}

IFS= read -r -n 9000 line || die bad 'no request'
read -r op a b c extra <<< "$line"
[ -z "${extra:-}" ] || die bad 'too many fields'

case "$op" in
  list)
    [ -z "${c:-}" ] || die bad 'list takes a path and a cap'
    decode "$a"
    [[ ${b:-} =~ ^[0-9]{1,6}$ ]] || die bad 'cap is a number'
    cap=$b; [ "$cap" -le "$MAX_LIST" ] || cap=$MAX_LIST; [ "$cap" -ge 1 ] || cap=1
    allowed "$P"
    no_symlinks "$P"
    [ -d "$P" ] || die notdir 'not a folder'
    cd -P -- "$P" 2>/dev/null || die denied 'the folder cannot be opened'
    [ "$(pwd -P)" = "$P" ] || die symlink 'the folder moved while it was opened'
    printf 'OK list\n'
    # one record past the cap says the folder holds more
    record . -mindepth 1 -maxdepth 1 2>/dev/null | head -z -n $(( (cap + 1) * 5 ))
    exit 0
    ;;
  stat)
    [ -z "${b:-}" ] || die bad 'stat takes a path'
    decode "$a"
    allowed "$P"
    if [ "$P" != / ]; then
      parent=${P%/*}; [ -n "$parent" ] || parent=/
      no_symlinks "$parent"
    fi
    [ -e "$P" ] || [ -L "$P" ] || die notfound 'no such path'
    printf 'OK stat\n'
    record "$P" -maxdepth 0 2>/dev/null
    exit 0
    ;;
  read)
    decode "$a"
    [[ ${b:-} =~ ^[0-9]{1,15}$ && ${c:-} =~ ^[0-9]{1,15}$ ]] || die bad 'offset and length are numbers'
    off=$b len=$c
    [ "$len" -le "$MAX_READ" ] || len=$MAX_READ
    allowed "$P"
    no_symlinks "$P"
    [ -f "$P" ] || die notfile 'not a regular file'
    open3
    size=$(stat -L -c %s /proc/self/fd/3) || die io 'the file cannot be read'
    printf 'OK read %s\n' "$size"
    [ "$len" -gt 0 ] || exit 0
    dd bs=65536 iflag=skip_bytes,count_bytes skip="$off" count="$len" status=none <&3
    exit 0
    ;;
  write)
    decode "$a"
    [[ ${b:-} =~ ^[0-9]{1,15}$ ]] || die bad 'size is a number'
    [[ ${c:-} =~ ^([0-9a-f]{64}|new)$ ]] || die bad 'the hash at load is 64 hex digits, or new'
    size=$b want=$c
    [ "$size" -le "$MAX_READ" ] || die toolarge "a write is at most $MAX_READ bytes here"
    [ "$P" != / ] || die notfile 'not a regular file'
    allowed "$P"
    case "$P/" in */.storageforge-trash/*) die denied 'the trash is kept by this helper alone' ;; esac
    dir=${P%/*}; [ -n "$dir" ] || dir=/
    name=${P##*/}
    no_symlinks "$dir"
    [ -d "$dir" ] || die notdir 'its folder is not there'
    # From here on the folder is the one we stand in, whatever happens to its path, and names are relative to it: a folder swapped
    # for a symlink after the check above cannot send a write elsewhere.
    cd -P -- "$dir" 2>/dev/null || die notdir 'its folder cannot be opened'
    [ "$(pwd -P)" = "$dir" ] || die symlink 'the folder moved while it was opened'
    read -r downer dmode <<< "$(stat -c '%u %a' .)"
    if [ "$downer" = 0 ] && (( 8#$dmode & 8#022 )) && ! (( 8#$dmode & 8#1000 )); then
      die denied 'a root-owned folder others can write in, and not sticky: they could swap names while it is saved'
    fi
    # one save at a time in this folder, from the hash check to the rename (other savers of SF Files wait; a person on the host
    # does not, which the hash check at load is for)
    exec 5<. || die io 'the folder cannot be opened'
    flock -w 30 -x 5 || die busy 'another save in this folder is still running'
    [ ! -L "./$name" ] || die symlink 'the path is a symlink'
    if [ -e "./$name" ]; then
      [ -f "./$name" ] || die notfile 'not a regular file'
      [ "$want" != new ] || die conflict 'a file of that name is there already'
      open3
      # a setuid or setgid program is never rewritten from a web page: its mode would hand the new content root's or a group's rights
      (( 8#$(stat -L -c %a /proc/self/fd/3) & 8#6000 )) && die denied 'a setuid or setgid file is not changed from here'
      have=$(sha256sum <&3 | cut -d' ' -f1) || die io 'the file cannot be read'
      [ "$have" = "$want" ] || die conflict 'the file changed since it was loaded'
    else
      [ "$want" = new ] || die conflict 'the file is gone since it was loaded'
    fi
    # Pin a private directory on the destination filesystem. Even if its parent is
    # writable, renaming that directory cannot substitute the source of renameat.
    # Defer termination until cleanup has the directory descriptor.
    pending=0
    trap 'pending=129' HUP
    trap 'pending=130' INT
    trap 'pending=143' TERM
    stage=$(mktemp -d -- .sff-write.XXXXXXXXXXXX) || die io 'no private staging directory'
    exec 7< "$stage/." || die io 'cannot open staging directory'
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    (( pending == 0 )) || exit "$pending"
    [[ $(stat -L -c '%u %a %d' /proc/self/fd/7) =~ ^${EUID}[[:space:]]2?700[[:space:]]$(stat -c %d .)$ ]] \
      && [ ! -L "$stage" ] && [ "$stage" -ef /proc/self/fd/7 ] || die denied 'unsafe staging directory'
    tmp=/proc/self/fd/7/payload
    set -o noclobber
    { exec 4> "$tmp"; } 2>/dev/null || { tmp=; die io 'no temporary file in that folder'; }
    set +o noclobber
    [ -f /proc/self/fd/4 ] && [ "$(readlink /proc/self/fd/4)" = "${dir%/}/$stage/payload" ] \
      && [ "$(stat -L -c '%u %h %s' /proc/self/fd/4)" = "$(id -u) 1 0" ] || die io 'the temporary file is not the one made'
    room_for . "$size"
    head -c "$size" >&4 || die io 'the content could not be written'
    [ "$(stat -L -c %s /proc/self/fd/4)" = "$size" ] || die short 'the content ended before its size'
    new=$(sha256sum < /proc/self/fd/4 | cut -d' ' -f1)
    backup=-
    if [ -n "${have:-}" ]; then
      # Never ask cp to clone all attributes: an inspection followed by a
      # second, unrestricted read could still transfer new privileges. Only
      # apply the inspected values, and require a complete round trip.
      python3 -IS - <<'PYMETA' || die denied 'unsafe or unverifiable file permissions, ACLs, labels or attributes'
import errno, os, stat, sys

acl = 'system.posix_acl_access'

def metadata(fd):
    st = os.fstat(fd)
    if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
        sys.exit(1)
    names = os.listxattr(fd)
    if any(not (n.startswith('user.') or n in (acl, 'security.selinux')) for n in names):
        sys.exit(1)
    # Require a definite negative, not an empty list or an unsupported API.
    try:
        os.getxattr(fd, 'security.capability')
    except OSError as exc:
        if exc.errno != errno.ENODATA:
            raise
    else:
        sys.exit(1)
    return st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), {n: os.getxattr(fd, n) for n in names}

source = metadata(3)
uid, gid, mode, attrs = source
inherited = metadata(4)[3]
os.fchown(4, uid, gid)
if acl in inherited and acl not in attrs:
    os.removexattr(4, acl)
os.fchmod(4, mode)
for key, value in attrs.items():
    if key != 'security.selinux' or inherited.get(key) != value:
        os.setxattr(4, key, value)
if metadata(4) != source or metadata(3) != source:
    sys.exit(1)
PYMETA
      backup=$(trash_copy) || { printf '%s\n' "$backup"; exit 3; }
    else
      chown --reference=. /proc/self/fd/4 || die io 'owner could not be set'
      chmod 0644 /proc/self/fd/4 || die io 'owner and mode could not be set'
    fi
    sync /proc/self/fd/4 || die io 'the content could not be flushed'
    # No cross-device copy fallback. For creation, linkat refuses an occupied name
    # atomically; cleanup drops the private link. Check the result without following links.
    python3 -IS - "$dir" "$stage" "$name" "$want" <<'PYCOMMIT' || die io 'the file moved or could not be committed'
import os, sys
folder, stage, name, want = sys.argv[1:]

def same(directory, entry, fd):
    return os.path.samestat(os.stat(entry, dir_fd=directory, follow_symlinks=False), os.fstat(fd))

if os.getcwd() != folder or not same(5, stage, 7) or not same(7, 'payload', 4):
    sys.exit(1)
if want == 'new':
    os.link('payload', name, src_dir_fd=7, dst_dir_fd=5, follow_symlinks=False)
else:
    if not same(5, name, 3):
        sys.exit(1)
    os.replace('payload', name, src_dir_fd=7, dst_dir_fd=5)
if not same(5, name, 4):
    sys.exit(1)
PYCOMMIT
    sync . 2>/dev/null || true
    printf 'OK write %s %s %s\n' "$size" "$new" "$(printf '%s' "$backup" | base64 -w0)"
    exit 0
    ;;
  *)
    die bad 'list, stat, read or write'
    ;;
esac
