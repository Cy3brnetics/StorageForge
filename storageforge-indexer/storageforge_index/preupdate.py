"""Pre-update snapshots (issue #22): a snapshot of a host's whole root filesystem right before its packages change, on any root
filesystem, with the steps to roll back to it.

    scan ──► detect(): which backend the root filesystem calls for
               zfs      zfs snapshot of the root dataset                          atomic
               snapper  a snapper pre/post pair, for btrfs with a root config     atomic
               btrfs    a read-only btrfs snapshot in /.sf-preupdate              atomic
               lvm      an LVM snapshot of the root LV (thin, or classic)         atomic
               rsync    a file-level copy with hard links to the copy before      NOT atomic: files can change while it is copied
    policy ──► a deploy of kind 'preupdate' (dry run, then apply, as every deploy) writes sf-preupdate, its config and the hooks:
               APT DPkg::Pre-Invoke and Post-Invoke (which the Proxmox web UI's upgrade runs too), pacman Pre/PostTransaction hooks, a
               sudoers line so storageforge-update apply can take one as the installation's account, and the System updates deploy
               (updates.py) calls it on every package manager, dnf and zypper included
    host  ──► sf-preupdate pre TRIGGER: size guard, snapshot, record, retention. Records go to /var/lib/storageforge/preupdate/records.jsonl
    scan  ──► ingest(): the records become preupdate_snapshots rows; problems() raises an alert when the newest one failed or was skipped

Nothing here ever rolls a host back. A rollback is shown as steps (restore_steps), per backend and with the boot side, for a person to
run. `sf-preupdate verify` proves a snapshot can be read back as a root (it mounts it read-only and checks it), which is what the
Health line calls verified; a person who did a real rollback drill marks it tested. Automatic rollback with boot counting is designed
in docs/preupdate-snapshots.md and not built yet.

Without block on, the tool never stops an update: a snapshot it could not take is recorded as skipped or failed, an alert follows, and
the update goes on. With block on, the hook fails and the package manager stops before changing anything.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
import time

from . import deploy, preflight
from .db import Conn, loads
from .remote import OTHER_HOOKS_SH, REFUSE_APPLIANCE
from .scriptkit import HELPERS, host_name
from .snapjobs import HARD_LINKS

KIND = 'preupdate'
BACKENDS = ('zfs', 'snapper', 'btrfs', 'lvm', 'rsync')
ATOMIC = {'zfs': True, 'snapper': True, 'btrfs': True, 'lvm': True, 'rsync': False}
HOOKS = ('apt', 'pacman', 'updater')           # updater: storageforge-update apply, through a sudoers line
TRIGGERS = ('apt', 'pacman', 'storageforge', 'updates', 'manual')
TOOL_PATH = '/usr/local/sbin/sf-preupdate'
CONF_PATH = '/etc/storageforge/preupdate.conf'
STATE = '/var/lib/storageforge/preupdate'
APT_HOOK = '/etc/apt/apt.conf.d/80storageforge-preupdate'
PACMAN_PRE = '/etc/pacman.d/hooks/00-storageforge-preupdate.hook'
PACMAN_POST = '/etc/pacman.d/hooks/99-storageforge-preupdate-post.hook'
SUDOERS = '/etc/sudoers.d/storageforge-preupdate'
MANAGED = '/var/lib/storageforge/managed/preupdate.sha256'
TIMEOUT = 6 * 3600           # a first file-level copy of a large root takes a while
RSYNC_FS = (HARD_LINKS - {'btrfs', 'zfs', 'nfs', 'nfs4'}) | {'ext4'}
NOT_FOR_COPY = ('vfat', 'msdos', 'exfat', 'fuse.exfat', 'cifs', 'smb3', 'fuseblk', 'ntfs', 'ntfs3')
# what a file-level copy always leaves out: other filesystems' mountpoints, what is made at boot, caches, and guest and container storage,
# which a rollback of the system must never take back in time
COPY_SKIP_DIRS = ('/proc', '/sys', '/dev', '/run', '/tmp', '/var/tmp', '/mnt', '/media', '/var/lib/vz/images', '/var/lib/vz/dump',
                  '/var/lib/vz/template', '/var/lib/libvirt/images', '/var/lib/docker', '/var/lib/containers/storage',
                  '/var/lib/lxc', '/var/cache/apt/archives', '/var/cache/pacman/pkg')
COPY_SKIP_FILES = ('/swapfile', '/swap.img', '/lost+found')
DEFAULTS = {'enabled': True, 'backend': 'auto', 'keep_last': 3, 'max_age_days': 30, 'min_free_pct': 15, 'copy_dest': '',
            'excludes': [], 'quiesce': [], 'block': False, 'hooks': list(HOOKS), 'sudo_user': '', 'deadline_min': 30, 'replace_hooks': False}
# a pre-update snapshot hook not made by StorageForge (a hand-made one, snap-pac, timeshift-autosnap): renamed to NAME.disabled, which
# apt and pacman skip, or for one a package owns, masked by a link to /dev/null of the same name in /etc/pacman.d/hooks
DISABLED = '.disabled'
REPLACED = '/var/lib/storageforge/preupdate/replaced'
_PATH = re.compile(r'/[A-Za-z0-9._/@+-]{0,250}')
_UNIT = re.compile(r'[A-Za-z0-9@._:-]{1,100}\.service')
_USER = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
_DATASET = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,250}')
_LVNAME = re.compile(r'[A-Za-z0-9+_.][A-Za-z0-9+_.-]{0,126}')
_SNAPPER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}')
_SNAP_ID = re.compile(r'sf-preupdate-\d{8}-\d{6}')
_RELEASE = re.compile(r'v?[0-9A-Za-z][0-9A-Za-z._-]{0,40}')


# ── which backend the root filesystem calls for ─────────────────────
def _bytes(v) -> int | None:
    """A size as lvs and vgs print it with --units b --nosuffix: 21474836480, or 21474836480.00 in some versions and locales. None
    when it is not a size: an unreadable size is never taken as 0."""
    m = re.fullmatch(r'\s*(\d+)(?:[.,]\d*)?B?\s*', str(v if v is not None else ''))
    return int(m.group(1)) if m else None


def _lv_of(source: str, lvs_text: str) -> dict | None:
    """The LV a root mount source names (/dev/mapper/vg-lv or /dev/vg/lv), with its segment type from the scan's lvs report."""
    vg = lv = None
    if source.startswith('/dev/mapper/'):
        parts = re.split(r'(?<!-)-(?!-)', source[len('/dev/mapper/'):], maxsplit=1)    # dm doubles a dash inside a name
        if len(parts) == 2:
            vg, lv = (p.replace('--', '-') for p in parts)
    elif re.fullmatch(r'/dev/[^/]+/[^/]+', source) and not source.startswith(('/dev/md', '/dev/disk/', '/dev/block/')):
        vg, lv = source.split('/')[2:4]
    if not vg:
        return None
    try:
        report = json.loads(lvs_text or '{}').get('report') or []
    except ValueError:
        report = []
    for r in report:
        for row in r.get('lv') or []:
            if row.get('vg_name') == vg and row.get('lv_name') == lv:
                return {'vg': vg, 'lv': lv, 'segtype': row.get('segtype') or '', 'size': _bytes(row.get('lv_size'))}
    return {'vg': vg, 'lv': lv, 'segtype': '', 'size': None}


def _subvol(source: str, options: str) -> str | None:
    m = re.search(r'\[(/[^\]]*)\]$', source or '')
    if m:
        return m.group(1)
    m = re.search(r'(?:^|,)subvol=([^,]+)', options or '')
    return m.group(1) if m else None


def detect(inv: dict) -> dict:
    """What takes the snapshot on this host, from its last scan: {backend, atomic, fstype, source, ..., notes}. backend None: no
    backend fits, and why says so."""
    root = next((m for m in inv.get('mounts') or [] if m.get('target') == '/'), None)
    words = dict(line.split(None, 1) for line in (inv.get('packages') or '').splitlines() if ' ' in line)
    platform = words.get('platform') or ''
    base = {'backend': None, 'atomic': False, 'fstype': (root or {}).get('fstype') or '', 'source': (root or {}).get('source') or '',
            'pm': words.get('pm'), 'platform': platform, 'boot_separate': any(m.get('target') == '/boot' for m in inv.get('mounts') or []),
            'esp': next((m['target'] for m in inv.get('mounts') or [] if m.get('target') in ('/boot/efi', '/efi', '/boot') and m.get('fstype') == 'vfat'), None),
            'notes': []}
    if platform.startswith(('truenas', 'xcp-ng', 'xenserver')):
        return {**base, 'why': f'{platform.split()[0]} manages its own system image and its own boot environments: use its tools'}
    mode = (inv.get('pkglist') or {}).get('mode') or 'normal'
    if mode in ('image', 'transactional', 'readonly'):
        return {**base, 'why': f'this system changes by image ({mode}): it already keeps the previous one to boot back into'}
    if not root:
        return {**base, 'why': 'the last scan found no root filesystem: scan the host again'}
    container = (words.get('container') or '').split()
    if container:              # systemd-detect-virt -c (remote.py): an LXC on LVM-thin or a directory is refused as one on ZFS is
        return {**base, 'why': f'this is a container ({container[0][:20]}): its root is its host\'s storage, snapshot it from its host instead'}
    fs, src = base['fstype'].lower(), base['source']
    if fs == 'zfs':
        if re.search(r'/subvol-\d+-disk-\d+$', src):
            return {**base, 'why': f'the root is {src}, a container\'s volume: snapshot it from its Proxmox host instead'}
        return {**base, 'backend': 'zfs', 'atomic': True, 'dataset': src, 'pool': src.split('/')[0]}
    if fs == 'btrfs':
        snaps = inv.get('snapshots') or {}
        conf = next((c for c, p in (snaps.get('snapper_paths') or {}).items() if p == '/'), None)
        sub = _subvol(src, (root or {}).get('options') or '')
        out = {**base, 'atomic': True, 'subvol': sub, 'device': re.sub(r'\[.*\]$', '', src)}
        if conf:
            return {**out, 'backend': 'snapper', 'snapper_config': conf}
        return {**out, 'backend': 'btrfs', 'notes': ['no snapper config for / was found, so plain read-only btrfs snapshots are used']}
    lv = _lv_of(src, inv.get('lvs') or '') if src.startswith('/dev/') else None
    if lv and fs in RSYNC_FS | {'xfs'}:
        thin = lv['segtype'] == 'thin'
        notes = [] if thin else ['the root LV is not thin: each snapshot takes a set share of the volume group\'s free space, and becomes '
                                 'useless if that fills up before it is removed. Writes are slower while one exists']
        return {**base, 'backend': 'lvm', 'atomic': True, 'vg': lv['vg'], 'lv': lv['lv'], 'thin': thin, 'lv_size': lv['size'], 'notes': notes}
    if fs in RSYNC_FS:
        return {**base, 'backend': 'rsync', 'atomic': False,
                'notes': ['a file-level copy is not atomic: a file that changes while it is copied can be caught half way. Services can be '
                          'stopped for the copy (quiesce), and the copy is taken before the package manager changes anything']}
    return {**base, 'why': f'no snapshot backend for a {fs or "unknown"} root'}


# ── policies ────────────────────────────────────────────────────────
def _policy_row(conn: Conn, host: str) -> dict | None:
    rows = conn.all("""SELECT enabled, backend, keep_last, max_age_days, min_free_pct, copy_dest, excludes_json, quiesce_json, block, hooks_json,
                              sudo_user, deadline_min, replace_hooks, updated_at, updated_by FROM preupdate_policies WHERE host = :h""", {'h': host})
    if not rows:
        return None
    e, b, k, a, f, d, ex, q, bl, hk, su, dl, rh, at, by = rows[0]
    return {'enabled': bool(e), 'backend': b, 'keep_last': k, 'max_age_days': a, 'min_free_pct': f, 'copy_dest': d, 'excludes': loads(ex) or [],
            'quiesce': loads(q) or [], 'block': bool(bl), 'hooks': loads(hk) or [], 'sudo_user': su, 'deadline_min': dl, 'replace_hooks': bool(rh),
            'updated_at': at, 'updated_by': by}


def policy(conn: Conn, host: str) -> dict:
    """The host's policy, or the defaults when none was saved (saved: False)."""
    row = _policy_row(conn, host)
    return {**row, 'saved': True} if row else {**DEFAULTS, 'saved': False, 'updated_at': None, 'updated_by': None}


def _int(body: dict, key: str, low: int, high: int) -> int:
    try:
        v = int(body.get(key, DEFAULTS[key]))
    except (TypeError, ValueError):
        raise ValueError(f'{key} must be a whole number') from None
    if not low <= v <= high:
        raise ValueError(f'{key} must be from {low} to {high}')
    return v


def _path(value, what: str) -> str:
    p = str(value or '').strip().rstrip('/')
    if not _PATH.fullmatch(p) or '/../' in p + '/' or '/./' in p + '/' or p in ('', '/'):
        raise ValueError(f'{what} must be an absolute path of letters, digits and ._-@+ only, not /: {p[:80]!r}')
    return p


def clean_policy(body: dict) -> dict:
    """A policy from a request, checked: every value goes into a root-owned config file and a sudoers line."""
    backend = str(body.get('backend') or 'auto')
    if backend not in ('auto',) + BACKENDS:
        raise ValueError(f'backend is auto or one of {", ".join(BACKENDS)}')
    hooks = body.get('hooks', DEFAULTS['hooks'])
    if not isinstance(hooks, list) or any(h not in HOOKS for h in hooks):
        raise ValueError(f'hooks is a list of {", ".join(HOOKS)}')
    excludes, quiesce = body.get('excludes') or [], body.get('quiesce') or []
    if not isinstance(excludes, list) or len(excludes) > 50 or not isinstance(quiesce, list) or len(quiesce) > 20:
        raise ValueError('excludes is a list of up to 50 paths, quiesce of up to 20 service units')
    bad = [u for u in quiesce if not _UNIT.fullmatch(str(u))]
    if bad:
        raise ValueError(f'quiesce takes service units such as postgresql.service, not {str(bad[0])[:60]!r}')
    user = str(body.get('sudo_user') or '').strip()
    if user and (not _USER.fullmatch(user) or user == 'root'):
        raise ValueError('sudo_user is the account storageforge-update runs as (a plain user name, not root), or empty')
    dest = str(body.get('copy_dest') or '').strip()
    dest = _path(dest, 'copy_dest') if dest else ''
    if dest and any(dest == d or dest.startswith(d + '/') for d in ('/proc', '/sys', '/dev', '/run', '/tmp', '/etc', '/usr', '/boot')):
        raise ValueError(f'{dest} is not a place for a copy of the system')
    return {'enabled': bool(body.get('enabled', True)), 'backend': backend,
            'keep_last': _int(body, 'keep_last', 1, 50), 'max_age_days': _int(body, 'max_age_days', 1, 3650),
            'min_free_pct': _int(body, 'min_free_pct', 0, 90), 'copy_dest': dest,
            'excludes': sorted({_path(e, 'an exclude') for e in excludes}), 'quiesce': list(dict.fromkeys(str(u) for u in quiesce)),
            'block': bool(body.get('block')), 'hooks': [h for h in HOOKS if h in hooks], 'sudo_user': user,
            'deadline_min': _int(body, 'deadline_min', 1, 600), 'replace_hooks': bool(body.get('replace_hooks'))}


def save_policy(conn: Conn, host: str, body: dict, actor: str) -> dict:
    p = clean_policy(body)
    now = int(time.time())
    vals = {'h': host, 'e': int(p['enabled']), 'b': p['backend'], 'k': p['keep_last'], 'a': p['max_age_days'], 'f': p['min_free_pct'],
            'd': p['copy_dest'], 'ex': json.dumps(p['excludes']), 'q': json.dumps(p['quiesce']), 'bl': int(p['block']),
            'hk': json.dumps(p['hooks']), 'su': p['sudo_user'], 'dl': p['deadline_min'], 'rh': int(p['replace_hooks']), 't': now, 'by': actor}
    with conn.tx():
        conn.execute('DELETE FROM preupdate_policies WHERE host = :h', {'h': host})
        conn.execute("""INSERT INTO preupdate_policies (host, enabled, backend, keep_last, max_age_days, min_free_pct, copy_dest, excludes_json,
                                                       quiesce_json, block, hooks_json, sudo_user, deadline_min, replace_hooks, updated_at, updated_by)
                        VALUES (:h, :e, :b, :k, :a, :f, :d, :ex, :q, :bl, :hk, :su, :dl, :rh, :t, :by)""", vals)
    return policy(conn, host)


def _inventory(conn: Conn, host: str) -> dict:
    return loads(conn.scalar('SELECT inventory_json FROM hosts WHERE hostname = :h', {'h': host})) or {}


def plan(conn: Conn, host: str) -> dict:
    """What a deploy would set up on this host: the detection, the policy and the backend they make, and what stops it."""
    det = detect(_inventory(conn, host))
    pol = policy(conn, host)
    backend = det['backend'] if pol['backend'] == 'auto' else pol['backend']
    problems = []
    if not det['backend']:
        problems.append(det.get('why') or 'no backend fits this host')
    elif pol['backend'] != 'auto' and pol['backend'] != det['backend'] and not (pol['backend'] == 'rsync' and det['fstype'] in RSYNC_FS | {'btrfs', 'xfs'}):
        problems.append(f'the policy asks for {pol["backend"]}, but the root filesystem ({det["fstype"]} on {det["source"]}) calls for {det["backend"]}')
    if backend == 'rsync' and not pol['copy_dest']:
        problems.append('a file-level copy needs a folder to go to (copy_dest), best on another disk than the root')
    hooks = [h for h in pol['hooks'] if h == 'updater' or (h == 'apt' and det.get('pm') == 'apt-get') or (h == 'pacman' and det.get('pm') == 'pacman')]
    others, warnings = other_hooks(conn, host), []
    for path in others:
        warnings.append(f'{path} on this host also takes a snapshot before updates, and was not made by StorageForge: both would run, each '
                        + ('taking its own snapshot. The next deploy disables it (renamed to ' + path + DISABLED + ' unless that exists already, or masked when a package owns it), '
                           'and Remove puts it back' if pol['replace_hooks'] else
                           'taking its own snapshot. Turn on "Replace the other pre-update hooks" in the policy to have the deploy disable it'))
    return {'host': host, 'detected': det, 'policy': pol, 'backend': backend if det['backend'] else None,
            'atomic': ATOMIC.get(backend or '', False), 'hooks': hooks, 'problems': problems, 'others': others, 'warnings': warnings}


def other_hooks(conn: Conn, host: str) -> list[str]:
    """Pre-update snapshot hooks on the host that StorageForge did not write, as the last scan found them (OTHER_HOOKS_SH)."""
    from .alerts import get_setting
    return [p for p in get_setting(conn, f'preupdate.others.{host.lower()}') or [] if isinstance(p, str) and _PATH.fullmatch(p)]


def digest(conn: Conn, host: str) -> str:
    """What a dry run of this host's deploy described: an apply of anything else is refused as stale."""
    p = plan(conn, host)
    keep = {k: v for k, v in p['policy'].items() if k not in ('updated_at', 'updated_by', 'saved')}
    det = {k: v for k, v in p['detected'].items() if k != 'notes'}
    return hashlib.sha256(json.dumps([keep, det, p['backend'], p['hooks'], sorted(p['others']), hashlib.sha256(TOOL.encode()).hexdigest()],
                                     sort_keys=True).encode()).hexdigest()


# ── what goes on the host ───────────────────────────────────────────
TOOL = r"""#!/bin/bash
# Written by StorageForge (preupdate.py): a snapshot of this host's root filesystem right before its packages change.
#   sf-preupdate pre TRIGGER [--release R] [--require] [--deadline S]   before an update; pacman's hook gives the package names on stdin
#   sf-preupdate post TRIGGER                            after it: snapper's post snapshot, and the time the update ended
#   sf-preupdate verify [ID]                             check that the newest good snapshot (or ID) can be read back as a root
#   sf-preupdate prune                                   apply the retention now
#   sf-preupdate status                                  the configuration and the snapshots kept
# Without SF_BLOCK=1 (or --require) it never stops an update: a snapshot it cannot take is recorded as skipped or failed, and the update
# goes on. It only ever removes snapshots it made itself, each listed in its state folder. It never rolls anything back.
# Every run has a deadline (SF_DEADLINE seconds, from the policy): the package manager waits on this hook, so a lock, a snapshot, a copy
# or a service that hangs is stopped when it runs out, what it left is removed, stopped services are started again, and the run ends as
# any failed snapshot does.
set -uo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 022
CONF=@CONF@
STATE=@STATE@
ROOT=                    # the root filesystem as a path prefix: empty for /. Only the tests move it
RUNDIR=/run/sf-preupdate
REC=$STATE/records.jsonl
SNAPS=$STATE/snaps
SF_ENABLED=1 SF_BACKEND= SF_ROOT_FSTYPE= SF_ZFS_DATASET= SF_SNAPPER_CONFIG= SF_LVM_VG= SF_LVM_LV= SF_LVM_THIN=1 SF_LVM_COW_PCT=20
SF_COPY_DEST= SF_KEEP=3 SF_MAX_AGE_DAYS=30 SF_MIN_FREE_PCT=15 SF_BLOCK=0 SF_DEDUPE_MIN=10 SF_DEADLINE=1800
SF_EXCLUDES=() SF_QUIESCE=() SF_SKIP_DIRS=() SF_SKIP_FILES=()
say() { printf 'sf-preupdate: %s\n' "$*" >&2; }
[[ -r $CONF ]] || { say "no $CONF: nothing to do"; exit 0; }
# the config is read as root: only a file root owns and nobody else can write
if [[ $(stat -c %u -- "$CONF") != 0 ]] || (( (8#$(stat -c %a -- "$CONF")) & 8#022 )); then say "$CONF is not root's alone: not reading it"; exit 0; fi
. "$CONF"
[[ $SF_DEADLINE =~ ^[0-9]+$ ]] && ((SF_DEADLINE > 0)) || SF_DEADLINE=1800
install -d -m 0755 "$STATE" "$SNAPS" "$RUNDIR" 2>/dev/null
DEADLINE=$(($(date +%s) + SF_DEADLINE))

# ── the deadline ──
left() { local n=$((DEADLINE - $(date +%s))); ((n > 0)) || n=0; printf '%s' "$n"; }
late() { (($(left) == 0)); }
t() { # a command given what is left of the deadline: one that hangs is killed (exit 124) instead of holding the package manager
  local n; n=$(left); ((n > 0)) || return 124
  timeout -k 10 "$n" "$@"
}

js() { # a JSON string, with control characters left out
  local s=${1//\\/\\\\}; s=${s//\"/\\\"}
  printf '"%s"' "$(printf '%s' "$s" | tr '\t\n\r' '   ' | tr -d '\000-\037\177' | cut -c1-600)"
}
jarr() { local out= x; for x in "$@"; do out+="${out:+,}$(js "$x")"; done; printf '[%s]' "$out"; }
record() { # id status reason [more JSON fields, each starting with a comma]
  printf '{"v":1,"id":%s,"at":%d,"backend":%s,"status":%s,"reason":%s%s}\n' "$(js "$1")" "$(date +%s)" "$(js "$SF_BACKEND")" "$(js "$2")" "$(js "${3:-}")" "${4:-}" >>"$REC"
  chmod 0644 "$REC" 2>/dev/null
  if (($(wc -l <"$REC") > 2000)); then tail -n 1500 "$REC" >"$REC.tmp" && mv -f "$REC.tmp" "$REC"; fi
}
num() { [[ $1 =~ ^[0-9]+$ ]] && printf '%s' "$1" || printf 0; }
bytes() { # a size as lvs and vgs print it (21474836480, or 21474836480.00): its whole bytes, or nothing when it is not a size
  [[ ${1:-} =~ ^[[:space:]]*([0-9]+)([.,][0-9]*)?B?[[:space:]]*$ ]] && printf '%s' "${BASH_REMATCH[1]}"
}

# ── the update this run belongs to ──
APT_PID= APT_CMD=
apt_run() { # the apt, aptitude or unattended-upgrade run this hook is part of: its pid and command line
  local p=$PPID comm i=0
  while ((p > 1 && i < 10)); do
    comm=$(cat "/proc/$p/comm" 2>/dev/null) || break
    case $comm in apt|apt-get|aptitude|unattended-upgr|synaptic|packagekitd|apt-esm-hook|pveupgrade)
      APT_PID=$p APT_CMD=$(tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null | cut -c1-300); return 0 ;;
    esac
    p=$(sed 's/.*) //' "/proc/$p/stat" 2>/dev/null | awk '{print $2}'); [[ $p =~ ^[0-9]+$ ]] || break
    i=$((i + 1))
  done
  APT_PID=$PPID
}
apt_packages() { # what this apt run changes, as near as can be told without the lock it holds
  local w seen=0
  case " $APT_CMD " in
    *" install "*|*" remove "*|*" purge "*|*" reinstall "*)
      for w in $APT_CMD; do
        case $w in install|remove|purge|reinstall) seen=1 ;; -*) ;; *) ((seen)) && printf '%s\n' "$w" ;; esac
      done ;;
    *) t apt list --upgradable 2>/dev/null | sed -n 's|^\([^/ ]*\)/.*|\1|p' ;;
  esac | head -n 500
}

# ── the root, and room for a snapshot ──
WHY=
check_root() {
  local fs src want got
  fs=$(findmnt -no FSTYPE / 2>/dev/null) src=$(findmnt -no SOURCE / 2>/dev/null)
  if [[ $fs != "$SF_ROOT_FSTYPE" ]]; then WHY="the root filesystem is ${fs:-unknown} now, not $SF_ROOT_FSTYPE as when this was set up: deploy the pre-update snapshots again"; return 1; fi
  case $SF_BACKEND in
    zfs) [[ $src == "$SF_ZFS_DATASET" ]] || { WHY="the root is $src now, not $SF_ZFS_DATASET: deploy the pre-update snapshots again"; return 1; } ;;
    lvm) # the LV must be the device mounted at /, not only an LV of that name: the same major:minor
         got=$(findmnt -no MAJ:MIN / 2>/dev/null | tr -d ' ')
         want=$(t lvs --noheadings -o lv_kernel_major,lv_kernel_minor -- "$SF_LVM_VG/$SF_LVM_LV" 2>/dev/null | awk 'NF == 2 && $1 >= 0 {print $1 ":" $2}')
         [[ -n $want ]] || { WHY="no active LV $SF_LVM_VG/$SF_LVM_LV here: deploy the pre-update snapshots again"; return 1; }
         [[ $got == "$want" ]] || { WHY="the root mounted at / is device ${got:-unknown}, not $SF_LVM_VG/$SF_LVM_LV ($want): deploy the pre-update snapshots again"; return 1; } ;;
    snapper) command -v snapper >/dev/null || { WHY='snapper is not installed'; return 1; } ;;
    rsync) command -v rsync >/dev/null || { WHY='rsync is not installed'; return 1; }
           [[ -n $SF_COPY_DEST ]] || { WHY='no folder is set for the copy'; return 1; } ;;
  esac
  return 0
}
free_pct() { t df -P -- "$1" 2>/dev/null | awk 'NR == 2 {sub(/%/, "", $5); print 100 - $5}'; }
on_root() { # dir: 0 when dir is on the root filesystem (the same mount as /)
  local m; m=$(findmnt -no TARGET --target "$1" 2>/dev/null); m=${m#"$ROOT"}
  [[ -z $m || $m == / ]]
}
room() { # sets WHY and fails when the snapshot would leave less than SF_MIN_FREE_PCT free, or when a size cannot be read
  local size free used pct pool data meta vgfree vgsize lvsize need dest
  case $SF_BACKEND in
    zfs) pool=${SF_ZFS_DATASET%%/*}; read -r size free < <(t zpool list -Hp -o size,free "$pool" 2>/dev/null)
         size=$(num "${size:-}") free=$(num "${free:-}"); ((size)) || { WHY="zpool $pool did not answer"; return 1; }
         pct=$((free * 100 / size)) ;;
    snapper|btrfs) pct=$(free_pct "$ROOT/") ;;
    lvm) if ((SF_LVM_THIN)); then
           pool=$(t lvs --noheadings -o pool_lv -- "$SF_LVM_VG/$SF_LVM_LV" 2>/dev/null | tr -d ' []')
           [[ -n $pool ]] || { WHY="could not find the thin pool of $SF_LVM_VG/$SF_LVM_LV"; return 1; }
           read -r data meta < <(t lvs --noheadings -o data_percent,metadata_percent -- "$SF_LVM_VG/$pool" 2>/dev/null | tr ',' '.')
           [[ ${data:-} =~ ^[0-9]+(\.[0-9]*)?$ && ${meta:-} =~ ^[0-9]+(\.[0-9]*)?$ ]] || { WHY="could not read how full thin pool $SF_LVM_VG/$pool is"; return 1; }
           pct=$(awk -v d="$data" -v m="$meta" 'BEGIN {u = d > m ? d : m; f = 100 - u; printf "%d", (f < 0 ? 0 : f)}')
         else
           read -r vgfree vgsize < <(t vgs --noheadings --units b --nosuffix -o vg_free,vg_size -- "$SF_LVM_VG" 2>/dev/null)
           lvsize=$(t lvs --noheadings --units b --nosuffix -o lv_size -- "$SF_LVM_VG/$SF_LVM_LV" 2>/dev/null)
           vgfree=$(bytes "${vgfree:-}") vgsize=$(bytes "${vgsize:-}") lvsize=$(bytes "$lvsize")
           if [[ -z $vgfree || -z $vgsize || -z $lvsize ]] || ((vgsize == 0 || lvsize == 0)); then
             WHY="could not read the size of volume group $SF_LVM_VG or of $SF_LVM_LV: a snapshot is not sized from a guess"; return 1
           fi
           need=$(((lvsize * SF_LVM_COW_PCT + 99) / 100))
           ((vgfree >= need)) || { WHY="volume group $SF_LVM_VG has $vgfree bytes free, and a snapshot of $SF_LVM_LV takes $need"; return 1; }
           pct=$(((vgfree - need) * 100 / vgsize))      # what the volume group keeps free once the snapshot has its share
         fi ;;
    rsync) dest=$SF_COPY_DEST; [[ -d $dest ]] || dest=$(dirname -- "$dest")
           pct=$(free_pct "$dest")
           if ! t ls -d "$SF_COPY_DEST"/sf-preupdate-*[0-9] >/dev/null 2>&1; then     # the first copy is the whole root
             used=$(t df -P -B1 -- "$ROOT/" | awk 'NR == 2 {print $3}') free=$(t df -P -B1 -- "$dest" | awk 'NR == 2 {print $4}')
             (($(num "$free") > $(num "$used"))) || { WHY="$dest has ${free:-no} bytes free, and a first copy of / takes about ${used:-an unknown amount}"; return 1; }
           fi ;;
  esac
  [[ ${pct:-} =~ ^[0-9]+$ ]] || { WHY="could not read the free space where the snapshot goes"; return 1; }
  ((pct >= SF_MIN_FREE_PCT)) || { WHY="only $pct% would be free where the snapshot goes, and the policy keeps $SF_MIN_FREE_PCT% free"; return 1; }
  return 0
}

# ── taking one ──
NAME= DETAIL= BYTES=null LAYOUT=
exists() { # id: 0 when a snapshot of this name is already there (an earlier run's, after the clock stepped back, or anyone's), 1 when
  # it is not, 2 (with WHY) when that could not be told. A run never takes, and so never cleans up after, a name that was there before it
  local id=$1 rc
  [[ -e $SNAPS/$id ]] && return 0
  case $SF_BACKEND in
    zfs) t zfs list -H -o name -t snapshot -- "$SF_ZFS_DATASET@$id" >/dev/null 2>&1; rc=$? ;;
    lvm) t lvs --noheadings -o lv_name -- "$SF_LVM_VG/$id" >/dev/null 2>&1; rc=$? ;;
    btrfs) [[ -e $ROOT/.sf-preupdate/$id || -L $ROOT/.sf-preupdate/$id ]] && return 0; return 1 ;;
    rsync) [[ -e $SF_COPY_DEST/$id || -e $SF_COPY_DEST/$id.part || -e $SF_COPY_DEST/$id.cut ]] && return 0; return 1 ;;
    *) return 1 ;;                                       # snapper numbers its own snapshots
  esac
  ((rc == 0)) && return 0
  ((rc == 124 || rc == 137)) && { WHY="could not tell within the deadline whether a snapshot named $id is already there"; return 2; }
  return 1
}
take_zfs() { t zfs snapshot -- "$SF_ZFS_DATASET@$1" && NAME=$SF_ZFS_DATASET@$1; }
take_snapper() {
  local n
  n=$(t snapper -c "$SF_SNAPPER_CONFIG" create --type pre --print-number --description "storageforge pre-update ($2)" --userdata "storageforge=$1" 2>&1) || { printf '%s\n' "$n"; return 1; }
  [[ $n =~ ^[0-9]+$ ]] || { printf 'snapper said: %s\n' "$n"; return 1; }
  NAME=$SF_SNAPPER_CONFIG#$n DETAIL=$n
}
take_btrfs() { install -d -m 0700 "$ROOT/.sf-preupdate" && t btrfs subvolume snapshot -r "$ROOT/" "$ROOT/.sf-preupdate/$1" && NAME=/.sf-preupdate/$1; }
take_lvm() {
  local size=()
  ((SF_LVM_THIN)) || size=(-l "${SF_LVM_COW_PCT}%ORIGIN")
  t lvcreate -q -s ${size[@]+"${size[@]}"} -n "$1" --addtag storageforge-preupdate "$SF_LVM_VG/$SF_LVM_LV" && NAME=$SF_LVM_VG/$1
}
QUIESCED=()
unquiesce() { # start again what the copy stopped. Not bound to the deadline: a service is never left stopped because time ran out
  local u
  for u in ${QUIESCED[@]+"${QUIESCED[@]}"}; do
    timeout 120 systemctl start -- "$u" 2>&1 || { say "could not start $u again within 2 minutes: left it queued in systemd"; systemctl --no-block start -- "$u" 2>&1; }
  done
  QUIESCED=()
}
pat() { # a path as an rsync pattern that matches only itself (the pattern has a wildcard after it, so backslashes escape)
  local s=$1; s=${s//\\/\\\\}; s=${s//\*/\\*}; s=${s//\?/\\?}; s=${s//\[/\\[}; printf '%s' "$s"
}
mounts_under() { # dir: the mountpoints of other filesystems below dir, one a line
  local d=$1 m
  findmnt -rn -o TARGET 2>/dev/null | while IFS= read -r m; do
    m=$(printf '%b' "$m")
    [[ $m == /* && $m != "$d" ]] || continue
    [[ $d == / || $m == "$d"/* ]] && printf '%s\n' "$m"
  done | sort -u
}
copy_fits() { # id dest prev rsync-excludes...: sets WHY and fails when the copy would not leave SF_MIN_FREE_PCT free in dest
  local id=$1 dest=$2 prev=$3 est n size avail rc stats; shift 3
  # without -A and -X: a dry run with --link-dest reads ACLs and xattrs of a copy that does not exist yet, and fails (exit 23)
  stats=$(t rsync -aHx --numeric-ids --dry-run --stats ${prev:+--link-dest="$prev"} "$@" "$ROOT/" "$dest/$id.part/" 2>/dev/null); rc=$?
  if ! ((rc == 0 || rc == 24)); then
    if ((rc == 124 || rc == 137)); then WHY="the estimate of the copy was not done within the deadline"; else WHY="rsync could not estimate the copy (exit $rc)"; fi
    return 1
  fi
  est=$(printf '%s\n' "$stats" | sed -n 's/^Total transferred file size: \([0-9,.]*\).*/\1/p' | tr -d ',.' | head -n 1)
  n=$(printf '%s\n' "$stats" | sed -n 's/^Number of files: \([0-9,.]*\).*/\1/p' | tr -d ',.' | head -n 1)
  [[ $est =~ ^[0-9]+$ ]] || { WHY="rsync's estimate of the copy could not be read: a copy is not started on a guess"; return 1; }
  est=$((est + $(num "${n:-0}") * 4096))                 # and a block for each file, folder and link it makes
  read -r size avail < <(t df -P -B1 -- "$dest" 2>/dev/null | awk 'NR == 2 {print $2, $4}')
  size=$(num "${size:-}") avail=$(num "${avail:-}")
  ((size)) || { WHY="could not read the size of the filesystem $dest is on"; return 1; }
  if ((avail < est || (avail - est) * 100 / size < SF_MIN_FREE_PCT)); then
    WHY="this copy adds about $est bytes to $dest, which has $avail free: less than the $SF_MIN_FREE_PCT% the policy keeps free would be left"; return 1
  fi
  return 0
}
take_rsync() {
  local id=$1 dest=$SF_COPY_DEST prev= e u m rc fs skip boot=false dmount
  local exc=() bexc=() subs=() ex=() bex=()
  install -d -m 0700 -- "$dest" || return 1
  fs=$(findmnt -no FSTYPE --target "$dest" 2>/dev/null)
  case $fs in @NOT_FOR_COPY@) printf '%s is on %s, which keeps no owners or hard links: a copy of the system cannot go there\n' "$dest" "$fs"; return 1 ;; esac
  prev=$(ls -1d "$dest"/sf-preupdate-*[0-9] 2>/dev/null | sort | tail -n 1)
  # What the copy leaves out, each anchored at the root. It is recorded with the copy, and its restore leaves exactly these alone:
  # a restore with --delete must never remove what the copy never had. Other filesystems below / count too (-x does not go into
  # them), and so does the folder the copies are in.
  for e in "${SF_SKIP_DIRS[@]}"; do exc+=("$e/*"); done
  for e in "${SF_SKIP_FILES[@]}" ${SF_EXCLUDES[@]+"${SF_EXCLUDES[@]}"}; do exc+=("$e"); done
  exc+=("${dest#"$ROOT"}")
  while IFS= read -r m; do
    skip=0; for e in "${SF_SKIP_DIRS[@]}"; do [[ $m == "$e" || $m == "$e"/* ]] && skip=1; done
    ((skip)) || { exc+=("$(pat "$m")/*"); subs+=("$m"); }
  done < <(mounts_under /)
  if mountpoint -q "$ROOT/boot"; then        # a /boot of its own holds the kernels: copied beside the root, without what is mounted in it
    boot=true
    while IFS= read -r m; do bexc+=("$(pat "${m#/boot}")/*"); done < <(mounts_under /boot)
  fi
  for e in "${exc[@]}"; do ex+=(--exclude="$e"); done
  for e in ${bexc[@]+"${bexc[@]}"}; do bex+=(--exclude="$e"); done
  dmount=$(findmnt -no TARGET --target "$dest" 2>/dev/null); dmount=${dmount#"$ROOT"}; [[ $dmount == /* ]] || dmount=/
  LAYOUT="{\"root_dev\":$(js "$(findmnt -no SOURCE / 2>/dev/null)"),\"root_uuid\":$(js "$(findmnt -no UUID / 2>/dev/null)"),\"root_fstype\":$(js "$SF_ROOT_FSTYPE")"
  LAYOUT+=",\"dest\":$(js "${dest#"$ROOT"}"),\"dest_mount\":$(js "$dmount"),\"dest_dev\":$(js "$(findmnt -no SOURCE --target "$dest" 2>/dev/null)")"
  LAYOUT+=",\"dest_uuid\":$(js "$(findmnt -no UUID --target "$dest" 2>/dev/null)"),\"dest_fstype\":$(js "$fs"),\"boot\":$boot"
  if [[ $boot == true ]]; then
    LAYOUT+=",\"boot_dev\":$(js "$(findmnt -no SOURCE /boot 2>/dev/null)"),\"boot_uuid\":$(js "$(findmnt -no UUID /boot 2>/dev/null)"),\"boot_fstype\":$(js "$(findmnt -no FSTYPE /boot 2>/dev/null)")"
  fi
  LAYOUT+=",\"excludes\":$(jarr "${exc[@]}"),\"boot_excludes\":$(jarr ${bexc[@]+"${bexc[@]}"}),\"submounts\":$(jarr ${subs[@]+"${subs[@]}"})}"
  # what this copy will add, before anything is stopped: rsync's dry run, with the same exclusions and hard links to the copy before.
  # A copy that would leave less than SF_MIN_FREE_PCT free where it goes is refused, never started to fill the disk
  if ! copy_fits "$id" "$dest" "$prev" "${ex[@]}"; then return 3; fi
  for u in ${SF_QUIESCE[@]+"${SF_QUIESCE[@]}"}; do
    t systemctl is-active --quiet -- "$u" || continue
    QUIESCED+=("$u")                                  # started again after, whatever the stop did
    t systemctl stop -- "$u" || { printf 'could not stop %s in time: no copy\n' "$u"; unquiesce; return 1; }
  done
  trap unquiesce EXIT
  t sync
  t rsync -aHAXx --numeric-ids --delete ${prev:+--link-dest="$prev"} "${ex[@]}" "$ROOT/" "$dest/$id.part/"; rc=$?
  if ((rc == 0 || rc == 24)) && [[ $boot == true ]]; then
    t rsync -aHAXx --numeric-ids --delete ${prev:+--link-dest="$prev/boot"} ${bex[@]+"${bex[@]}"} "$ROOT/boot/" "$dest/$id.part/boot/"; rc=$?
  fi
  unquiesce; trap - EXIT
  if ! ((rc == 0 || rc == 24)); then                  # 24: files vanished while copied. undo_partial takes the .part away
    if ((rc == 124 || rc == 137)); then printf 'the copy was not finished within the deadline\n'; else printf 'rsync failed (exit %s)\n' "$rc"; fi
    return 1
  fi
  mv -- "$dest/$id.part" "$dest/$id" && NAME=$dest/$id && printf '%s\n' "$LAYOUT" >"$dest/$id.layout.json"
}
undo_partial() { # id: what a snapshot that failed or ran out of time left. Each step has its own short limit: the deadline is spent.
  # Only called for a name exists() said was not there before this run: it never takes away a snapshot this run did not make
  local id=$1
  case $SF_BACKEND in
    zfs) timeout 60 zfs list -H -o name -t snapshot -- "$SF_ZFS_DATASET@$id" >/dev/null 2>&1 && timeout 120 zfs destroy -- "$SF_ZFS_DATASET@$id" ;;
    btrfs) [[ -d $ROOT/.sf-preupdate/$id ]] && timeout 120 btrfs subvolume delete -- "$ROOT/.sf-preupdate/$id" >/dev/null ;;
    lvm) # only an LV with the tag lvcreate gave it: never one that only has the name
         timeout 60 lvs --noheadings -o lv_tags -- "$SF_LVM_VG/$id" 2>/dev/null | tr ',' '\n' | tr -d ' ' | grep -qx storageforge-preupdate \
           && timeout 120 lvremove -q -y -- "$SF_LVM_VG/$id" ;;
    rsync) # renamed at once, removed in the background: a large tree must not hold the update any longer. But when the copies are on
           # the root filesystem, the space must be back before the package manager goes on: removed before this returns
           if [[ -d $SF_COPY_DEST/$id.part ]] && mv -- "$SF_COPY_DEST/$id.part" "$SF_COPY_DEST/$id.cut"; then
             if on_root "$SF_COPY_DEST"; then
               timeout 1800 rm -rf --one-file-system -- "${SF_COPY_DEST:?}/${id:?}.cut" || say "could not remove all of $SF_COPY_DEST/$id.cut"
             else
               setsid rm -rf --one-file-system -- "${SF_COPY_DEST:?}/${id:?}.cut" </dev/null >/dev/null 2>&1 &
             fi
           fi ;;
    snapper) say "snapper may have made a snapshot for $id: snapper -c $SF_SNAPPER_CONFIG list shows it with storageforge=$id" ;;
  esac
  return 0
}

cmd_pre() {
  local trigger=${1:-manual} release= require=$SF_BLOCK id out log pkgs=() cmd= kernel stamp= atomic=true deadline= rc f newest=0 a
  shift || true
  while (($#)); do
    case $1 in
      --release) release=${2:-}; shift 2 || shift ;;
      --require) require=1; shift ;;
      --deadline) [[ ${2:-} =~ ^[1-9][0-9]{0,5}$ ]] || { say 'bad deadline'; exit 2; }
                  deadline=$2; SF_DEADLINE=$2 DEADLINE=$(($(date +%s) + $2)); shift 2 ;;
      *) say "unknown argument $1"; exit 2 ;;
    esac
  done
  [[ $trigger =~ ^(@TRIGGERS@)$ ]] || { say "unknown trigger $trigger"; exit 2; }
  [[ -z $release || $release =~ ^@RELEASE@$ ]] || { say 'bad release name'; exit 2; }
  # Through sudo (the sudoers line for storageforge-update), the account may ask for exactly one thing: a snapshot before release R.
  # sudo cannot pin every argument, so it is checked here too: no other trigger, a release always, and the policy's deadline
  if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    [[ $trigger == storageforge && -n $release && -z $deadline ]] || { say 'through sudo only "pre storageforge --release R [--require]" is allowed'; exit 2; }
  fi
  ((SF_ENABLED)) || exit 0
  exec 8>"$RUNDIR/lock"; flock -w "$(left)" 8 || { say "another snapshot was still being taken when the deadline ($SF_DEADLINE s) ran out"; ((require)) && exit 1; exit 0; }
  if [[ $trigger == apt ]]; then         # apt calls this before each dpkg run: one snapshot per apt run
    apt_run; stamp=$RUNDIR/apt-$APT_PID-$(stat -c %Y "/proc/$APT_PID" 2>/dev/null)
    [[ -e $stamp ]] && exit 0
    cmd=$APT_CMD; mapfile -t pkgs < <(apt_packages)
  elif [[ $trigger == pacman && ! -t 0 ]]; then
    mapfile -t pkgs < <(head -n 500 | tr -cd 'A-Za-z0-9@._+\n-')
  fi
  # one snapshot per release: storageforge-update asks once before it installs R. Asking again (by hand, or by whoever has the account)
  # takes none, so the account cannot pile up snapshots of one release
  if [[ $trigger == storageforge && -n $release && -r $REC ]] && grep -F "\"trigger\":\"storageforge\",\"release\":\"$release\"," "$REC" | grep -qF '"status":"ok"'; then
    say "a snapshot was taken before $release already"; exit 0
  fi
  # one taken moments ago covers this update too: the System updates deploy takes one, then apt's hook is called. Moments after it was
  # taken (the time it records), not after the update ended: post rewrites the file
  for f in "$SNAPS"/sf-preupdate-*; do
    [[ -f $f ]] || continue
    a=$(cut -f3 "$f" 2>/dev/null); a=$(num "$a"); ((a > newest)) && newest=$a
  done
  if ((newest && $(date +%s) - newest < SF_DEDUPE_MIN * 60)); then
    say "a snapshot from the last $SF_DEDUPE_MIN minutes covers this update"; [[ -n $stamp ]] && : >"$stamp"; exit 0
  fi
  id=sf-preupdate-$(date -u +%Y%m%d-%H%M%S)
  kernel=$(uname -r)
  [[ $SF_BACKEND == rsync ]] && atomic=false
  local more
  more=",\"trigger\":$(js "$trigger"),\"release\":$(js "$release"),\"command\":$(js "$cmd"),\"kernel\":$(js "$kernel"),\"packages\":$(jarr ${pkgs[@]+"${pkgs[@]}"}),\"atomic\":$atomic"
  if ! check_root; then
    record "$id" failed "$WHY" "$more"; say "no snapshot: $WHY"; ((require)) && exit 1; exit 0
  fi
  if ! room; then
    late && WHY="timed out after $SF_DEADLINE s while checking for room ($WHY)"
    record "$id" skipped "$WHY" "$more"; say "no snapshot: $WHY"; ((require)) && exit 1; exit 0
  fi
  exists "$id"; rc=$?
  if ((rc != 1)); then
    ((rc == 0)) && WHY="a snapshot named $id is already there (the clock went back, or it was made by an earlier run or by hand): it is left alone, and none is taken"
    record "$id" failed "$WHY" "$more"; say "no snapshot: $WHY"; ((require)) && exit 1; exit 0
  fi
  say "taking $id of / ($SF_BACKEND) before the update ($trigger)"
  log=$(mktemp "$RUNDIR/take.XXXXXX") || exit 0
  take_"$SF_BACKEND" "$id" "$trigger" >"$log" 2>&1; rc=$?                             # in this shell: it sets NAME, DETAIL and LAYOUT
  if ((rc == 3)); then                                    # refused before it started: no room for what it would add
    rm -f "$log"; late && WHY="timed out after $SF_DEADLINE s while checking for room ($WHY)"
    record "$id" skipped "$WHY" "$more"; say "no snapshot: $WHY"; ((require)) && exit 1; exit 0
  fi
  if ((rc)) || [[ -z $NAME ]]; then
    out=$(tail -n 3 "$log" | tr '\n' ' '); rm -f "$log"
    late && out="timed out: the snapshot was not done $SF_DEADLINE s after the update asked for it, so it was stopped, what it left was removed and stopped services were started again. $out"
    undo_partial "$id"
    record "$id" failed "${out:-the snapshot command failed}" "$more"; say "the snapshot failed: $out"
    ((require)) && exit 1; exit 0
  fi
  rm -f "$log"
  printf '%s\t%s\t%s\t%s\t\n' "$SF_BACKEND" "$NAME" "$(date +%s)" "$DETAIL" >"$SNAPS/$id"
  record "$id" ok '' "$more,\"name\":$(js "$NAME"),\"bytes\":$BYTES,\"pre\":$(js "$DETAIL")${LAYOUT:+,\"layout\":$LAYOUT}"
  [[ -n $stamp ]] && : >"$stamp"
  say "took $NAME"
  # retention only from runs root started (the package manager's hooks, a deploy, root by hand): never from storageforge-update, which
  # may run as an unprivileged account through sudo. Whoever has that account could otherwise rotate out the snapshot a rollback needs
  if [[ $trigger == storageforge || ( -n ${SUDO_USER:-} && $SUDO_USER != root ) ]]; then say 'retention runs at the next update root starts'
  elif late; then say 'no time left for the retention: the next run applies it'; else cmd_prune; fi
  exit 0
}

cmd_post() {
  local trigger=${1:-manual} f id backend name at pre post n
  f=$(ls -1 "$SNAPS"/sf-preupdate-* 2>/dev/null | sort | tail -n 1); [[ -n $f ]] || exit 0
  id=${f##*/}
  IFS=$'\t' read -r backend name at pre post <"$f"
  [[ -z $post ]] || exit 0                               # this update already has its post side
  (( $(date +%s) - $(num "$at") < 6 * 3600 )) || exit 0   # a pre from hours ago belongs to another update
  if [[ $backend == snapper && -n $pre ]]; then
    n=$(timeout 120 snapper -c "$SF_SNAPPER_CONFIG" create --type post --pre-number "$pre" --print-number --description "storageforge post-update ($trigger)" --userdata "storageforge=$id" 2>/dev/null) || n=
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$backend" "$name" "$at" "$pre" "${n:-done}" >"$f"
  record "$id" post '' ",\"trigger\":$(js "$trigger"),\"post\":$(js "${n:-}")"
  exit 0
}

remove_one() { # id: take one snapshot this tool made off the host
  local id=$1 f=$SNAPS/$1 backend name at pre post
  IFS=$'\t' read -r backend name at pre post <"$f" || return 1
  case $backend in
    zfs) [[ $name == *@"$id" ]] && t zfs destroy -- "$name" ;;
    snapper) [[ $pre =~ ^[0-9]+$ ]] && t snapper -c "${name%%#*}" delete "$pre" ${post:+$([[ $post =~ ^[0-9]+$ ]] && echo "$post")} ;;
    btrfs) [[ $name == /.sf-preupdate/"$id" ]] && t btrfs subvolume delete -- "$ROOT$name" >/dev/null ;;
    lvm) [[ $name == */"$id" ]] && t lvremove -q -y -- "$name" ;;
    rsync) [[ $name == */"$id" && -d $name ]] && t rm -rf --one-file-system -- "$name" && rm -f -- "$name.layout.json" ;;
    *) false ;;
  esac || { say "could not remove $name"; return 1; }
  rm -f -- "$f"
}
cmd_prune() { # keep the newest SF_KEEP, and none older than SF_MAX_AGE_DAYS but the newest
  local ids=() id i=0 at now; now=$(date +%s)
  mapfile -t ids < <(ls -1 "$SNAPS" 2>/dev/null | grep -E '^sf-preupdate-[0-9]{8}-[0-9]{6}$' | sort -r)
  for id in ${ids[@]+"${ids[@]}"}; do
    i=$((i + 1)); ((i == 1)) && continue
    at=$(cut -f3 "$SNAPS/$id"); at=$(num "$at")
    if ((i > SF_KEEP || now - at > SF_MAX_AGE_DAYS * 86400)); then
      late && { say 'the deadline ran out: the next run removes the rest'; break; }
      remove_one "$id" && record "$id" removed "retention: keep $SF_KEEP, at most $SF_MAX_AGE_DAYS days" && say "removed $id (retention)"
    fi
  done
  return 0
}

check_tree() { # root at: a root filesystem that could boot, and files not changed since the snapshot that read back the same
  local r=$1 at=$2 miss=() f n=0 bad=0
  for f in etc/os-release etc/fstab etc/passwd; do [[ -e $r/$f ]] || miss+=("/$f"); done
  [[ -e $r/sbin/init || -e $r/usr/lib/systemd/systemd || -e $r/lib/systemd/systemd ]] || miss+=(init)
  ls -d "$r"/lib/modules/*/ "$r"/usr/lib/modules/*/ >/dev/null 2>&1 || miss+=('kernel modules')
  ((${#miss[@]} == 0)) || { WHY="missing in the snapshot: ${miss[*]}"; return 1; }
  while IFS= read -r f; do
    [[ -f $ROOT/$f && $(stat -c %Y -- "$ROOT/$f") -le $at ]] || continue
    n=$((n + 1))
    [[ $(sha256sum <"$ROOT/$f") == "$(sha256sum <"$r/$f")" ]] || bad=$((bad + 1))
    ((n >= 60)) && break
  done < <(cd "$r" && find etc usr/bin -xdev -type f -size -4M 2>/dev/null | shuf -n 400 2>/dev/null)
  ((bad == 0)) || { WHY="$bad of $n unchanged files read back differently"; return 1; }
  WHY="compared $n unchanged files"
  return 0
}
cmd_verify() {
  local id=${1:-} f backend name at pre post mnt= r= rc=0 sub
  [[ -z $id || $id =~ ^sf-preupdate-[0-9]{8}-[0-9]{6}$ ]] || { say 'bad snapshot id'; exit 2; }
  [[ -n $id ]] || id=$(ls -1 "$SNAPS" 2>/dev/null | grep -E '^sf-preupdate-[0-9]{8}-[0-9]{6}$' | sort | tail -n 1)
  f=$SNAPS/$id; [[ -n $id && -r $f ]] || { say 'no snapshot to verify'; exit 1; }
  IFS=$'\t' read -r backend name at pre post <"$f"
  mnt=$(mktemp -d "$RUNDIR/verify.XXXXXX")
  case $backend in
    zfs) t mount -t zfs -o ro -- "$name" "$mnt" 2>/dev/null && r=$mnt ;;
    snapper) sub=$(sed -n 's/^SUBVOLUME="\(.*\)"$/\1/p' "/etc/snapper/configs/${name%%#*}" 2>/dev/null)
             r=$ROOT${sub%/}/.snapshots/$pre/snapshot; [[ -d $r ]] || r= ;;
    btrfs) [[ -d $ROOT$name ]] && r=$ROOT$name ;;
    lvm) t lvchange -q -ay -K -- "$name" 2>/dev/null
         case $SF_ROOT_FSTYPE in xfs) t mount -o ro,nouuid,norecovery -- "/dev/$name" "$mnt" ;; *) t mount -o ro,noload -- "/dev/$name" "$mnt" ;; esac 2>/dev/null && r=$mnt ;;
    rsync) [[ -d $name ]] && r=$name ;;
  esac
  if [[ -z $r ]]; then WHY="could not open $name read-only"; rc=1
  elif ! check_tree "$r" "$(num "$at")"; then rc=1; fi
  mountpoint -q "$mnt" && timeout 120 umount -- "$mnt"
  [[ $backend == lvm ]] && ((SF_LVM_THIN)) && timeout 120 lvchange -q -an -- "$name" 2>/dev/null
  rmdir -- "$mnt" 2>/dev/null
  if ((rc)); then late && WHY="timed out after $SF_DEADLINE s ($WHY)"; record "$id" verify-failed "$WHY"; say "verify of $id FAILED: $WHY"; exit 1; fi
  record "$id" verified "$WHY"; say "verified $id: $WHY"; exit 0
}

cmd_status() {
  printf 'backend %s\nroot %s %s\nkeep %s for %s days, %s%% free kept, %s s at most before an update\n' "$SF_BACKEND" "$SF_ROOT_FSTYPE" "$(findmnt -no SOURCE /)" "$SF_KEEP" "$SF_MAX_AGE_DAYS" "$SF_MIN_FREE_PCT" "$SF_DEADLINE"
  local f; for f in "$SNAPS"/sf-preupdate-*; do [[ -r $f ]] && printf 'snapshot %s\t%s\n' "${f##*/}" "$(cut -f2 "$f")"; done
  room && echo "room ok" || echo "room no: $WHY"
}

case ${1:-} in
  pre) shift; cmd_pre "$@" ;;
  post) shift; cmd_post "$@" ;;
  verify) shift; cmd_verify "$@" ;;
  prune) cmd_prune ;;
  status) cmd_status ;;
  *) say 'usage: sf-preupdate pre|post TRIGGER, verify [ID], prune or status'; exit 2 ;;
esac
"""
TOOL = (TOOL.replace('@CONF@', CONF_PATH).replace('@STATE@', STATE).replace('@NOT_FOR_COPY@', '|'.join(NOT_FOR_COPY))
        .replace('@TRIGGERS@', '|'.join(TRIGGERS)).replace('@RELEASE@', _RELEASE.pattern))

APT_TEXT = f"""// Written by StorageForge (preupdate.py): a snapshot of the root filesystem before dpkg changes anything, once per apt run.
// The Proxmox web UI's upgrade runs apt too. Remove the pre-update snapshots on the host's page to take this off.
DPkg::Pre-Invoke {{ "if [ -x {TOOL_PATH} ]; then {TOOL_PATH} pre apt; fi"; }};
DPkg::Post-Invoke {{ "if [ -x {TOOL_PATH} ]; then {TOOL_PATH} post apt || true; fi"; }};
"""


def _pacman_hook(when: str, block: bool) -> str:
    pre = when == 'PreTransaction'
    return ('# Written by StorageForge (preupdate.py)\n[Trigger]\nOperation = Upgrade\nOperation = Install\nOperation = Remove\nType = Package\nTarget = *\n\n'
            f'[Action]\nDescription = {"Taking a pre-update snapshot of /" if pre else "Closing the pre-update snapshot"}...\nWhen = {when}\n'
            f'Exec = {TOOL_PATH} {"pre" if pre else "post"} pacman\n' + ('NeedsTargets\n' if pre else '') + ('AbortOnFail\n' if pre and block else ''))


def conf_text(p: dict) -> str:
    """The host's /etc/storageforge/preupdate.conf, every value one quoted word."""
    q, det, pol = shlex.quote, p['detected'], p['policy']
    lines = ['# Written by StorageForge (preupdate.py). Change it on the host\'s Pre-update snapshots, not here: a deploy writes it again.',
             f'SF_ENABLED={int(pol["enabled"])}', f'SF_BACKEND={q(p["backend"])}', f'SF_ROOT_FSTYPE={q(det["fstype"])}',
             f'SF_KEEP={int(pol["keep_last"])}', f'SF_MAX_AGE_DAYS={int(pol["max_age_days"])}', f'SF_MIN_FREE_PCT={int(pol["min_free_pct"])}',
             f'SF_BLOCK={int(pol["block"])}', f'SF_DEADLINE={int(pol.get("deadline_min") or DEFAULTS["deadline_min"]) * 60}']
    if p['backend'] == 'zfs':
        if not _DATASET.fullmatch(det['dataset']):
            raise ValueError(f'odd root dataset name {det["dataset"][:80]!r}')
        lines.append(f'SF_ZFS_DATASET={q(det["dataset"])}')
    elif p['backend'] == 'snapper':
        if not _SNAPPER.fullmatch(det['snapper_config']):
            raise ValueError('odd snapper config name')
        lines.append(f'SF_SNAPPER_CONFIG={q(det["snapper_config"])}')
    elif p['backend'] == 'lvm':
        if not (_LVNAME.fullmatch(det['vg']) and _LVNAME.fullmatch(det['lv'])):
            raise ValueError('odd LVM names')
        lines += [f'SF_LVM_VG={q(det["vg"])}', f'SF_LVM_LV={q(det["lv"])}', f'SF_LVM_THIN={int(bool(det.get("thin")))}']
    elif p['backend'] == 'rsync':
        lines += [f'SF_COPY_DEST={q(pol["copy_dest"])}',
                  'SF_SKIP_DIRS=(' + ' '.join(q(d) for d in COPY_SKIP_DIRS) + ')', 'SF_SKIP_FILES=(' + ' '.join(q(d) for d in COPY_SKIP_FILES) + ')',
                  'SF_EXCLUDES=(' + ' '.join(q(e) for e in pol['excludes']) + ')', 'SF_QUIESCE=(' + ' '.join(q(u) for u in pol['quiesce']) + ')']
    return '\n'.join(lines) + '\n'


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


BODY = r"""APPLY=0; [[ ${1:-} == --apply ]] && APPLY=1
RUN=0; [[ ${2:-} == --run ]] && RUN=1
VERIFY=0; [[ ${2:-} == --verify ]] && VERIFY=1
REMOVE=0; [[ ${2:-} == --remove ]] && REMOVE=1
put() { # path mode base64: the file as StorageForge wrote it, said only when it changed
  local tmp; tmp=$(mktemp) || return 1
  printf '%s' "$3" | base64 -d >"$tmp" || { rm -f "$tmp"; return 1; }
  if [[ -f $1 ]] && cmp -s "$tmp" "$1"; then rm -f "$tmp"; ok "$1 is as it should be"; return 0; fi
  if ((APPLY)); then install -D -m "$2" -o root -g root "$tmp" "$1" && doing "wrote $1"; else missing "would write $1"; fi
  rm -f "$tmp"
}
gone() { # path: take a file this wrote off
  [[ -e $1 ]] || return 0
  if ((APPLY)); then rm -f -- "$1" && doing "removed $1"; else missing "would remove $1"; fi
}
disable_hook() { # path: a pre-update snapshot hook StorageForge did not write. Noted in REPLACED as op<TAB>path<TAB>where, so Remove puts it back
  local f=$1 to op
  case $f in
    /usr/share/libalpm/hooks/*) op=mask; to=/etc/pacman.d/hooks/${f##*/} ;;  # a package owns it: masked by a link to /dev/null, as pacman allows
    *) op=rename; to=$f.disabled ;;                                       # a local file (apt.conf.d, /etc/pacman.d/hooks): renamed, apt and pacman skip it
  esac
  if [[ -e $to || -L $to ]]; then conflict "$f was not disabled: $to already exists, and StorageForge does not overwrite it. Move one of them by hand"; return 1; fi
  if [[ $op == mask ]]; then
    install -d -m 0755 "${to%/*}" && ln -s /dev/null "$to" || { conflict "could not mask $f"; return 1; }
  else
    mv -n -- "$f" "$to" 2>/dev/null; [[ -e $to && ! -e $f && ! -L $f ]] || { conflict "could not disable $f (renaming it to $to failed)"; return 1; }
  fi
  if ! { install -d -m 0755 "${REPLACED%/*}" && printf '%s\t%s\t%s\n' "$op" "$f" "$to" >>"$REPLACED"; }; then
    conflict "disabled $f (now $to), but could not note it in $REPLACED: Remove will not put it back, undo it by hand"; return 1
  fi
  doing "disabled $f (now $to): StorageForge's hook takes the snapshot instead"
}
other_hooks() { # what OTHER_HOOKS_SH finds here: one more pre-update snapshot hook would run beside StorageForge's. Only a hook the plan
  # named (PLANNED, from the scan the dry run showed) is ever disabled: one found now that the plan did not show is only reported
  local f p planned
  while IFS= read -r f; do
    [[ -n $f ]] || continue
    planned=0; for p in ${PLANNED[@]+"${PLANNED[@]}"}; do [[ $p == "$f" ]] && planned=1; done
    if ((REPLACE && planned)); then
      if ((APPLY)); then disable_hook "$f"; else missing "would disable $f, another pre-update snapshot hook (both would run)"; fi
    elif ((REPLACE)); then
      skip "$f also takes a snapshot before updates, but the last scan did not show it, so this run leaves it alone: scan the host, then run the deploy again"
    else
      skip "$f also takes a snapshot before updates, and StorageForge did not write it: both will run. The policy's Replace option disables it"
    fi
  done < <(@OTHER_HOOKS@ | sed -n 's/^OTHER //p')
}
restore_hooks() { # on Remove: put back what disable_hook took away, by the operation noted. A line that can't be undone stays in REPLACED
  [[ -r $REPLACED ]] || return 0
  local line op f to keep=()
  while IFS= read -r line || [[ -n $line ]]; do
    [[ -n $line ]] || continue
    IFS=$'\t' read -r op f to <<<"$line"
    if [[ -z $to ]]; then  # a line without the operation, as the first version wrote it: path<TAB>where
      to=$f; f=$op
      if [[ $to == "$f.disabled" ]]; then op=rename; else op=mask; fi
    fi
    case $op in
      mask)
        if [[ -L $to && $(readlink -- "$to") == /dev/null ]]; then
          if ((!APPLY)); then missing "would unmask $f"
          elif rm -f -- "$to"; then doing "unmasked $f"; continue
          else conflict "could not unmask $f: remove the link $to by hand"; fi
        elif [[ ! -e $to && ! -L $to ]]; then ok "$f is not masked any more"; continue
        else conflict "$f stays masked: $to is no longer StorageForge's link to /dev/null. Check it by hand"; fi ;;
      rename)
        if [[ -e $to && ! -e $f && ! -L $f ]]; then
          if ((!APPLY)); then missing "would put back $f"
          elif mv -n -- "$to" "$f" 2>/dev/null && [[ -e $f && ! -e $to ]]; then doing "put back $f"; continue
          else conflict "could not put back $f from $to"; fi
        elif [[ -e $f && ! -e $to ]]; then ok "$f is back already"; continue
        elif [[ -e $f ]]; then conflict "$f was not put back: both $f and $to exist. Keep one by hand"
        else conflict "$f was not put back: $to is gone"; fi ;;
      *) conflict "a line of $REPLACED StorageForge can't read was kept: $line" ;;
    esac
    keep+=("$line")
  done <"$REPLACED"
  ((APPLY)) || return 0
  if ((${#keep[@]})); then
    printf '%s\n' "${keep[@]}" >"$REPLACED.new" && mv -f -- "$REPLACED.new" "$REPLACED"
    info "${#keep[@]} hook(s) not put back are still listed in $REPLACED: fix them by hand, then run Remove again or delete the file"
  else
    rm -f -- "$REPLACED"
  fi
}
section "Pre-update snapshots on $(uname -n)"
info "root: $(findmnt -no FSTYPE,SOURCE / 2>/dev/null | tr -s ' ')"
""".replace('@OTHER_HOOKS@', '{ ' + OTHER_HOOKS_SH + '; }')


def script(p: dict, *, remove: bool = False) -> str:
    """The deploy script for one host: report says what it would write, --apply writes it; --run then takes a snapshot, --verify checks the newest."""
    q = shlex.quote
    planned = ' '.join(q(o) for o in p.get('others') or [] if _PATH.fullmatch(o))
    out = [REFUSE_APPLIANCE, HELPERS, f'REPLACE={int(bool(p["policy"].get("replace_hooks")))} REPLACED={q(REPLACED)} PLANNED=({planned})\n', BODY]
    files = [(TOOL_PATH, '0755', TOOL), (CONF_PATH, '0644', conf_text(p))] if not remove else []
    hooks = p['hooks'] if not remove else []
    if 'apt' in hooks:
        files.append((APT_HOOK, '0644', APT_TEXT))
    if 'pacman' in hooks:
        files += [(PACMAN_PRE, '0644', _pacman_hook('PreTransaction', p['policy']['block'])), (PACMAN_POST, '0644', _pacman_hook('PostTransaction', False))]
    sudo_user = p['policy']['sudo_user'] if 'updater' in hooks else ''
    if remove:
        out.append('info "the snapshots taken so far stay, and so does their record: remove them by hand when they are no longer needed"\n')
        for path in (APT_HOOK, PACMAN_PRE, PACMAN_POST, SUDOERS, CONF_PATH, TOOL_PATH, MANAGED):
            out.append(f'gone {q(path)}\n')
        out.append('restore_hooks\nfinished\n')
        return ''.join(out)
    if p['problems']:
        out.append(''.join(f'conflict {q(t)}\n' for t in p['problems']) + 'exit 1\n')
        return ''.join(out)
    out.append('other_hooks\n')
    for path, mode, text in files:
        out.append(f'put {q(path)} {mode} {q(_b64(text))}\n')
    for path, want in ((APT_HOOK, 'apt'), (PACMAN_PRE, 'pacman'), (PACMAN_POST, 'pacman')):
        if want not in hooks:
            out.append(f'gone {q(path)}\n')
    if sudo_user:
        line = f'# Written by StorageForge (preupdate.py): storageforge-update apply takes a pre-update snapshot first\n{sudo_user} ALL=(root) NOPASSWD: {TOOL_PATH} pre storageforge --release *\n'
        out.append(f"""if id -u {q(sudo_user)} >/dev/null 2>&1; then
  if ((APPLY)); then t=$(mktemp) && printf '%s' {q(_b64(line))} | base64 -d >"$t" && visudo -cqf "$t" && install -D -m 0440 -o root -g root "$t" {q(SUDOERS)} && doing {q('let ' + sudo_user + ' take a pre-update snapshot through sudo')}; rm -f "$t"
  else missing {q('would let ' + sudo_user + ' take a pre-update snapshot through sudo (' + SUDOERS + ')')}; fi
else skip {q('no account ' + sudo_user + ' here: storageforge-update runs elsewhere')}; fi
""")
    else:
        out.append(f'gone {q(SUDOERS)}\n')
    out.append(f"""if ((APPLY)); then install -d -m 0755 /var/lib/storageforge/managed && sha256sum {' '.join(q(f[0]) for f in files)} >{q(MANAGED)}; fi
if [[ -x {TOOL_PATH} ]]; then {TOOL_PATH} status 2>&1 | while IFS= read -r l; do info "$l"; done; fi
""")
    if not p['atomic']:
        out.append('skip "a file-level copy is not atomic: files that change while it is copied can be caught half way"\n')
    for note in p['detected'].get('notes') or []:
        out.append(f'info {q(note)}\n')
    out.append(f"""if ((APPLY && RUN)); then {TOOL_PATH} pre manual --require --deadline {TIMEOUT - 300} && ok 'took a snapshot now' || conflict 'the snapshot failed: see above'; fi
if ((APPLY && VERIFY)); then {TOOL_PATH} verify && ok 'the newest snapshot reads back as a root' || conflict 'the verify failed: see above'; fi
finished
""")
    return ''.join(out)


def deploy_items(conn: Conn, ref: str, mode: str, options: dict | None = None) -> list[dict]:
    """One run on the host ref. options: run (take one now), verify (check the newest), remove (take the hooks and tool off)."""
    options = options or {}
    host = deploy.canonical(conn, host_name(ref, 'the host'))
    if not conn.scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': host}):
        raise LookupError(f'{host} has not been scanned')
    if sum(bool(options.get(k)) for k in ('run', 'verify', 'remove')) > 1:
        raise ValueError('run, verify and remove go one at a time')
    if (options.get('run') or options.get('verify')) and mode != 'apply':
        raise ValueError('taking or verifying a snapshot needs mode apply')
    p = plan(conn, host)
    args = ['--apply'] if mode == 'apply' else []
    extra = '--run' if options.get('run') else '--verify' if options.get('verify') else '--remove' if options.get('remove') else ''
    if extra:
        args = (args or ['--report']) + [extra]
    return [{'host': host, 'script': script(p, remove=bool(options.get('remove'))), 'args': args, 'kind': KIND, 'ref': host, 'mode': mode,
             'timeout': TIMEOUT if options.get('run') else 1800, 'phase': 0}]


def deletes(conn: Conn, host: str) -> bool:
    """The retention removes old snapshots by itself at each update, as a backup job's does: applying it takes deploy.destructive."""
    return policy(conn, host)['enabled']


# ── what the host recorded ──────────────────────────────────────────
# what scans read (remote.py, the @@preupdate section): the records, and which of these files are there
SCANNED = (TOOL_PATH, CONF_PATH, APT_HOOK, PACMAN_PRE, SUDOERS)


def parse_scan(text: str) -> dict:
    """The @@preupdate section: {records: [dict], have: [path], others: [path]} (others: pre-update hooks StorageForge did not write)."""
    from .confirm import jsonl_dicts
    lines = (text or '').splitlines()
    have = [l[5:].strip() for l in lines if l.startswith('HAVE /')]
    others = [l[6:].strip() for l in lines if l.startswith('OTHER /') and _PATH.fullmatch(l[6:].strip())][:20]
    return {'records': list(jsonl_dicts('\n'.join(l for l in lines if l.startswith('{')))), 'have': have, 'others': others}


def name_ok(backend: str, name: str, sid: str) -> bool:
    """Whether a record's snapshot name is one this backend makes for this id: what the restore steps are built from."""
    if not _SNAP_ID.fullmatch(sid or ''):
        return False
    if backend == 'zfs':
        ds, at, snap = name.partition('@')
        return bool(at) and snap == sid and bool(_DATASET.fullmatch(ds))
    if backend == 'snapper':
        conf, hash_, num = name.partition('#')
        return bool(hash_) and bool(_SNAPPER.fullmatch(conf)) and num.isdigit() and len(num) < 10
    if backend == 'btrfs':
        return name == f'/.sf-preupdate/{sid}'
    if backend == 'lvm':
        vg, slash, lv = name.partition('/')
        return bool(slash) and lv == sid and bool(_LVNAME.fullmatch(vg))
    if backend == 'rsync':
        return name.endswith('/' + sid) and bool(_PATH.fullmatch(name)) and '/../' not in name + '/' and '/./' not in name + '/'
    return False


def _txt(v, limit=500) -> str:
    return re.sub(r'[\x00-\x1f\x7f]', ' ', str(v if v is not None else ''))[:limit]


def _num(v) -> int | None:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if 0 <= n < 1 << 62 else None


def _layout(v) -> dict:
    """What a file-level copy recorded about itself (take_rsync): the exact exclusions it was taken with and where every part of it lives.
    The restore is made from this, so a restore leaves alone exactly what the copy left out. {} when there is none."""
    if not isinstance(v, dict):
        return {}
    out = {k: _txt(v.get(k), 300) for k in ('root_dev', 'root_uuid', 'root_fstype', 'dest', 'dest_mount', 'dest_dev', 'dest_uuid', 'dest_fstype',
                                             'boot_dev', 'boot_uuid', 'boot_fstype')}
    out['boot'] = v.get('boot') is True
    for k in ('excludes', 'boot_excludes', 'submounts'):
        out[k] = [_txt(x, 300) for x in v.get(k) or [] if isinstance(x, str) and x.startswith('/')][:400] if isinstance(v.get(k), list) else []
    if not (out['dest'].startswith('/') and out['dest_mount'].startswith('/') and out['excludes']):
        return {}
    return {'layout': out}


def ingest(conn: Conn, host: str, text: str) -> int:
    """Records a scan read from the host, into preupdate_snapshots. Each record is one event of one snapshot (taken, skipped, post,
    verified, removed); the row keeps them all. Returns how many events changed a row."""
    got = parse_scan(text)
    from .alerts import get_setting, set_setting
    have = [h for h in got['have'] if h in SCANNED]
    if have != (get_setting(conn, f'preupdate.have.{host.lower()}') or []):
        set_setting(conn, f'preupdate.have.{host.lower()}', have, 'scan')
    if got['others'] != (get_setting(conn, f'preupdate.others.{host.lower()}') or []):
        set_setting(conn, f'preupdate.others.{host.lower()}', got['others'], 'scan')
    n, now = 0, int(time.time())
    for r in got['records']:
        sid, status, at = str(r.get('id') or ''), str(r.get('status') or ''), _num(r.get('at'))
        if not _SNAP_ID.fullmatch(sid) or not at:
            continue
        row = conn.all('SELECT status, removed_at, verified_at, post_at, detail_json FROM preupdate_snapshots WHERE host = :h AND snap_id = :s', {'h': host, 's': sid})
        if status in ('ok', 'skipped', 'failed'):
            if row:
                continue
            pk = [str(x)[:100] for x in (r.get('packages') or []) if isinstance(x, str)][:500] if isinstance(r.get('packages'), list) else []
            backend, name = _txt(r.get('backend'), 20), _txt(r.get('name'), 300)
            if status == 'ok' and not name_ok(backend, name, sid):
                # a name no StorageForge snapshot has: kept as a failed attempt, never turned into restore steps
                status, name, r = 'failed', '', {**r, 'reason': f'the host recorded a snapshot name that is not one {backend or "a backend"} makes for {sid}'}
            conn.execute("""INSERT INTO preupdate_snapshots (host, snap_id, backend, name, trigger_by, created_at, status, reason, packages_json, command,
                                                            before_release, kernel, size_bytes, atomic, detail_json, seen_at)
                            VALUES (:h, :s, :b, :n, :tr, :at, :st, :re, :pk, :c, :rel, :k, :sz, :a, :d, :now)""",
                         {'h': host, 's': sid, 'b': backend, 'n': name, 'tr': _txt(r.get('trigger'), 20), 'at': at,
                          'st': status, 're': _txt(r.get('reason')), 'pk': json.dumps(pk), 'c': _txt(r.get('command'), 300),
                          'rel': _txt(r.get('release'), 60), 'k': _txt(r.get('kernel'), 100), 'sz': _num(r.get('bytes')),
                          'a': 0 if r.get('atomic') is False else 1, 'd': json.dumps({'pre': _txt(r.get('pre'), 20) if str(r.get('pre') or '').isdigit() else '',
                                                                         **_layout(r.get('layout'))}), 'now': now})
            n += 1
        elif not row:
            continue
        elif status == 'post' and not row[0][3]:
            post = _txt(r.get('post'), 20)
            conn.execute('UPDATE preupdate_snapshots SET post_at = :t, detail_json = :d WHERE host = :h AND snap_id = :s',
                         {'t': at, 'd': json.dumps({**(loads(row[0][4]) or {}), 'post': post if post.isdigit() else ''}), 'h': host, 's': sid})
            n += 1
        elif status == 'removed' and not row[0][1]:
            conn.execute('UPDATE preupdate_snapshots SET removed_at = :t WHERE host = :h AND snap_id = :s', {'t': at, 'h': host, 's': sid})
            n += 1
        elif status in ('verified', 'verify-failed') and (row[0][2] or 0) < at:
            conn.execute('UPDATE preupdate_snapshots SET verified_at = :t, verify_status = :v, verify_note = :no WHERE host = :h AND snap_id = :s',
                         {'t': at, 'v': 'ok' if status == 'verified' else 'failed', 'no': _txt(r.get('reason')), 'h': host, 's': sid})
            n += 1
    return n


_COLS = ('snap_id', 'backend', 'name', 'trigger_by', 'created_at', 'status', 'reason', 'packages_json', 'command', 'before_release', 'kernel',
         'size_bytes', 'atomic', 'detail_json', 'post_at', 'removed_at', 'verified_at', 'verify_status', 'verify_note', 'restore_tested_at',
         'restore_tested_by', 'restore_note')


def _row(r) -> dict:
    d = dict(zip(_COLS, r))
    d['packages'] = loads(d.pop('packages_json')) or []
    d['detail'] = loads(d.pop('detail_json')) or {}
    d['atomic'] = bool(d['atomic'])
    d['id'] = d['snap_id']
    d['trigger'] = d.pop('trigger_by')
    d['release'] = d.pop('before_release')
    return d


def records(conn: Conn, host: str, limit: int = 50) -> list[dict]:
    """The host's snapshots, newest first."""
    return [_row(r) for r in conn.all(f'SELECT {", ".join(_COLS)} FROM preupdate_snapshots WHERE host = :h ORDER BY created_at DESC LIMIT :l',
                                      {'h': host, 'l': int(limit)})]


def get_record(conn: Conn, host: str, sid: str) -> dict:
    rows = conn.all(f'SELECT {", ".join(_COLS)} FROM preupdate_snapshots WHERE host = :h AND snap_id = :s', {'h': host, 's': str(sid)})
    if not rows:
        raise LookupError(f'no snapshot {str(sid)[:40]} on {host}')
    return _row(rows[0])


def mark_tested(conn: Conn, host: str, sid: str, note: str, actor: str) -> dict:
    """A person rolled back to this snapshot (in a drill, on a copy, or for real) and it worked: what the Health line calls tested."""
    get_record(conn, host, sid)
    conn.execute('UPDATE preupdate_snapshots SET restore_tested_at = :t, restore_tested_by = :a, restore_note = :n WHERE host = :h AND snap_id = :s',
                 {'t': int(time.time()), 'a': actor, 'n': _txt(note), 'h': host, 's': sid})
    return get_record(conn, host, sid)


def health(conn: Conn, host: str) -> dict:
    """The Health line: the newest good snapshot, whether its restore path was verified or tested, and the newest attempt when it failed."""
    rows = records(conn, host, 20)
    good = next((r for r in rows if r['status'] == 'ok' and not r['removed_at']), None)
    tested = next((r for r in rows if r['restore_tested_at']), None)
    from .alerts import get_setting
    have = get_setting(conn, f'preupdate.have.{host.lower()}') or []
    return {'installed': TOOL_PATH in have, 'hooks': [h for h, path in (('apt', APT_HOOK), ('pacman', PACMAN_PRE), ('updater', SUDOERS)) if path in have],
            'newest': good, 'last': rows[0] if rows else None, 'verified': bool(good and good['verify_status'] == 'ok'),
            'tested_at': tested['restore_tested_at'] if tested else None, 'kept': sum(1 for r in rows if r['status'] == 'ok' and not r['removed_at'])}


def overview(conn: Conn) -> dict:
    """host -> its Health line, for every host with a policy or a record."""
    hosts = {r[0] for r in conn.all('SELECT host FROM preupdate_policies')} | {r[0] for r in conn.all('SELECT DISTINCT host FROM preupdate_snapshots')}
    return {h: health(conn, h) for h in sorted(hosts)}


def problems(conn: Conn) -> dict:
    """An alert when the newest attempt on a host with snapshots on failed or was skipped, or a verify of its newest snapshot failed."""
    out = {}
    for host, h in overview(conn).items():
        pol = _policy_row(conn, host)
        if pol is not None and not pol['enabled']:
            continue
        last = h['last']
        if last and last['status'] in ('failed', 'skipped') and not last['removed_at']:
            out[f'preupdate:{host}'] = ('preupdate', host, f'No pre-update snapshot on {host}',
                                        f'{last["status"]} before an update ({last["trigger"]}): {last["reason"]}', 'warn')
        elif h['newest'] and h['newest']['verify_status'] == 'failed':
            out[f'preupdate:{host}'] = ('preupdate', host, f'Pre-update snapshot of {host} did not verify', h['newest']['verify_note'], 'warn')
    return out


# ── the way back ────────────────────────────────────────────────────
def _under(path: str, mount: str) -> str:
    """path as seen from the root of the filesystem mounted at mount: /srv/backup/sys under /srv/backup is /sys."""
    if mount == '/':
        return path
    return path[len(mount):] or '/' if path == mount or path.startswith(mount.rstrip('/') + '/') else path


def _dev(uuid: str, dev: str, what: str) -> str:
    return f'/dev/disk/by-uuid/{uuid}' if uuid else (dev or f'<{what}>')


def rsync_restore(rec: dict, det: dict, *, target: str = '/mnt', copy_mount: str = '/copy') -> list[tuple[str, str, list[str]]]:
    """The steps that put a file-level copy back, made from what the copy recorded about itself (its layout): the exact exclusions it was
    taken with, so --delete never removes what the copy left out (the policy's excludes, guest storage, other filesystems below /, and the
    folder the copies are in), and where the copy lives, so the rescue system reads it from where it mounted it, not from the path it had
    on the running host. A copy without a layout gets no --delete at all."""
    q, sid, lay = shlex.quote, rec['id'], (rec.get('detail') or {}).get('layout')
    target = target.rstrip('/') or '/mnt'
    out = [('Boot a rescue system', 'A file-level copy can only be put back while the root is not running: the provider\'s rescue system, a live USB, '
            'or the installer\'s shell. This is the weakest way back: it is slow, and the copy was not atomic.', [])]
    if not lay:
        out.append(('Put the copy back, adding only', 'This copy recorded no layout, so it is not known what it left out: it is put back '
                    'without --delete, which restores every changed file but leaves the files the update added. Mount the root at '
                    f'{target} and the copy where you can read it first.',
                    [f'mount <root device> {q(target)}', f'rsync -aHAX --numeric-ids <the copy>/{sid}/ {q(target)}/']))
        return out
    dest, dmount = lay['dest'], lay['dest_mount'] or '/'
    same = dmount == '/'
    root_dev = _dev(lay.get('root_uuid', ''), lay.get('root_dev', ''), 'root device')
    mounts = [f'mount {q(root_dev)} {q(target)}']
    if same:
        src = f'{target}{dest}/{sid}/'
        where = f'The copy is on the root filesystem itself, in {dest}: once the root is mounted at {target} it is at {target}{dest}.'
    else:
        copy_dev = _dev(lay.get('dest_uuid', ''), lay.get('dest_dev', ''), 'the disk the copy is on')
        rel = _under(dest, dmount)
        src = f'{copy_mount.rstrip("/")}{"" if rel == "/" else rel}/{sid}/'
        where = (f'The copy is on another filesystem ({lay.get("dest_dev") or "?"}, mounted at {dmount} on the running host): mount it read-only '
                 f'at {copy_mount}, where the copy is at {src.rstrip("/")}.')
        mounts += [f'mkdir -p {q(copy_mount)}', f'mount -o ro {q(copy_dev)} {q(copy_mount)}']
    if lay.get('root_dev', '').startswith('/dev/md'):
        mounts.insert(0, 'mdadm --assemble --scan   # the root is software RAID')
    # exactly what the copy left out, and always the folder the copies are in: excluded paths are neither copied nor deleted
    protect = list(dict.fromkeys(lay['excludes'] + ([dest] if same else [])))
    ex = ' '.join(f'--exclude={q(e)}' for e in protect)
    flags = f'-aHAX --numeric-ids --delete {ex} {q(src)} {q(target + "/")}'
    out.append(('Mount the root and the copy', where + f' Device names can differ in a rescue system: the commands use the UUIDs recorded with the copy'
                f' (the root was {lay.get("root_dev") or "?"}). Mount only the root at {target}, not its other filesystems.', mounts))
    out.append(('See what it would delete, then put the copy back',
                '--delete takes off what the update added. It leaves alone exactly what the copy left out, as recorded with it: '
                + ', '.join(protect[:12]) + (f' and {len(protect) - 12} more' if len(protect) > 12 else '') + '. Read the dry run first.',
                [f'rsync --dry-run --itemize-changes {flags} | grep "^\\*deleting" | less', f'rsync {flags}']))
    if lay.get('boot'):
        bex = ' '.join(f'--exclude={q(e)}' for e in lay.get('boot_excludes') or [])
        boot_dev = _dev(lay.get('boot_uuid', ''), lay.get('boot_dev', ''), 'boot device')
        bflags = f'-aHAX --numeric-ids --delete {bex + " " if bex else ""}{q(src + "boot/")} {q(target + "/boot/")}'
        out.append(('Put /boot back', 'The kernels are on a /boot of its own, copied beside the root. What is mounted inside it (an EFI partition) is left alone.',
                    [f'mount {q(boot_dev)} {q(target + "/boot")}', f'rsync --dry-run --itemize-changes {bflags} | grep "^\\*deleting" | less',
                     f'rsync {bflags}']))
    out.append(('Make it bootable', 'Reinstall the boot loader entries from inside the restored system.',
                [f'for d in dev proc sys run; do mount --rbind /$d {q(target)}/$d; done',
                 f'chroot {q(target)} sh -c "proxmox-boot-tool refresh 2>/dev/null || update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg"', 'reboot']))
    return out


def zfs_restore(rec: dict, *, proxmox: bool, target: str = '/mnt') -> list[tuple[str, str, list[str]]]:
    """The ways back to a ZFS snapshot. The first renames the snapshot's clone into the root dataset's own name, so every boot setting
    (bootfs, root=ZFS= on any kernel command line, GRUB's config, proxmox-boot-tool's) stays right with no edit; it needs a rescue system,
    since the running root cannot be renamed. The second boots a clone under a new name from the running system: then the kernel command
    line has to name the clone in both roots, the running one (which writes the boot entries now) and the clone's own (which writes them
    from its first boot on). Debian's GRUB builds root=ZFS= from the root that is mounted, not from bootfs, so for GRUB the clone is named in
    GRUB_CMDLINE_LINUX, which comes later on the line and wins."""
    q, sid, name = shlex.quote, rec['id'], rec['name']
    kernel = rec.get('kernel') or 'the kernel it ran'
    ds = name.split('@')[0]
    pool = ds.split('/')[0]
    day = sid[-15:-7]
    broken, clone = f'{ds}-broken-{day}', f'{ds}-restore-{day}'
    mnt = target.rstrip('/') or '/mnt'
    out = [('Roll back by renaming (from a rescue system: every boot setting stays right)',
            f'Boot a rescue system with ZFS (a Proxmox or Debian live ISO, or the initramfs shell), and do not mount the root. The broken root '
            f'is kept as {broken} to look at; a clone of the snapshot takes the name {ds}, so bootfs, root=ZFS= and the boot loader need no change. '
            'promote makes the clone own the older snapshots, so the broken root can be destroyed later.',
            [f'zpool import -N -f {q(pool)}', f'zfs rename {q(ds)} {q(broken)}',
             f'zfs clone -o mountpoint=/ -o canmount=noauto {q(broken + "@" + sid)} {q(ds)}', f'zfs promote {q(ds)}',
             f'zfs set canmount=noauto {q(broken)}', f'zpool export {q(pool)}', 'reboot'])]
    sed_k = q(f's|root=ZFS=[^ ]*|root=ZFS={clone}|')
    sed_g = q(rf's|^\(GRUB_CMDLINE_LINUX="\)\(root=ZFS=[^ "]* *\)*|\1root=ZFS={clone} |')
    edits = [f'zfs clone -o mountpoint=/ -o canmount=noauto {q(name)} {q(clone)}',
             f'mkdir -p {q(mnt)}', f'mount -t zfs -o zfsutil {q(clone)} {q(mnt)}']
    if proxmox:
        edits += [f'sed -i {sed_k} /etc/kernel/cmdline {q(mnt + "/etc/kernel/cmdline")}',
                  f'sed -i {sed_g} /etc/default/grub {q(mnt + "/etc/default/grub")}',
                  f'umount {q(mnt)}', f'zfs set canmount=noauto {q(ds)}', f'zpool set bootfs={q(clone)} {q(pool)}',
                  'proxmox-boot-tool kernel list', f'proxmox-boot-tool kernel pin {q(rec["kernel"]) if rec.get("kernel") else "<the kernel above>"}',
                  'proxmox-boot-tool refresh']
        text = (f'The kernels are on the ESPs, outside the snapshot, and proxmox-boot-tool writes their entries from the root it runs on. So the '
                f'clone is named in both roots: /etc/kernel/cmdline (systemd-boot) and GRUB_CMDLINE_LINUX in /etc/default/grub (GRUB through '
                f'proxmox-boot-tool). sed saying it cannot read one of them is fine: a host booted by GRUB has no /etc/kernel/cmdline. Keep the kernel '
                f'the snapshot ran ({kernel}) as the one booted. After the first boot of the clone, run proxmox-boot-tool refresh once more from it.')
    else:
        edits += [f'sed -i {sed_g} /etc/default/grub {q(mnt + "/etc/default/grub")}',
                  f'umount {q(mnt)}', f'zfs set canmount=noauto {q(ds)}', f'zpool set bootfs={q(clone)} {q(pool)}',
                  'update-grub || grub-mkconfig -o /boot/grub/grub.cfg']
        text = (f'GRUB writes root=ZFS= from the root that is mounted when update-grub runs, not from bootfs: the clone is named in '
                f'GRUB_CMDLINE_LINUX, in the running root and in the clone, so update-grub from either keeps it. Another boot loader: set '
                f'root=ZFS={clone} on its kernel command line. Boot the kernel the snapshot ran ({kernel}).')
    out.append(('Or roll back by a clone, from the running system (keeps the broken root to look at)',
                f'Makes {clone} from the snapshot and boots it, leaving {ds} as it is. ' + text, edits))
    out.append(('Reboot and check', f'Once {clone} runs well, the old root can be destroyed (after zfs promote), or the clone renamed into its place from a rescue system.',
                ['reboot', f'# later: zfs promote {q(clone)}; zfs destroy -r {q(ds)}   (only once the clone is known good)']))
    out.append(('Or roll back in place', 'From a rescue system only, never on the running root. -r destroys every snapshot newer than this one.',
                [f'zfs rollback -r {q(name)}']))
    return out


def restore_steps(conn: Conn, host: str, sid: str, *, target: str = '/mnt', copy_mount: str = '/copy') -> dict:
    """What a person does to roll this host back to the snapshot, per backend, with the boot side. Nothing here runs anything. target is
    where a rescue system mounts the host's root, copy_mount where it mounts the disk a file-level copy is on (the tests move both)."""
    rec = get_record(conn, host, sid)
    if rec['status'] != 'ok' or rec['removed_at']:
        raise ValueError('only a snapshot that was taken and is still kept can be restored')
    if not name_ok(rec['backend'], rec['name'] or '', rec['id']):     # rows from before the check on ingest
        raise ValueError(f'the snapshot name the host recorded ({_txt(rec["name"], 80)!r}) is not one {rec["backend"]} makes: no steps are built from it')
    det = detect(_inventory(conn, host))
    q, name, b = shlex.quote, rec['name'], rec['backend']
    kernel = rec['kernel'] or 'the kernel it ran'
    steps: list[dict] = []

    def step(title, text, *commands):
        steps.append({'title': title, 'text': text, 'commands': list(commands)})

    step('Before anything', 'Stop or move the guests and services this host runs, and keep a console open (IPMI, the provider\'s KVM or rescue '
         'system) in case it does not come back on the network. A rollback takes the system back, not the data in guest disks or other filesystems.')
    proxmox = det.get('platform', '').startswith('proxmox')
    if b == 'zfs':
        for title, text, cmds in zfs_restore(rec, proxmox=proxmox, target=target):
            step(title, text, *cmds)
    elif b == 'snapper':
        conf, _, pre = name.partition('#')
        post = rec['detail'].get('post') or ''
        step('Undo the package changes (the system still runs)',
             'snapper puts back every file the update changed, between the pre snapshot and its post snapshot (or now, without one).',
             f'snapper -c {q(conf)} list', f'snapper -c {q(conf)} undochange {q(pre + ".." + (post if post.isdigit() else "0"))}')
        step('Or roll the whole root back (it does not boot properly)',
             'snapper makes a writable copy of the snapshot and makes it the default subvolume, so the next boot uses it. The current root stays as a snapshot to look at.',
             f'snapper -c {q(conf)} --ambit classic rollback {q(pre)}', 'reboot')
    elif b == 'btrfs':
        sub, mnt = det.get('subvol') or '/@', target.rstrip('/') or '/mnt'
        dev = det.get('device') or '<the root device>'
        broken = f'{mnt}{sub}.broken-{sid[-15:-7]}'
        step('Swap the root subvolume (from a rescue system, or a live system with btrfs)',
             'The broken root is kept under a new name to look at.',
             f'mount -o subvolid=5 {q(dev)} {q(mnt)}', f'mv {q(mnt + sub)} {q(broken)}',
             f'btrfs subvolume snapshot {q(broken + "/.sf-preupdate/" + sid)} {q(mnt + sub)}', f'umount {q(mnt)}', 'reboot')
    elif b == 'lvm':
        step('Merge the snapshot back into the root LV', 'A merge into the running root starts at the next activation, so it happens on the reboot. '
             'The snapshot is used up by the merge; the broken state is not kept.', f'lvs {q(name)}', f'lvconvert --merge {q(name)}', 'reboot')
    elif b == 'rsync':
        for t, text, cmds in rsync_restore(rec, det, target=target, copy_mount=copy_mount):
            step(t, text, *cmds)
    if det.get('esp') and b != 'zfs':
        step('The boot side', f'This host keeps kernels on an EFI partition ({det["esp"]}), which no root snapshot holds. If the rolled back root '
             f'has no modules for the kernel on it, boot the kernel the snapshot ran ({kernel}), or reinstall that kernel package from the restored root.')
    step('Afterwards', 'Mark the restore as tested on this page when it worked, so the Health line says so. The update that broke it will come '
         'back at the next update: hold the package that broke it (apt-mark hold, or IgnorePkg in pacman.conf) until it is fixed.')
    return {'host': host, 'snapshot': rec, 'backend': b, 'atomic': rec['atomic'], 'steps': steps}


def host_report(conn: Conn, host: str) -> dict:
    """GET /api/hosts/<host>/preupdate: the plan, the Health line and the records."""
    host = deploy.canonical(conn, host)
    if not conn.scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': host}):
        raise LookupError(f'{host} has not been scanned')
    p = plan(conn, host)
    blocked = [b['text'] for b in preflight.blockers(conn, [host], KIND)]
    return {**p, 'health': health(conn, host), 'records': records(conn, host), 'ready': deploy.ready(conn, host), 'blocked': blocked}
