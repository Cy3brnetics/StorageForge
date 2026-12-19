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
from .remote import REFUSE_APPLIANCE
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
            'excludes': [], 'quiesce': [], 'block': False, 'hooks': list(HOOKS), 'sudo_user': ''}
_PATH = re.compile(r'/[A-Za-z0-9._/@+-]{0,250}')
_UNIT = re.compile(r'[A-Za-z0-9@._:-]{1,100}\.service')
_USER = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
_DATASET = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,250}')
_LVNAME = re.compile(r'[A-Za-z0-9+_.][A-Za-z0-9+_.-]{0,126}')
_SNAPPER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}')
_SNAP_ID = re.compile(r'sf-preupdate-\d{8}-\d{6}')
_RELEASE = re.compile(r'v?[0-9A-Za-z][0-9A-Za-z._-]{0,40}')


# ── which backend the root filesystem calls for ─────────────────────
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
                return {'vg': vg, 'lv': lv, 'segtype': row.get('segtype') or '', 'size': int(row['lv_size']) if str(row.get('lv_size', '')).isdigit() else None}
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
                              sudo_user, updated_at, updated_by FROM preupdate_policies WHERE host = :h""", {'h': host})
    if not rows:
        return None
    e, b, k, a, f, d, ex, q, bl, hk, su, at, by = rows[0]
    return {'enabled': bool(e), 'backend': b, 'keep_last': k, 'max_age_days': a, 'min_free_pct': f, 'copy_dest': d, 'excludes': loads(ex) or [],
            'quiesce': loads(q) or [], 'block': bool(bl), 'hooks': loads(hk) or [], 'sudo_user': su, 'updated_at': at, 'updated_by': by}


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
            'block': bool(body.get('block')), 'hooks': [h for h in HOOKS if h in hooks], 'sudo_user': user}


def save_policy(conn: Conn, host: str, body: dict, actor: str) -> dict:
    p = clean_policy(body)
    now = int(time.time())
    vals = {'h': host, 'e': int(p['enabled']), 'b': p['backend'], 'k': p['keep_last'], 'a': p['max_age_days'], 'f': p['min_free_pct'],
            'd': p['copy_dest'], 'ex': json.dumps(p['excludes']), 'q': json.dumps(p['quiesce']), 'bl': int(p['block']),
            'hk': json.dumps(p['hooks']), 'su': p['sudo_user'], 't': now, 'by': actor}
    with conn.tx():
        conn.execute('DELETE FROM preupdate_policies WHERE host = :h', {'h': host})
        conn.execute("""INSERT INTO preupdate_policies (host, enabled, backend, keep_last, max_age_days, min_free_pct, copy_dest, excludes_json,
                                                       quiesce_json, block, hooks_json, sudo_user, updated_at, updated_by)
                        VALUES (:h, :e, :b, :k, :a, :f, :d, :ex, :q, :bl, :hk, :su, :t, :by)""", vals)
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
    return {'host': host, 'detected': det, 'policy': pol, 'backend': backend if det['backend'] else None,
            'atomic': ATOMIC.get(backend or '', False), 'hooks': hooks, 'problems': problems}


def digest(conn: Conn, host: str) -> str:
    """What a dry run of this host's deploy described: an apply of anything else is refused as stale."""
    p = plan(conn, host)
    keep = {k: v for k, v in p['policy'].items() if k not in ('updated_at', 'updated_by', 'saved')}
    det = {k: v for k, v in p['detected'].items() if k != 'notes'}
    return hashlib.sha256(json.dumps([keep, det, p['backend'], p['hooks'], hashlib.sha256(TOOL.encode()).hexdigest()], sort_keys=True).encode()).hexdigest()


# ── what goes on the host ───────────────────────────────────────────
TOOL = r"""#!/bin/bash
# Written by StorageForge (preupdate.py): a snapshot of this host's root filesystem right before its packages change.
#   sf-preupdate pre TRIGGER [--release R] [--require]   before an update; pacman's hook gives the package names on stdin
#   sf-preupdate post TRIGGER                            after it: snapper's post snapshot, and the time the update ended
#   sf-preupdate verify [ID]                             check that the newest good snapshot (or ID) can be read back as a root
#   sf-preupdate prune                                   apply the retention now
#   sf-preupdate status                                  the configuration and the snapshots kept
# Without SF_BLOCK=1 (or --require) it never stops an update: a snapshot it cannot take is recorded as skipped or failed, and the update
# goes on. It only ever removes snapshots it made itself, each listed in its state folder. It never rolls anything back.
set -uo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 022
CONF=@CONF@
STATE=@STATE@
REC=$STATE/records.jsonl
SNAPS=$STATE/snaps
SF_ENABLED=1 SF_BACKEND= SF_ROOT_FSTYPE= SF_ZFS_DATASET= SF_SNAPPER_CONFIG= SF_LVM_VG= SF_LVM_LV= SF_LVM_THIN=1 SF_LVM_COW_PCT=20
SF_COPY_DEST= SF_KEEP=3 SF_MAX_AGE_DAYS=30 SF_MIN_FREE_PCT=15 SF_BLOCK=0 SF_DEDUPE_MIN=10
SF_EXCLUDES=() SF_QUIESCE=() SF_SKIP_DIRS=() SF_SKIP_FILES=()
say() { printf 'sf-preupdate: %s\n' "$*" >&2; }
[[ -r $CONF ]] || { say "no $CONF: nothing to do"; exit 0; }
# the config is read as root: only a file root owns and nobody else can write
if [[ $(stat -c %u -- "$CONF") != 0 ]] || (( (8#$(stat -c %a -- "$CONF")) & 8#022 )); then say "$CONF is not root's alone: not reading it"; exit 0; fi
. "$CONF"
install -d -m 0755 "$STATE" "$SNAPS" /run/sf-preupdate 2>/dev/null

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
    *) apt list --upgradable 2>/dev/null | sed -n 's|^\([^/ ]*\)/.*|\1|p' ;;
  esac | head -n 500
}

# ── the root, and room for a snapshot ──
WHY=
check_root() {
  local fs src
  fs=$(findmnt -no FSTYPE / 2>/dev/null) src=$(findmnt -no SOURCE / 2>/dev/null)
  if [[ $fs != "$SF_ROOT_FSTYPE" ]]; then WHY="the root filesystem is ${fs:-unknown} now, not $SF_ROOT_FSTYPE as when this was set up: deploy the pre-update snapshots again"; return 1; fi
  case $SF_BACKEND in
    zfs) [[ $src == "$SF_ZFS_DATASET" ]] || { WHY="the root is $src now, not $SF_ZFS_DATASET: deploy the pre-update snapshots again"; return 1; } ;;
    lvm) lvs "$SF_LVM_VG/$SF_LVM_LV" >/dev/null 2>&1 || { WHY="no LV $SF_LVM_VG/$SF_LVM_LV here: deploy the pre-update snapshots again"; return 1; } ;;
    snapper) command -v snapper >/dev/null || { WHY='snapper is not installed'; return 1; } ;;
    rsync) command -v rsync >/dev/null || { WHY='rsync is not installed'; return 1; }
           [[ -n $SF_COPY_DEST ]] || { WHY='no folder is set for the copy'; return 1; } ;;
  esac
  return 0
}
free_pct() { df -P -- "$1" 2>/dev/null | awk 'NR == 2 {sub(/%/, "", $5); print 100 - $5}'; }
room() { # sets WHY and fails when the snapshot would leave less than SF_MIN_FREE_PCT free
  local size free used pct pool data meta vgfree lvsize need dest
  case $SF_BACKEND in
    zfs) pool=${SF_ZFS_DATASET%%/*}; read -r size free < <(zpool list -Hp -o size,free "$pool" 2>/dev/null)
         size=$(num "$size") free=$(num "$free"); ((size)) || { WHY="zpool $pool did not answer"; return 1; }
         pct=$((free * 100 / size)) ;;
    snapper|btrfs) pct=$(free_pct /) ;;
    lvm) if ((SF_LVM_THIN)); then
           pool=$(lvs --noheadings -o pool_lv "$SF_LVM_VG/$SF_LVM_LV" 2>/dev/null | tr -d ' ')
           read -r data meta < <(lvs --noheadings -o data_percent,metadata_percent "$SF_LVM_VG/$pool" 2>/dev/null | tr ',' '.')
           pct=$(awk -v d="${data:-100}" -v m="${meta:-100}" 'BEGIN {u = d > m ? d : m; printf "%d", 100 - u}')
         else
           vgfree=$(num "$(vgs --noheadings --units b --nosuffix -o vg_free "$SF_LVM_VG" 2>/dev/null | tr -d ' ')")
           lvsize=$(num "$(lvs --noheadings --units b --nosuffix -o lv_size "$SF_LVM_VG/$SF_LVM_LV" 2>/dev/null | tr -d ' ')")
           need=$((lvsize * SF_LVM_COW_PCT / 100))
           ((vgfree >= need)) || { WHY="volume group $SF_LVM_VG has $vgfree bytes free, and a snapshot of $SF_LVM_LV takes $need"; return 1; }
           pct=100
         fi ;;
    rsync) dest=$SF_COPY_DEST; [[ -d $dest ]] || dest=$(dirname -- "$dest")
           pct=$(free_pct "$dest")
           if ! ls -d "$SF_COPY_DEST"/sf-preupdate-*[0-9] >/dev/null 2>&1; then     # the first copy is the whole root
             used=$(df -P -B1 / | awk 'NR == 2 {print $3}') free=$(df -P -B1 -- "$dest" | awk 'NR == 2 {print $4}')
             (($(num "$free") > $(num "$used"))) || { WHY="$dest has $free bytes free, and a first copy of / takes about $used"; return 1; }
           fi ;;
  esac
  pct=$(num "$pct")
  ((pct >= SF_MIN_FREE_PCT)) || { WHY="only $pct% free where the snapshot goes, and the policy keeps $SF_MIN_FREE_PCT% free"; return 1; }
  return 0
}

# ── taking one ──
NAME= DETAIL= BYTES=null
take_zfs() { zfs snapshot -- "$SF_ZFS_DATASET@$1" && NAME=$SF_ZFS_DATASET@$1; }
take_snapper() {
  local n
  n=$(snapper -c "$SF_SNAPPER_CONFIG" create --type pre --print-number --description "storageforge pre-update ($2)" --userdata "storageforge=$1" 2>&1) || { printf '%s\n' "$n"; return 1; }
  [[ $n =~ ^[0-9]+$ ]] || { printf 'snapper said: %s\n' "$n"; return 1; }
  NAME=$SF_SNAPPER_CONFIG#$n DETAIL=$n
}
take_btrfs() { install -d -m 0700 /.sf-preupdate && btrfs subvolume snapshot -r / "/.sf-preupdate/$1" && NAME=/.sf-preupdate/$1; }
take_lvm() {
  local size=()
  ((SF_LVM_THIN)) || size=(-l "${SF_LVM_COW_PCT}%ORIGIN")
  lvcreate -q -s ${size[@]+"${size[@]}"} -n "$1" --addtag storageforge-preupdate "$SF_LVM_VG/$SF_LVM_LV" && NAME=$SF_LVM_VG/$1
}
QUIESCED=()
unquiesce() { local u; for u in ${QUIESCED[@]+"${QUIESCED[@]}"}; do systemctl start -- "$u" 2>&1 || say "could not start $u again"; done; QUIESCED=(); }
take_rsync() {
  local id=$1 dest=$SF_COPY_DEST prev= ex=() e u rc fs
  install -d -m 0700 -- "$dest" || return 1
  fs=$(findmnt -no FSTYPE --target "$dest" 2>/dev/null)
  case $fs in @NOT_FOR_COPY@) printf '%s is on %s, which keeps no owners or hard links: a copy of the system cannot go there\n' "$dest" "$fs"; return 1 ;; esac
  prev=$(ls -1d "$dest"/sf-preupdate-*[0-9] 2>/dev/null | sort | tail -n 1)
  for e in "${SF_SKIP_DIRS[@]}"; do ex+=(--exclude="$e/*"); done
  for e in "${SF_SKIP_FILES[@]}" ${SF_EXCLUDES[@]+"${SF_EXCLUDES[@]}"} "$dest"; do ex+=(--exclude="$e"); done
  for u in ${SF_QUIESCE[@]+"${SF_QUIESCE[@]}"}; do
    systemctl is-active --quiet -- "$u" && systemctl stop -- "$u" && QUIESCED+=("$u")
  done
  trap unquiesce EXIT
  sync
  rsync -aHAXx --numeric-ids --delete ${prev:+--link-dest="$prev"} "${ex[@]}" / "$dest/$id.part/"; rc=$?
  if ((rc == 0 || rc == 24)) && mountpoint -q /boot; then      # a /boot of its own holds the kernels: copied beside the root
    rsync -aHAXx --numeric-ids --delete ${prev:+--link-dest="$prev/boot"} /boot/ "$dest/$id.part/boot/"; rc=$?
  fi
  unquiesce; trap - EXIT
  ((rc == 0 || rc == 24)) || { rm -rf --one-file-system -- "$dest/$id.part"; return 1; }     # 24: files vanished while copied
  mv -- "$dest/$id.part" "$dest/$id" && NAME=$dest/$id
}

cmd_pre() {
  local trigger=${1:-manual} release= require=$SF_BLOCK id out log pkgs=() cmd= kernel stamp= atomic=true
  shift || true
  while (($#)); do
    case $1 in --release) release=${2:-}; shift 2 || shift ;; --require) require=1; shift ;; *) say "unknown argument $1"; exit 2 ;; esac
  done
  [[ $trigger =~ ^(@TRIGGERS@)$ ]] || { say "unknown trigger $trigger"; exit 2; }
  [[ -z $release || $release =~ ^@RELEASE@$ ]] || { say 'bad release name'; exit 2; }
  ((SF_ENABLED)) || exit 0
  exec 8>/run/sf-preupdate/lock; flock -w 900 8 || { say 'another snapshot is being taken'; ((require)) && exit 1; exit 0; }
  if [[ $trigger == apt ]]; then         # apt calls this before each dpkg run: one snapshot per apt run
    apt_run; stamp=/run/sf-preupdate/apt-$APT_PID-$(stat -c %Y "/proc/$APT_PID" 2>/dev/null)
    [[ -e $stamp ]] && exit 0
    cmd=$APT_CMD; mapfile -t pkgs < <(apt_packages)
  elif [[ $trigger == pacman && ! -t 0 ]]; then
    mapfile -t pkgs < <(head -n 500 | tr -cd 'A-Za-z0-9@._+\n-')
  fi
  # one taken moments ago covers this update too: the System updates deploy takes one, then apt's hook is called
  if [[ -n $(find "$SNAPS" -maxdepth 1 -type f -name 'sf-preupdate-*' -mmin "-$SF_DEDUPE_MIN" 2>/dev/null | head -n 1) ]]; then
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
    record "$id" skipped "$WHY" "$more"; say "no snapshot: $WHY"; ((require)) && exit 1; exit 0
  fi
  say "taking $id of / ($SF_BACKEND) before the update ($trigger)"
  log=$(mktemp /run/sf-preupdate/take.XXXXXX) || exit 0
  if ! take_"$SF_BACKEND" "$id" "$trigger" >"$log" 2>&1 || [[ -z $NAME ]]; then     # in this shell: it sets NAME and DETAIL
    out=$(tail -n 3 "$log"); rm -f "$log"
    record "$id" failed "${out:-the snapshot command failed}" "$more"; say "the snapshot failed: $out"
    ((require)) && exit 1; exit 0
  fi
  rm -f "$log"
  printf '%s\t%s\t%s\t%s\t\n' "$SF_BACKEND" "$NAME" "$(date +%s)" "$DETAIL" >"$SNAPS/$id"
  record "$id" ok '' "$more,\"name\":$(js "$NAME"),\"bytes\":$BYTES,\"pre\":$(js "$DETAIL")"
  [[ -n $stamp ]] && : >"$stamp"
  say "took $NAME"
  cmd_prune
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
    n=$(snapper -c "$SF_SNAPPER_CONFIG" create --type post --pre-number "$pre" --print-number --description "storageforge post-update ($trigger)" --userdata "storageforge=$id" 2>/dev/null) || n=
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$backend" "$name" "$at" "$pre" "${n:-done}" >"$f"
  record "$id" post '' ",\"trigger\":$(js "$trigger"),\"post\":$(js "${n:-}")"
  exit 0
}

remove_one() { # id: take one snapshot this tool made off the host
  local id=$1 f=$SNAPS/$1 backend name at pre post
  IFS=$'\t' read -r backend name at pre post <"$f" || return 1
  case $backend in
    zfs) [[ $name == *@"$id" ]] && zfs destroy -- "$name" ;;
    snapper) [[ $pre =~ ^[0-9]+$ ]] && snapper -c "${name%%#*}" delete "$pre" ${post:+$([[ $post =~ ^[0-9]+$ ]] && echo "$post")} ;;
    btrfs) [[ $name == /.sf-preupdate/"$id" ]] && btrfs subvolume delete -- "$name" >/dev/null ;;
    lvm) [[ $name == */"$id" ]] && lvremove -q -y -- "$name" ;;
    rsync) [[ $name == */"$id" && -d $name ]] && rm -rf --one-file-system -- "$name" ;;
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
    [[ -f /$f && $(stat -c %Y -- "/$f") -le $at ]] || continue
    n=$((n + 1))
    [[ $(sha256sum <"/$f") == "$(sha256sum <"$r/$f")" ]] || bad=$((bad + 1))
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
  mnt=$(mktemp -d /run/sf-preupdate/verify.XXXXXX)
  case $backend in
    zfs) mount -t zfs -o ro -- "$name" "$mnt" 2>/dev/null && r=$mnt ;;
    snapper) sub=$(sed -n 's/^SUBVOLUME="\(.*\)"$/\1/p' "/etc/snapper/configs/${name%%#*}" 2>/dev/null)
             r=${sub%/}/.snapshots/$pre/snapshot; [[ -d $r ]] || r= ;;
    btrfs) [[ -d $name ]] && r=$name ;;
    lvm) lvchange -q -ay -K -- "$name" 2>/dev/null
         case $SF_ROOT_FSTYPE in xfs) mount -o ro,nouuid,norecovery -- "/dev/$name" "$mnt" ;; *) mount -o ro,noload -- "/dev/$name" "$mnt" ;; esac 2>/dev/null && r=$mnt ;;
    rsync) [[ -d $name ]] && r=$name ;;
  esac
  if [[ -z $r ]]; then WHY="could not open $name read-only"; rc=1
  elif ! check_tree "$r" "$(num "$at")"; then rc=1; fi
  mountpoint -q "$mnt" && umount -- "$mnt"
  [[ $backend == lvm ]] && ((SF_LVM_THIN)) && lvchange -q -an -- "$name" 2>/dev/null
  rmdir -- "$mnt" 2>/dev/null
  if ((rc)); then record "$id" verify-failed "$WHY"; say "verify of $id FAILED: $WHY"; exit 1; fi
  record "$id" verified "$WHY"; say "verified $id: $WHY"; exit 0
}

cmd_status() {
  printf 'backend %s\nroot %s %s\nkeep %s for %s days, %s%% free kept\n' "$SF_BACKEND" "$SF_ROOT_FSTYPE" "$(findmnt -no SOURCE /)" "$SF_KEEP" "$SF_MAX_AGE_DAYS" "$SF_MIN_FREE_PCT"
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
             f'SF_BLOCK={int(pol["block"])}']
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
section "Pre-update snapshots on $(uname -n)"
info "root: $(findmnt -no FSTYPE,SOURCE / 2>/dev/null | tr -s ' ')"
"""


def script(p: dict, *, remove: bool = False) -> str:
    """The deploy script for one host: report says what it would write, --apply writes it; --run then takes a snapshot, --verify checks the newest."""
    q = shlex.quote
    out = [REFUSE_APPLIANCE, HELPERS, BODY]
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
        out.append('finished\n')
        return ''.join(out)
    if p['problems']:
        out.append(''.join(f'conflict {q(t)}\n' for t in p['problems']) + 'exit 1\n')
        return ''.join(out)
    for path, mode, text in files:
        out.append(f'put {q(path)} {mode} {q(_b64(text))}\n')
    for path, want in ((APT_HOOK, 'apt'), (PACMAN_PRE, 'pacman'), (PACMAN_POST, 'pacman')):
        if want not in hooks:
            out.append(f'gone {q(path)}\n')
    if sudo_user:
        line = f'# Written by StorageForge (preupdate.py): storageforge-update apply takes a pre-update snapshot first\n{sudo_user} ALL=(root) NOPASSWD: {TOOL_PATH} pre storageforge *\n'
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
    out.append(f"""if ((APPLY && RUN)); then {TOOL_PATH} pre manual --require && ok 'took a snapshot now' || conflict 'the snapshot failed: see above'; fi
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
    """The @@preupdate section: {records: [dict], have: [path]}."""
    from .confirm import jsonl_dicts
    have = [l[5:].strip() for l in (text or '').splitlines() if l.startswith('HAVE /')]
    return {'records': list(jsonl_dicts('\n'.join(l for l in (text or '').splitlines() if l.startswith('{')))), 'have': have}


def _txt(v, limit=500) -> str:
    return re.sub(r'[\x00-\x1f\x7f]', ' ', str(v if v is not None else ''))[:limit]


def _num(v) -> int | None:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if 0 <= n < 1 << 62 else None


def ingest(conn: Conn, host: str, text: str) -> int:
    """Records a scan read from the host, into preupdate_snapshots. Each record is one event of one snapshot (taken, skipped, post,
    verified, removed); the row keeps them all. Returns how many events changed a row."""
    got = parse_scan(text)
    from .alerts import get_setting, set_setting
    have = [h for h in got['have'] if h in SCANNED]
    if have != (get_setting(conn, f'preupdate.have.{host.lower()}') or []):
        set_setting(conn, f'preupdate.have.{host.lower()}', have, 'scan')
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
            conn.execute("""INSERT INTO preupdate_snapshots (host, snap_id, backend, name, trigger_by, created_at, status, reason, packages_json, command,
                                                            before_release, kernel, size_bytes, atomic, detail_json, seen_at)
                            VALUES (:h, :s, :b, :n, :tr, :at, :st, :re, :pk, :c, :rel, :k, :sz, :a, :d, :now)""",
                         {'h': host, 's': sid, 'b': _txt(r.get('backend'), 20), 'n': _txt(r.get('name'), 300), 'tr': _txt(r.get('trigger'), 20), 'at': at,
                          'st': status, 're': _txt(r.get('reason')), 'pk': json.dumps(pk), 'c': _txt(r.get('command'), 300),
                          'rel': _txt(r.get('release'), 60), 'k': _txt(r.get('kernel'), 100), 'sz': _num(r.get('bytes')),
                          'a': 0 if r.get('atomic') is False else 1, 'd': json.dumps({'pre': _txt(r.get('pre'), 20)}), 'now': now})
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
def restore_steps(conn: Conn, host: str, sid: str) -> dict:
    """What a person does to roll this host back to the snapshot, per backend, with the boot side. Nothing here runs anything."""
    rec = get_record(conn, host, sid)
    if rec['status'] != 'ok' or rec['removed_at']:
        raise ValueError('only a snapshot that was taken and is still kept can be restored')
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
        ds = name.split('@')[0]
        clone = f'{ds}-restore-{sid[-15:-7]}'
        step('Roll back by a clone (keeps the broken root to look at)',
             'Make a new root from the snapshot and boot it, leaving the current root as it is. This can be done from the running system '
             'if it still starts, or from a rescue system with ZFS after `zpool import -N -R /mnt ' + ds.split('/')[0] + '`.',
             f'zfs clone -o mountpoint=/ -o canmount=noauto {q(name)} {q(clone)}',
             f'zfs set canmount=noauto {q(ds)}', f'zpool set bootfs={q(clone)} {q(ds.split("/")[0])}')
        if proxmox:
            step('Point the boot entries at it (Proxmox, systemd-boot or GRUB through proxmox-boot-tool)',
                 f'The kernels are on the ESPs, outside the snapshot. Keep the kernel the snapshot ran ({kernel}) as the one booted.',
                 "sed -i 's|root=ZFS=[^ ]*|root=ZFS=" + clone + "|' /etc/kernel/cmdline", 'proxmox-boot-tool kernel list',
                 f'proxmox-boot-tool kernel pin {q(rec["kernel"]) if rec["kernel"] else "<the kernel above>"}', 'proxmox-boot-tool refresh')
        else:
            step('Point the boot loader at it', f'Set root=ZFS={clone} on the kernel command line (GRUB: update-grub reads bootfs), and '
                 f'boot the kernel the snapshot ran ({kernel}).', 'update-grub || grub-mkconfig -o /boot/grub/grub.cfg')
        step('Reboot and check', 'Once it runs well, the old root can be destroyed, or rolled back in place and the clone promoted.',
             'reboot', f'# later: zfs destroy -r {q(ds)}   (only once the clone is known good, and after zfs promote {q(clone)})')
        step('Or roll back in place', 'From a rescue system only, never on the running root. -r destroys every snapshot newer than this one.',
             f'zfs rollback -r {q(name)}')
    elif b == 'snapper':
        conf, _, pre = name.partition('#')
        post = rec['detail'].get('post') or ''
        step('Undo the package changes (the system still runs)',
             'snapper puts back every file the update changed, between the pre snapshot and its post snapshot (or now, without one).',
             f'snapper -c {q(conf)} list', f'snapper -c {q(conf)} undochange {pre}..{post or "0"}')
        step('Or roll the whole root back (it does not boot properly)',
             'snapper makes a writable copy of the snapshot and makes it the default subvolume, so the next boot uses it. The current root stays as a snapshot to look at.',
             f'snapper -c {q(conf)} --ambit classic rollback {pre}', 'reboot')
    elif b == 'btrfs':
        sub = det.get('subvol') or '/@'
        dev = det.get('device') or '<the root device>'
        step('Swap the root subvolume (from a rescue system, or a live system with btrfs)',
             'The broken root is kept under a new name to look at.',
             f'mount -o subvolid=5 {q(dev)} /mnt', f'mv /mnt{sub} /mnt{sub}.broken-{sid[-15:-7]}',
             f'btrfs subvolume snapshot /mnt{sub}.broken-{sid[-15:-7]}/.sf-preupdate/{sid} /mnt{sub}', 'umount /mnt', 'reboot')
    elif b == 'lvm':
        step('Merge the snapshot back into the root LV', 'A merge into the running root starts at the next activation, so it happens on the reboot. '
             'The snapshot is used up by the merge; the broken state is not kept.', f'lvs {q(name)}', f'lvconvert --merge {q(name)}', 'reboot')
    elif b == 'rsync':
        excludes = ' '.join(f'--exclude={q(d + "/*")}' for d in COPY_SKIP_DIRS)
        step('Boot a rescue system', 'A file-level copy can only be put back while the root is not running: the provider\'s rescue system, a live USB, '
             'or the installer\'s shell. This is the weakest way back: it is slow, and the copy was not atomic.')
        step('Put the copy back', 'Mount the root (and /boot, if it is its own) and the disk the copy is on. --delete takes off what the update '
             'added; what the copy left out (guest storage, caches) is left alone.',
             'mount <root device> /mnt', 'mount <copy disk> /copy   # if it is not on the root disk',
             f'rsync -aHAX --numeric-ids --delete {excludes} {q(name + "/")} /mnt/')
        if det.get('boot_separate'):
            step('Put /boot back', 'The kernels are on a /boot of its own, copied beside the root.', 'mount <boot device> /mnt/boot',
                 f'rsync -aHAX --numeric-ids --delete {q(name + "/boot/")} /mnt/boot/')
        step('Make it bootable', 'Reinstall the boot loader entries from inside the restored system.',
             'for d in dev proc sys run; do mount --rbind /$d /mnt/$d; done',
             'chroot /mnt sh -c "proxmox-boot-tool refresh 2>/dev/null || update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg"', 'reboot')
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
