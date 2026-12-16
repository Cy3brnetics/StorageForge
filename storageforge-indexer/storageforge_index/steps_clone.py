"""Plan steps that copy one host onto another (docs/host-migration.md): the packages of another host.

`packages` runs on the host it is staged for, with the package list of another host's last scan. It is pkglist.py's
script, carried inside the change script as base64 when the script is written, so it reports first, installs with the
same package manager only, never removes a package, and never adds a source. The check compares both hosts' lists when
both have been scanned.
"""
from __future__ import annotations

import base64
import re
import shlex

from . import changes, pkglist
from .changes import F

changes.CHECKS['names'] = re.compile(r'[A-Za-z0-9][A-Za-z0-9+._@:~-]{0,199}(,[A-Za-z0-9][A-Za-z0-9+._@:~-]{0,199}){0,499}')

FIELDS = [
    F('from_host', 'host', 'Install the packages of', required=True, placeholder='web-01'),
    F('skip', 'names', 'Leave out these packages', placeholder='steam,nvidia-dkms'),
    F('apps', 'bool', 'Flatpak and Snap apps too', default=True),
    F('also', 'names', 'And these, which later steps need', placeholder='parted,mdadm', added=True),
]
ARGS = ('from_host', 'skip', 'apps', 'also')

BASH = r"""
t_packages() { local from=$1 skip=$2 apps=$3 also=$4 body=$5 f rc=0 out s args=()
  ((APPLY)) || PLANNED_TOOLS+=" ${also//,/ }"     # a report: later steps that need these find them planned
  [[ -n $body ]] || { conflict "$from has no package list: scan it again with this version of StorageForge"; return 0; }
  f=$(mktemp) || { conflict "could not make a temporary file"; return 0; }
  if ! base64 -d <<<"$body" >"$f" 2>/dev/null; then rm -f "$f"; conflict "the package script inside this one is damaged"; return 0; fi
  ((APPLY)) && args+=(--apply)
  [[ -n $apps ]] || args+=(--no-apps)
  for s in ${skip//,/ }; do args+=(--skip "$s"); done
  out=$(bash "$f" "${args[@]+"${args[@]}"}" 2>&1) || rc=$?
  rm -f "$f"
  sed 's/^/    /' <<<"$out"
  if ((rc)); then conflict "the packages of $from: problems above"
  elif ((APPLY)) && grep -q 'missing' <<<"$out"; then missing "the packages of $from are installed, less some this host cannot have (above)"
  elif ((APPLY)); then ok "the packages of $from are installed"
  elif grep -q 'missing' <<<"$out"; then missing "would install the packages of $from that this host lacks (above)"
  else ok "this host has the packages of $from"; fi
}
"""


def _script_for(conn, t) -> str:
    try:
        pk = pkglist.for_host(conn, t['params']['from_host'])
    except LookupError:
        return ''
    also = [x for x in (t['params'].get('also') or '').split(',') if x]
    return pkglist.script(pk, pk['host'], pk.get('collected_at') or '', also=also, conn=conn) if pk else ''


def _args(conn, t) -> list[str]:
    text = _script_for(conn, t)
    return [base64.b64encode(text.encode()).decode() if text else '']


def _check(conn, c, h, p, say):
    try:
        src = pkglist.for_host(conn, p['from_host'])
    except LookupError:
        say('crit', f'{p["from_host"]} has not been scanned')
        return
    if not src:
        say('crit', f'{src and src["host"] or p["from_host"]} has no package list: scan it again with this version')
        return
    if not src.get('complete'):
        say('warn', f'the package list of {src["host"]} was cut short in its last scan')
    if src['basis'] != 'manual':
        say('warn', f'{src["host"]} could not say which packages were installed on purpose, so this is every package it has')
    try:
        here = pkglist.for_host(conn, h['name'])
    except LookupError:
        here = None
    skip = set(filter(None, (p['skip'] or '').split(',')))
    if not here:
        say('note', f'{h["name"]} has no package list yet: the script finds what it lacks when it runs')
        return
    if src.get('arch') and here.get('arch') and src['arch'] != here['arch']:
        say('warn', f'{src["host"]} is {src["arch"]} and {h["name"]} {here["arch"]}: packages come by name, built for {here["arch"]}. '
                    'Programs not from a package (in /usr/local, /opt or a home folder) and container images built for '
                    f'{src["arch"]} will not run there')
    need, has = src.get('needs_level'), here.get('cpu_level')
    if need and here.get('arch') in (None, 'amd64') and has and has < need:
        say('crit', f'the packages of {src["host"]} are built for x86-64-v{need}, and {h["name"]} runs x86-64-v{has}: they would not start. '
                    'Copy onto a newer CPU, or give the VM the CPU of its host (host-passthrough)')
    elif need and not has:
        say('note', f'the packages of {src["host"]} are built for x86-64-v{need}: the script checks the CPU of {h["name"]} when it runs')
    cmp = pkglist.compare(src, here)
    if not cmp['comparable']:
        say('crit', f'{src["host"]} uses {src.get("pm")} and {h["name"]} {here.get("pm")}: package names differ, so nothing would be installed')
        return
    if not cmp['same_distro']:
        say('warn', f'{src["host"]} is {src.get("distro")} {src.get("version") or ""} and {h["name"]} {here.get("distro")} {here.get("version") or ""}: '
                    'some names may not exist there, and each is reported')
    want = [n for n in cmp['only_a'] if n not in skip]
    # the scans list what each host installed on purpose: a name the target has as a dependency counts as missing here,
    # and the script, which reads every installed package, finds it there
    say('ok' if not want else 'note', f'{h["name"]} has all {cmp["both"]} of them' if not want else
        f'{len(want)} not installed on purpose on {h["name"]} (the script checks every installed package when it runs): '
        f'{", ".join(want[:12])}{" …" if len(want) > 12 else ""}')
    if src.get('foreign'):
        say('note', f'{len(src["foreign"])} came from no package source (the AUR, or a file) and are listed, not installed')
    if src.get('repos'):
        say('note', 'package sources are listed in the script, never added: add any the target lacks first')
    say('note', 'never removes a package to make room for another')


def _ansible(t, conn):
    q = shlex.quote
    p = t['params']
    text = _script_for(conn, t) if conn is not None else ''
    args = ' '.join(['--apply'] + ([] if p['apps'] else ['--no-apps']) + [f'--skip {q(s)}' for s in filter(None, (p['skip'] or '').split(','))])
    return changes.shell_task(t, f"bash -s -- {args} <<'SF_PACKAGES'\n{text}\nSF_PACKAGES\n", changed='installed')


changes.register('packages', {'group': 'Software', 'label': 'Install the packages of another host', 'fields': FIELDS,
    'help': 'What that host was given on purpose, from its last scan, with the same package manager. Reports first, never removes a package, never adds a source.'},
    ARGS, lambda p: f'Packages of {p["from_host"]}' + (f', less {p["skip"]}' if p['skip'] else ''), _check, _ansible, args_of=_args)
changes.EXTRA_BASH.append(BASH)


# ── accounts and config files, from another host's config history (hostconfig.py) ─────────────────────────────
import re as _re

from . import hostconfig, reinstall

# the account functions of the reinstall script, word for word: one way of adding an account, and one set of refusals
_HELPERS = '\n'.join(_re.search(rf'^{fn}\(\) \{{.*?^\}}$', reinstall.BODY, _re.M | _re.S)[0] for fn in ('group_on', 'user_on', 'member_on', 'home_on'))
_SAFE_PATH = _re.compile(r'/[A-Za-z0-9._/@+-]{0,250}')
SHARE_FILE = _re.compile(r'/etc/(exports|exports\.d/[\w.-]+\.exports|samba/[\w.-]+\.conf|hosts|timezone|locale\.conf|vconsole\.conf|sysctl\.d/[\w.-]+\.conf|udev/rules\.d/[\w.-]+\.rules)')


def _record(conn, host):
    try:
        return hostconfig.build(conn, host)
    except LookupError:
        return None


def _account_lines(rec: dict) -> list[str]:
    acc = (rec or {}).get('accounts') or {}
    users, groups = acc.get('users') or [], acc.get('groups') or []
    gids = {u['gid'] for u in users}
    out = [f'g\t{g["name"]}\t{int(g["gid"])}' for g in groups if g['gid'] >= 1000 or g['gid'] in gids]
    for u in users:
        home = u['home'] if _SAFE_PATH.fullmatch(u.get('home') or '') else f'/home/{u["name"]}'
        shell = u['shell'] if _SAFE_PATH.fullmatch(u.get('shell') or '') else '/bin/bash'
        out.append(f'u\t{u["name"]}\t{int(u["uid"])}\t{int(u["gid"])}\t{home}\t{shell}')
    out += [f'm\t{m}\t{g["name"]}' for g in groups for m in g['members']]
    return out


def _accounts_args(conn, t):
    lines = _account_lines(_record(conn, t['params']['from_host']))
    return [base64.b64encode(('\n'.join(lines) + '\n').encode()).decode() if lines else '']


def _share_files(rec: dict) -> dict:
    """The share files that share something: one of only comments (a distribution's stock /etc/exports) is left alone."""
    return {p: text for p, text in sorted(((rec or {}).get('files') or {}).items()) if SHARE_FILE.fullmatch(p)
            and any(ln.strip() and not ln.lstrip().startswith(('#', ';')) for ln in (text or '').splitlines())}


def _config_args(conn, t):
    files = _share_files(_record(conn, t['params']['from_host']))
    lines = [f'{p}\t{base64.b64encode(text.encode()).decode()}' for p, text in files.items()]
    return [base64.b64encode(('\n'.join(lines) + '\n').encode()).decode() if lines else '']


ACCOUNTS_BASH = _HELPERS + r"""
t_accounts() { local from=$1 homes=$2 body=$3 kind a b c d e
  [[ -n $body ]] || { conflict "$from has no accounts in its config history: scan it again with this version"; return 0; }
  while IFS=$'\t' read -r kind a b c d e || [[ -n ${kind:-} ]]; do     # || : a last line with no line break is a line too
    case $kind in
      g) group_on "$a" "$b" ;;
      u) user_on "$a" "$b" "$c" "$d" "$e"; [[ -n $homes ]] && home_on "$a" "$d" "$b" "$c" ;;
      m) member_on "$a" "$b" ;;
    esac
  done < <(base64 -d <<<"$body")
  ((APPLY)) && info "accounts come with no password: set one with passwd, or log in with a key"
  return 0
}

t_config_files() { local from=$1 body=$2 path data tmp changed=0
  [[ -n $body ]] || { ok "$from had no NFS or Samba share files"; return 0; }
  while IFS=$'\t' read -r path data || [[ -n ${path:-} ]]; do
    case $path in /etc/exports|/etc/exports.d/*.exports|/etc/samba/*.conf|/etc/hosts|/etc/timezone|/etc/locale.conf|/etc/vconsole.conf|/etc/sysctl.d/*.conf|/etc/udev/rules.d/*.rules) ;; *) conflict "not a file this step writes: $path"; continue ;; esac
    tmp=$(mktemp) || { conflict "could not make a temporary file"; return 0; }
    base64 -d <<<"$data" >"$tmp" 2>/dev/null || { rm -f "$tmp"; conflict "$path: damaged in this script"; continue; }
    if [[ -f $path ]] && cmp -s "$tmp" "$path"; then ok "$path is as on $from"; rm -f "$tmp"; continue; fi
    grep -q '\*\*removed\*\*' "$tmp" && info "$path held a password the scan does not keep: put it back by hand"
    if ((!APPLY)); then
      if [[ -f $path ]]; then missing "would replace $path, keeping the one here as $path.sf-$STAMP"; else missing "would write $path"; fi
      rm -f "$tmp"; continue
    fi
    if [[ -f $path ]]; then cp -a -- "$path" "$path.sf-$STAMP" || { rm -f "$tmp"; conflict "could not keep $path: not replaced"; continue; }; fi
    local old=''; [[ -f $path.sf-$STAMP ]] && old=", the old one is $path.sf-$STAMP"
    if install -D -m 0644 -- "$tmp" "$path"; then doing "wrote $path$old"; changed=1
    else conflict "could not write $path"; fi
    rm -f "$tmp"
  done < <(base64 -d <<<"$body")
  if ((APPLY && changed)); then
    command -v exportfs >/dev/null && { exportfs -ra 2>/dev/null && ok "NFS exports reloaded" || info "exportfs -ra failed: is the NFS server installed and running?"; }
    if command -v systemctl >/dev/null; then systemctl try-reload-or-restart smb.service smbd.service 2>/dev/null || true; fi
  fi
  return 0
}
"""


def _check_accounts(conn, c, h, p, say):
    src = _record(conn, p['from_host'])
    if not src:
        say('crit', f'{p["from_host"]} has not been scanned')
        return
    acc = src.get('accounts') or {}
    if not acc.get('users') and not acc.get('groups'):
        say('crit', f'{p["from_host"]} has no accounts in its config history: scan it again with this version')
        return
    here = ((_record(conn, h['name']) or {}).get('accounts') or {})
    have = {u['name']: u['uid'] for u in here.get('users') or []}
    uids = {u['uid']: u['name'] for u in here.get('users') or []}
    clash = [f'{u["name"]} is {have[u["name"]]} here, {u["uid"]} there' for u in acc.get('users') or [] if u['name'] in have and have[u['name']] != u['uid']]
    clash += [f'{u["uid"]} is {uids[u["uid"]]} here and {u["name"]} there' for u in acc.get('users') or [] if u['uid'] in uids and uids[u['uid']] != u['name']]
    if clash:
        say('warn', 'IDs that differ are never changed, and files keep the numbers they have: ' + '; '.join(clash[:6]))
    new = [u['name'] for u in acc.get('users') or [] if u['name'] not in have]
    say('ok' if not new else 'note', f'{len(new)} account(s) to add, with no password: {", ".join(new[:10])}' if new else 'every account is here already')


def _check_config(conn, c, h, p, say):
    src = _record(conn, p['from_host'])
    if not src:
        say('crit', f'{p["from_host"]} has not been scanned')
        return
    files = _share_files(src)
    if not files:
        say('ok', f'{p["from_host"]} had no NFS or Samba share files')
        return
    here = (_record(conn, h['name']) or {}).get('files') or {}
    for path, text in files.items():
        if path in here and here[path] != text:
            say('warn', f'replaces {path}: this host\'s is kept beside it as {path}.sf-<date>')
        elif path not in here:
            say('note', f'writes {path}')
        if hostconfig.REDACTED in text:
            say('note', f'{path} held a password that scans never keep: put it back by hand')
    say('note', 'the folders the shares name must be there: stage the storage and files before this')


def _ansible_lines(fn: str, head: str):
    def render(t, conn):
        q = shlex.quote
        p = t['params']
        extra = (_accounts_args if fn == 't_accounts' else _config_args)(conn, t) if conn is not None else ['']
        args = [p['from_host']] + ([('1' if p.get('homes') else '')] if fn == 't_accounts' else []) + extra
        prelude = ('APPLY=1; STAMP=$(date +%Y%m%d-%H%M%S); ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }\n'
                   'info() { :; }; doing() { echo "changed: $*"; }\n')
        return changes.shell_task(t, prelude + ACCOUNTS_BASH + f'\n{fn} ' + ' '.join(q(a) for a in args) + '\n')
    return render


changes.register('accounts', {'group': 'Software', 'label': 'Add the accounts of another host', 'fields': [
    F('from_host', 'host', 'The accounts of', required=True, placeholder='web-01'), F('homes', 'bool', 'Make their home folders', default=True)],
    'help': 'Users and groups with the same IDs, so copied files keep their owners. No passwords: a scan never reads them. An ID that differs here is never changed.'},
    ('from_host', 'homes'), lambda p: f'Accounts of {p["from_host"]}', _check_accounts, _ansible_lines('t_accounts', ''), args_of=_accounts_args)

changes.register('config-files', {'group': 'Software', 'label': 'Copy the share files of another host', 'fields': [
    F('from_host', 'host', 'The NFS and Samba files of', required=True, placeholder='web-01')],
    'help': '/etc/exports, Samba files and system config files from its config history. A file that differs here is kept beside the new one. Passwords are not copied: scans never keep them.'},
    ('from_host',), lambda p: f'Share files of {p["from_host"]}', _check_config, _ansible_lines('t_config_files', ''), args_of=_config_args)
changes.EXTRA_BASH.append(ACCOUNTS_BASH)

# ── Phase 4b snapshot holds & Phase 7 physical disk-image capture ───────────────────────────────────
PHASE7_BASH = r"""
t_zfs_hold() { local snap=$1 tag=$2
  command -v zfs >/dev/null || { conflict "zfs tools are not installed"; return 0; }
  zfs list -H -t snapshot -o name -- "$snap" >/dev/null 2>&1 || { later "snapshot $snap must exist first"; return 0; }
  if grep -Fxq -- "$tag" < <(zfs holds -H -- "$snap" 2>/dev/null | awk '{print $2}'); then ok "hold $tag on $snap exists"; return 0; fi
  act "zfs hold $tag $snap" && try zfs hold -- "$tag" "$snap" && ok "held $snap with $tag"
}

# The commands virt-customize runs inside the image, in the guest's /bin/sh. fstab first: a source that names a device (/dev/sda1,
# /dev/nvme0n1p2) is not there under virtio, where disks are /dev/vdX, so each one this host can name by UUID becomes UUID=, when the
# image holds that UUID. Then every installed kernel's initramfs gets the virtio drivers, whatever the appliance it is built in has:
# dracut without hostonly, initramfs-tools through its modules file, mkinitcpio through MODULES, which autodetect never drops.
sf_image_fix() { local fstab=$1 spec rest uuid pairs=""
  if [[ -r $fstab ]]; then
    while read -r spec rest; do
      [[ $spec =~ ^/dev/(sd|hd|xvd|nvme)[A-Za-z0-9/_-]*$ ]] || continue
      uuid=$(blkid -s UUID -o value -- "$spec" 2>/dev/null) || uuid=""
      [[ $uuid =~ ^[A-Za-z0-9-]+$ ]] && pairs+="${pairs:+ }$spec=$uuid"
    done <"$fstab"
  fi
  printf "pairs='%s'\n" "$pairs"
  cat <<'FIX'
for p in $pairs; do d=${p%%=*} u=${p#*=}
  if blkid -U "$u" >/dev/null 2>&1; then sed -i -E "s#^([[:space:]]*)$d([[:space:]])#\1UUID=$u\2#" /etc/fstab && echo "sf-fstab: $d UUID=$u"; fi
done
[ -r /etc/fstab ] && awk '$1 ~ /^\/dev\/(sd|hd|xvd|nvme)/ {print "sf-fstab-left: " $1}' /etc/fstab
if command -v dracut >/dev/null; then
  dracut --regenerate-all -f --no-hostonly --add-drivers "virtio_blk virtio_scsi virtio_pci" || exit 4
elif command -v update-initramfs >/dev/null; then
  for m in virtio_blk virtio_scsi virtio_pci; do grep -qx "$m" /etc/initramfs-tools/modules 2>/dev/null || echo "$m" >>/etc/initramfs-tools/modules; done
  update-initramfs -u -k all || exit 4
elif command -v mkinitcpio >/dev/null; then
  mkdir -p /etc/mkinitcpio.conf.d && echo "MODULES=(virtio_blk virtio_scsi virtio_pci)" >/etc/mkinitcpio.conf.d/sf-virtio.conf && mkinitcpio -P || exit 4
else
  echo "sf-no-initramfs-tool"; exit 3
fi
FIX
}

t_disk_image() { local src=$1 dest=$2 fmt=${3:-qcow2} fix_boot=${4:-1} snap="" ext="" thin=0
  [[ $src == /dev/* ]] || { conflict "source device must be a /dev/ path: $src"; return 0; }
  [[ -e $dest ]] && { ok "disk image $dest already exists"; return 0; }
  command -v qemu-img >/dev/null || { conflict "qemu-img is not installed"; return 0; }
  if [[ $fix_boot == 1 ]] && ! command -v virt-customize >/dev/null; then
    missing "virt-customize (guestfs-tools; libguestfs-tools on Debian and Ubuntu), which fixes the image up to boot as a VM: install it, or image without the fix"
    return 0
  fi
  if command -v lvs >/dev/null && lvs --noheadings -o lv_name -- "$src" >/dev/null 2>&1; then
    # the snapshot lives in the volume group of the source, whatever path (/dev/mapper/...) it was named by
    local vg lv size pool esize efree want floor
    read -r vg lv size pool < <(lvs --noheadings --units b --nosuffix -o vg_name,lv_name,lv_size,pool_lv -- "$src")
    snap="/dev/$vg/${lv}-sf-img-$STAMP"
    if [[ -n $pool ]]; then
      thin=1
      info "a thin snapshot of $vg/$lv, in its pool $pool"
    else
      # a copy-on-write snapshot holds what is written to the volume while it is read: a fifth of the volume, at least 1 GiB,
      # at most what the volume group has free. A snapshot that fills up is dropped and the copy fails, so less than 1 GiB is refused
      read -r esize efree < <(vgs --noheadings --units b --nosuffix -o vg_extent_size,vg_free_count -- "$vg")
      size=${size%%.*} esize=${esize%%.*} efree=${efree%%.*}
      [[ $size =~ ^[0-9]+$ && $esize =~ ^[1-9][0-9]*$ && $efree =~ ^[0-9]+$ ]] || { conflict "could not read the size of $vg/$lv or the room in $vg"; return 0; }
      floor=$(( (1073741824 + esize - 1) / esize ))
      want=$(( (size / 5 + esize - 1) / esize ))
      ((want < floor)) && want=$floor
      if ((efree < floor)); then
        conflict "volume group $vg has $(human $((efree * esize))) free: a snapshot of $lv needs at least 1 GiB while it is read. Free room in $vg, or image the volume while nothing uses it"
        return 0
      fi
      ((want > efree)) && want=$efree
      ext=$want
      info "snapshot of $(human $((want * esize))) for $vg/$lv ($(human "$size")), of $(human $((efree * esize))) free in $vg"
    fi
  fi
  if ((!APPLY)); then missing "would image ${snap:+a snapshot of }$src into $dest ($fmt, fix_boot=$fix_boot)"; return 0; fi
  act "capture $src into $dest ($fmt)" || return 0
  if [[ -n $snap ]]; then
    if ((thin)); then
      try lvcreate -s -kn -n "${snap##*/}" -- "$src" >/dev/null || return 0
    else
      try lvcreate -s -l "$ext" -n "${snap##*/}" -- "$src" >/dev/null || return 0
    fi
    src=$snap
  fi
  mkdir -p "$(dirname -- "$dest")"
  # written beside the final name, so a failed or interrupted copy is never taken for the image on the next run
  if ! try qemu-img convert -f raw -O "$fmt" -- "$src" "$dest.sf-part"; then
    rm -f -- "$dest.sf-part"; [[ -n $snap ]] && { lvremove -f -- "$snap" >/dev/null 2>&1 || true; }
    return 0
  fi
  [[ -n $snap ]] && { lvremove -f -- "$snap" >/dev/null 2>&1 || true; }
  mv -f -- "$dest.sf-part" "$dest" || { conflict "could not move the finished image into place at $dest"; return 0; }
  if [[ $fix_boot == 1 ]]; then
    local out rc line
    out=$(virt-customize -a "$dest" --run-command "$(sf_image_fix /etc/fstab)" 2>&1) && rc=0 || rc=$?
    while IFS= read -r line; do
      case $line in
        sf-fstab:\ *) info "fstab of the image: ${line#sf-fstab: } in place of the device name" ;;
        sf-fstab-left:\ *) missing "fstab of the image still names ${line#sf-fstab-left: }, which is not there under virtio: change it to its UUID= by hand" ;;
      esac
    done <<<"$out"
    if [[ $out == *sf-no-initramfs-tool* ]]; then
      conflict "wrote $dest, but the image has no dracut, update-initramfs or mkinitcpio: add the virtio drivers to its initramfs by hand before it boots as a VM"
      return 0
    fi
    if ((rc)); then
      conflict "wrote $dest, but virt-customize could not fix it up to boot (exit $rc): $(grep -v '^sf-' <<<"$out" | tail -n 1)"
      return 0
    fi
    info "virtio drivers added to the initramfs of every kernel in the image"
  fi
  ok "wrote $dest ($fmt)"
}
"""


def _check_zfs_hold(conn, c, h, p, say):
    snap, tag = p.get('snapshot') or '', p.get('tag') or 'sf-clone'
    if '@' not in snap:
        say('crit', f'{snap} must be dataset@snapshot')
    else:
        say('ok', f'holds {snap} with tag {tag} so expiry cannot destroy it')


def _check_disk_image(conn, c, h, p, say):
    src, dest = p.get('source_dev') or '', p.get('dest') or ''
    if not src.startswith('/dev/'):
        say('crit', 'source_dev must be a block device under /dev/')
    if not dest.startswith('/'):
        say('crit', 'dest must be an absolute file path')
    else:
        say('note', 'an LV is read from a snapshot: a thin one in its pool, or a copy-on-write one of a fifth of the volume, at least 1 GiB and at most '
                    'what its volume group has free. The script refuses when the group has less than 1 GiB free')
    if dest.startswith('/') and p.get('fix_boot'):
        say('note', 'virt-customize (guestfs-tools) then adds the virtio drivers to the initramfs of every kernel in the image (dracut, update-initramfs or '
                    'mkinitcpio) and turns fstab entries that name a device into UUID=, for the UUIDs this host can name and the image holds. '
                    'An entry it cannot turn is listed as left to do; an image without one of those initramfs tools is a conflict')


def _ansible_phase7(fn: str, args: tuple):
    def render(t):
        q = shlex.quote
        p = t['params']
        call = ' '.join(q(w) for w in changes.words_of(p, args))
        head = ('APPLY=1; STAMP=$(date +%Y%m%d-%H%M%S); ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; '
                'info() { echo "$*"; }; act() { echo "changed: $*"; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }; later() { conflict "$*"; }; '
                'human() { numfmt --to=iec-i --suffix=B "${1:-0}" 2>/dev/null || echo "$1 B"; }\n')
        return changes.shell_task(t, head + PHASE7_BASH + f'\n{fn} {call}\n')
    return render


changes.register('zfs-hold', {'group': 'ZFS', 'label': 'Hold a ZFS snapshot', 'fields': [
    F('snapshot', 'zfs-snapshot', 'Snapshot (dataset@name)', required=True),
    F('tag', 'name', 'Hold tag', default='sf-clone', required=True)]},
    ('snapshot', 'tag'), lambda p: f'Hold ZFS snapshot {p["snapshot"]} ({p["tag"] or "sf-clone"})',
    _check_zfs_hold, _ansible_phase7('t_zfs_hold', ('snapshot', 'tag')))

changes.register('disk-image', {'group': 'VMs', 'label': 'Image a physical disk/LV into qcow2', 'fields': [
    F('source_dev', 'device', 'Source block device or LV', required=True, placeholder='/dev/vg0/root'),
    F('dest', 'path', 'Output image path', required=True, placeholder='/var/lib/libvirt/images/host.qcow2'),
    F('format', 'choice', 'Format', options=['qcow2', 'raw'], default='qcow2'),
    F('fix_boot', 'bool', 'Fix virtio/boot inside image', default=True)],
    'help': 'Takes an LVM snapshot when the source is an LV, converts blocks into qcow2 with qemu-img, and prepares virtio boot.'},
    ('source_dev', 'dest', 'format', 'fix_boot'), lambda p: f'Disk image {p["source_dev"]} -> {p["dest"]} ({p["format"] or "qcow2"})',
    _check_disk_image, _ansible_phase7('t_disk_image', ('source_dev', 'dest', 'format', 'fix_boot')))
changes.EXTRA_BASH.append(PHASE7_BASH)

