"""What the three block-disk share kinds (share_iscsi.py, share_nbd.py, share_nvme.py) have in common: the sparse image file on the
server, the blank-disk decision on the client, and the rule that one client mounts the disk.

BOOT is Bash that a client helper carries and runs at boot, with StorageForge gone: it uses no helper of the share script and no glob.
NBD writes it into its helper with declare -f; NVMe's helper is a quoted here-document, which holds BOOT's text itself. iSCSI decides
at deploy time, in the share script, with the same blk_blank. BASH is BOOT and blk_image, which speaks the share script's ok, act and
conflict; each of the three drivers starts its bash with it.
"""
from __future__ import annotations

BOOT = r"""blk_blank() { # DEV -> 0: blank (blkid sees nothing at all on it, status 2); 1: it holds something; 2: blkid could not read it (why on stderr)
  local rc=0
  blkid -p "$1" >/dev/null 2>&1 || rc=$?
  if ((rc == 2)); then return 0; elif ((rc == 0)); then return 1; fi
  echo "blkid could not read $1 (status $rc): not formatting it" >&2
  return 2
}
blk_ready() { # DEV FORMAT -> something on DEV: a blank disk is formatted as FORMAT (ext4 or xfs), anything else is left as it is. 1: not (why on stderr)
  local rc=0
  blk_blank "$1" || rc=$?
  if ((rc == 1)); then return 0; elif ((rc != 0)); then return 1; fi
  case $2 in
    ext4|xfs) "mkfs.$2" -q "$1" || return 1; udevadm settle 2>/dev/null || true ;;
    *) echo "$1 holds no filesystem and the mount's format is none: choose ext4 or xfs for it, or make one by hand" >&2; return 1 ;;
  esac
}
"""

BASH = '\n' + BOOT + r"""blk_image() { # FILE SIZE UNIT GROW -> the sparse disk image of a block-disk share: made when missing, grown when smaller and GROW is 1
  # (else only said), never shrunk. 0: it is there, or a check; 1: there is none (could not be made; said why); 2: made now; 3: grown now
  local img=$1 size=$2 u=$3 grow=$4 want have
  [[ $size =~ ^[0-9]+$ ]] || { conflict "$img: the size is not a number of $u"; return 1; }
  want=$((size * 1073741824))
  if [[ -e $img && ! -f $img ]]; then conflict "$img is there and is not a file: move it away, or name another folder"; return 1; fi
  if [[ ! -e $img ]]; then
    act "create the sparse image $img ($size $u: it takes space as it is written)" || return 0
    truncate -s "$want" -- "$img" || { conflict "could not create $img"; return 1; }
    return 2
  fi
  have=$(stat -c %s -- "$img")
  if ((have == want)); then ok "$img is $size $u"
  elif ((!grow)); then info "$img is $((have >> 30)) $u and the share says $size $u: StorageForge never resizes this disk, which a client may hold data on"
  elif ((have > want)); then
    conflict "$img is $((have >> 30)) $u, more than the $size $u the share says: StorageForge never shrinks a disk image (that would cut off data), so it is left alone; set the size back, or shrink it yourself"
  elif act "grow $img from $((have >> 30)) to $size $u"; then
    truncate -s "$want" -- "$img" || { conflict "could not grow $img"; return 0; }
    info "the filesystem on it grows when the client runs resize2fs or xfs_growfs"
    return 3
  fi
  return 0
}
"""


def one_client(e: dict, say) -> int:
    """The one-client rule: more than one mount of a block disk is refused. Returns how many mounts there are, for the caller's own
    word on none (each kind says something different there)."""
    n = len(e.get('mounts') or [])
    if n > 1:
        say('crit', f'{n} clients mount this disk: a block device with an ordinary filesystem has one writer, and two hosts that mount '
                    'it at once corrupt it. Keep one client at a time, or share files with NFS or SMB instead')
    return n


def format_note(where: str, fmt: str, say) -> None:
    """What a client mount does with a blank disk, as blk_ready does it."""
    if (fmt or 'none') == 'none':
        say('note', f'{where}: format is none, so a blank disk is left blank: the disk must already hold a filesystem, '
                    'or choose ext4 or xfs to make one')
    else:
        say('note', f'{where}: a blank disk is formatted as {fmt}; a disk with any signature on it is never touched')
