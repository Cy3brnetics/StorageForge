"""Proxmox VE as plan steps: guests are started, stopped, snapshotted and removed with qm and pct on the node, so that whatever the script does
shows in the Proxmox web interface. The generic VM and LXC steps refuse a node (pvenode.py); these are the ones that belong there.

pve-action   start, shutdown, stop, reboot or snapshot a guest, named by kind (qemu or lxc), VMID and name.
pve-remove   destroy a stopped guest (destructive; the name is typed again to confirm).

A VMID alone is not enough to act on: the script reads the guest's name from qm or pct config and refuses when it is not the name in the step,
so a plan written for one node cannot touch another guest that happens to hold the same number on a different node.

The module holds one BASH block with a helper every Proxmox step shares (pve_guest); the Ansible export carries the whole block.
"""
from __future__ import annotations

import re
import shlex

from . import changes, cloudinit, cloudinit_store, pvenode
from .changes import F

KINDS = ['qemu', 'lxc']
ACTIONS = ['start', 'shutdown', 'stop', 'reboot', 'snapshot']
SNAPSHOT = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,39}')
VMID_MIN, VMID_MAX = 100, 999999999

# No apostrophes: the script text is checked for values that could end a quoted word.
BASH = r"""
# pve_guest KIND VMID NAME: sets PVE_TOOL (qm or pct) and PVE_STATE (running, stopped...), and refuses a guest that is not there or whose
# name is not NAME. Every Proxmox step starts with it.
pve_guest() { local kind=$1 vmid=$2 name=$3 key cfg got
  case $kind in qemu) PVE_TOOL=qm key=name ;; lxc) PVE_TOOL=pct key=hostname ;; *) conflict "the kind of guest is qemu or lxc"; return 1 ;; esac
  command -v "$PVE_TOOL" >/dev/null || { conflict "this host is not a Proxmox VE node: $PVE_TOOL is not here"; return 1; }
  if ! PVE_STATE=$("$PVE_TOOL" status "$vmid" 2>/dev/null); then
    if ((APPLY)); then conflict "no $kind guest with VMID $vmid on this node"; else missing "no $kind guest with VMID $vmid was readable as $(id -un): --apply, as root, looks"; fi
    return 1
  fi
  PVE_STATE=${PVE_STATE#status:}; PVE_STATE=${PVE_STATE//[[:space:]]/}
  # read into a variable first: awk quitting early would make qm fail under pipefail
  cfg=$("$PVE_TOOL" config "$vmid" 2>/dev/null) || cfg=
  got=$(awk -v k="$key:" '$1 == k { print $2; exit }' <<<"$cfg")
  [[ $got == "$name" ]] || { conflict "VMID $vmid is named ${got:-nothing}, not $name: it is another guest, so it is left alone"; return 1; }
  return 0
}

t_pve_action() { local kind=$1 vmid=$2 name=$3 action=$4 snap=$5
  pve_guest "$kind" "$vmid" "$name" || return 0
  case $action in
    start) [[ $PVE_STATE == running ]] && { ok "$name ($vmid) is already running"; return 0; } ;;
    shutdown|stop) [[ $PVE_STATE != running ]] && { ok "$name ($vmid) is already stopped"; return 0; } ;;
    reboot) [[ $PVE_STATE == running ]] || { conflict "$name ($vmid) is $PVE_STATE: only a running guest reboots"; return 0; } ;;
    snapshot) [[ $snap =~ ^[A-Za-z][A-Za-z0-9_-]{0,39}$ ]] || { conflict "a snapshot name starts with a letter and holds letters, digits, - and _"; return 0; } ;;
    *) conflict "unknown action $action"; return 0 ;;
  esac
  if [[ $action == snapshot ]]; then
    act "snapshot $name ($vmid) as $snap through $PVE_TOOL" || return 0
    try "$PVE_TOOL" snapshot "$vmid" "$snap" >/dev/null && ok "snapshot $snap: $name ($vmid)"
  else
    act "$action $name ($vmid) through $PVE_TOOL" || return 0
    try "$PVE_TOOL" "$action" "$vmid" >/dev/null && ok "$action: $name ($vmid)"
  fi
  return 0
}

t_pve_remove() { local kind=$1 vmid=$2 name=$3 purge=$4
  pve_guest "$kind" "$vmid" "$name" || return 0
  [[ $PVE_STATE == stopped ]] || { conflict "$name ($vmid) is $PVE_STATE: stop it first"; return 0; }
  act "destroy $name ($vmid) through $PVE_TOOL${purge:+, and take it out of backup jobs and replication}" || return 0
  try "$PVE_TOOL" destroy "$vmid" ${purge:+--purge} >/dev/null && ok "destroyed: $name ($vmid)"
  return 0
}
# pve_free_vmid VMID TOOL: PVE_VMID is VMID, or the next free one Proxmox offers when it is empty; a VMID that is already a guest is a conflict.
pve_free_vmid() { local vmid=$1 tool=$2
  if [[ -z $vmid ]]; then
    vmid=$(pvesh get /cluster/nextid 2>/dev/null) || vmid=
    [[ $vmid =~ ^[0-9]+$ ]] || { conflict "Proxmox gave no free VMID: name one in the step"; return 1; }
  fi
  if "$tool" status "$vmid" >/dev/null 2>&1; then conflict "VMID $vmid is already a guest on this node: it is left alone"; return 1; fi
  PVE_VMID=$vmid
}

# The vault secret NAME as a file: where an apply from StorageForge wrote it, or where a test puts it.
pve_secret() { local d=/run/storageforge/secrets; ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}; echo "$d/$1"; }

# t_pve_ct VMID HOSTNAME TEMPLATE STORAGE DISK_GB CORES MEMORY_MB BRIDGE IP GATEWAY SSH_KEY PASSWORD_SECRET UNPRIVILEGED ONBOOT START
# An existing VMID is left alone. The root password is never an argument of any command: the vault secret is read from its file by a pipe into
# chpasswd inside the container, and the container is stopped again unless it was asked to start.
t_pve_ct() { local vmid=$1 host=$2 tmpl=$3 store=$4 disk=${5:-8} cores=${6:-1} mem=${7:-512} bridge=${8:-vmbr0} ip=${9:-dhcp} gw=${10} key=${11} sec=${12} unpriv=${13} onboot=${14} start=${15}
  local out tstore list net src= keyf= i ok_pw=0 name err=
  local -a args
  command -v pct >/dev/null || { conflict "this host is not a Proxmox VE node: pct is not here"; return 0; }
  pve_free_vmid "$vmid" pct || return 0
  vmid=$PVE_VMID
  if [[ -n $sec ]]; then
    src=$(pve_secret "$sec")
    if [[ ! -s $src ]]; then
      if ((APPLY)); then conflict "the vault secret $sec is not on this host: apply this from StorageForge, which brings it"; return 0; fi
      info "the vault secret $sec arrives with an apply from StorageForge"
    fi
  fi
  if [[ $tmpl != *:* ]]; then
    name=$tmpl
    out=$(pvesm status --content vztmpl 2>/dev/null) || out=
    tstore=$(awk 'NR > 1 && $3 == "active" { print $1; exit }' <<<"$out")
    [[ -n $tstore ]] || { conflict "no storage on this node holds container templates (content vztmpl)"; return 0; }
    tmpl=$tstore:vztmpl/$name
    list=$(pveam list "$tstore" 2>/dev/null) || list=
    if grep -qF -- "$tmpl" <<<"$list"; then ok "template $tmpl is on $tstore"
    elif act "download the template $name into $tstore with pveam"; then
      try pveam update >/dev/null && try pveam download "$tstore" "$name" >/dev/null || return 0
    fi
  else
    list=$(pveam list "${tmpl%%:*}" 2>/dev/null) || list=
    if ! grep -qF -- "$tmpl" <<<"$list"; then
      if ((APPLY)); then conflict "the template $tmpl is not on this node"; return 0; fi
      missing "the template $tmpl was not seen on this node: an apply checks again"
    fi
  fi
  net=name=eth0,bridge=$bridge,ip=$ip${gw:+,gw=$gw}
  act "create container $vmid ($host) from $tmpl on $store: ${disk} GiB, $cores cores, ${mem} MiB, $net${sec:+, root password from the vault}${key:+, with an SSH key}" || return 0
  args=("$vmid" "$tmpl" --hostname "$host" --storage "$store" --rootfs "$store:$disk" --cores "$cores" --memory "$mem" --net0 "$net" --unprivileged "${unpriv:-0}")
  [[ -n $onboot ]] && args+=(--onboot 1)
  if [[ -n $key ]]; then
    keyf=$(mktemp) && chmod 600 "$keyf" && printf "%s\n" "$key" >"$keyf" || { rm -f -- "$keyf"; conflict "could not write the SSH key to a temporary file"; return 0; }
    args+=(--ssh-public-keys "$keyf")
  fi
  if try pct create "${args[@]}" >/dev/null; then rm -f -- "$keyf"; else rm -f -- "$keyf"; return 0; fi
  ok "created container $vmid ($host)"
  if [[ -n $sec ]]; then
    try pct start "$vmid" >/dev/null || return 0
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      if err=$({ printf "root:"; tr -d "\n" <"$src"; printf "\n"; } | pct exec "$vmid" -- chpasswd 2>&1); then ok_pw=1; break; fi
      sleep 2
    done
    # stopped before the conflict is said: an Ansible run exits on it, and would leave the container running
    [[ -n $start ]] || { try pct shutdown "$vmid" --forceStop 1 --timeout 30 >/dev/null && ok "stopped $vmid again: it was not asked to start"; }
    if ((ok_pw)); then ok "root password of $vmid set from the vault secret $sec"
    else err=${err//$'\n'/ }; conflict "could not set the root password of $vmid: ${err:0:200}"; return 0; fi
  elif [[ -n $start ]]; then
    try pct start "$vmid" >/dev/null && ok "started $vmid"
  fi
  return 0
}

# t_pve_vm VMID NAME SOURCE ISO IMAGE STORAGE DISK_GB CORES MEMORY_MB BRIDGE OSTYPE USER SSH_KEY ONBOOT START [USER_DATA NETWORK QM SNIPPET_STORAGE STRICT LABEL]
# From an ISO already on the node, or from a catalog cloud image that is downloaded into a temporary folder, checked and imported. The folder is
# removed on every way out. pve_vm_make reads this function locals, as every function it calls does in bash.
# A cloud-init template comes as six more words: its user-data and network-config as base64, its qm set options for a node with no snippets
# storage as base64, the storage for its snippets, whether to refuse rather than leave fields out, and the words the report names it by.
t_pve_vm() { local vmid=$1 name=$2 source=$3 iso=$4 image=$5 store=$6 disk=${7:-32} cores=${8:-2} mem=${9:-2048} bridge=${10:-vmbr0} ostype=${11:-l26} user=${12:-admin} key=${13} onboot=${14} start=${15}
  local ciud=${16:-} cinet=${17:-} ciqm=${18:-} snip=${19:-} strict=${20:-} ci=${21:-}
  local tmp= made= rc=0 sstore= tv=${ci%%,*}
  command -v qm >/dev/null || { conflict "this host is not a Proxmox VE node: qm is not here"; return 0; }
  pve_free_vmid "$vmid" qm || return 0
  vmid=$PVE_VMID
  if [[ $source == iso ]]; then
    [[ -n $iso ]] || { conflict "name the ISO image, as storage:iso/file"; return 0; }
    if ! pvesm path "$iso" >/dev/null 2>&1; then
      if ((APPLY)); then conflict "the ISO $iso is not on this node"; return 0; fi
      missing "the ISO $iso was not seen on this node: an apply checks again"
    fi
  else
    sf_vm_image "$image" >/dev/null || { conflict "no image $image in the catalog"; return 0; }
  fi
  if [[ -n $ciud ]]; then
    [[ $source == image ]] || { conflict "a VM from an ISO takes no cloud-init template: it runs no cloud-init"; return 0; }
    pve_vm_snippets || return 0
    ((APPLY)) || sf_ci_schema "user-data=$ciud" "network-config=$cinet"      # the report: each file's sha256, and what this node's cloud-init schema says of it
  fi
  act "create VM $vmid ($name) from ${iso:-$image} on $store: ${disk} GiB, $cores cores, ${mem} MiB, bridge $bridge" || return 0
  tmp=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  made=$(mktemp -d) || { rm -rf -- "$tmp"; conflict "could not make a temporary folder"; return 0; }
  # The folder is the subshell own: its EXIT trap removes it, whether the step ends or a conflict exits (an Ansible export does), and the trap
  # of the script around it is not touched. The subshell cannot count a problem for the script, so a failure is said once more here.
  ( trap 'rm -rf -- "$tmp"' EXIT; pve_vm_make ) || rc=$?
  # a failure after qm create leaves a VM that is not what was asked for: the one this run made is removed again
  # (the mark is in a second temporary folder of its own, not in the first: the subshell trap removes that one, and a conflict of an Ansible run ends the subshell)
  if ((rc)) && [[ -e $made/created ]]; then pve_vm_undo; fi
  rm -rf -- "$tmp" "$made"
  ((!rc)) || { conflict "VM $vmid ($name): the step stopped, see above"; return 0; }
  ok "created VM $vmid ($name)"
  # in the parent, so a failed start counts as a problem of the script
  [[ -z $start ]] || { try qm start "$vmid" >/dev/null && ok "started $vmid"; }
  return 0
}

# pve_vm_undo: qm destroy --purge of the VMID this run created, and only when it still has the name of the step, then the snippets this run
# wrote for it (listed in $made/snippets). Reads the locals of t_pve_vm.
pve_vm_undo() { local cfg got f
  cfg=$(qm config "$vmid" 2>/dev/null) || cfg=
  got=$(awk '$1 == "name:" { print $2; exit }' <<<"$cfg")
  if [[ $got != "$name" ]]; then info "VM $vmid is named ${got:-nothing} now, not $name: it is left as it is"; return 0; fi
  if qm destroy "$vmid" --purge >/dev/null 2>&1; then
    ok "removed the half-made VM $vmid ($name) with qm destroy --purge"
    if [[ -s $made/snippets ]]; then
      while IFS= read -r f; do rm -f -- "$f"; done <"$made/snippets"
      ok "removed the cloud-init snippets this run wrote for $vmid"
    fi
  else rm -rf -- "$tmp" "$made"; conflict "could not remove the half-made VM $vmid ($name): remove it in Proxmox, or with qm destroy $vmid --purge"; fi
  return 0
}

pve_vm_make() { local url sums cos base help unused
  local -a args=("$vmid" --name "$name" --memory "$mem" --cores "$cores" --net0 "virtio,bridge=$bridge" --scsihw virtio-scsi-single --ostype "$ostype" --agent 1)
  [[ -n $onboot ]] && args+=(--onboot 1)
  if [[ $source == iso ]]; then
    args+=(--scsi0 "$store:$disk" --ide2 "$iso,media=cdrom" --boot "order=scsi0;ide2")
    try qm create "${args[@]}" >/dev/null || return 1
    : >"$made/created"
  else
    IFS=$'\t' read -r url sums cos < <(sf_vm_image "$image") || { conflict "no image $image in the catalog"; return 1; }
    base=$tmp/$(basename "$url")
    sf_vm_fetch "$url" "" "$sums" "$base" || return 1
    args+=(--boot order=scsi0)
    help=$(qm help create 2>&1) || help=
    if grep -q import-from <<<"$help"; then
      try qm create "${args[@]}" --scsi0 "$store:0,import-from=$base" >/dev/null || return 1
      : >"$made/created"
    else
      try qm create "${args[@]}" >/dev/null || return 1
      : >"$made/created"
      try qm importdisk "$vmid" "$base" "$store" >/dev/null || return 1
      unused=$(qm config "$vmid" | awk '$1 == "unused0:" { print $2; exit }')
      [[ -n $unused ]] || { conflict "qm importdisk made no disk for $vmid"; return 1; }
      try qm set "$vmid" --scsi0 "$unused" >/dev/null || return 1
    fi
    try qm resize "$vmid" scsi0 "${disk}G" >/dev/null || return 1
    pve_vm_ci || return 1
  fi
  return 0
}

# pve_vm_snippets: with a template, before anything is made, the storage its snippets go to (sstore): the one the step names, or the first active
# storage of the node whose content holds snippets. With none, the cloud-init options of Proxmox carry what they can, unless the step asks for
# all or nothing. A snippet already there is a conflict. Reads and sets the locals of t_pve_vm.
pve_vm_snippets() { local out list f vol p
  if ! out=$(pvesm status --content snippets 2>/dev/null); then
    if ((APPLY)); then conflict "could not read the storages of this node with pvesm"; return 1; fi
    missing "the storages of this node were not readable as $(id -un): --apply, as root, looks where the snippets of $tv go"; return 0
  fi
  list=$(awk 'NR > 1 && $3 == "active" { print $1 }' <<<"$out")
  if [[ -n $snip ]]; then
    grep -qxF -- "$snip" <<<"$list" || { conflict "the storage $snip holds no snippets on this node, or is not active: add snippets to its content, or choose another"; return 1; }
    sstore=$snip
  else
    sstore=${list%%$'\n'*}
  fi
  if [[ -z $sstore ]]; then
    if [[ -n $strict ]]; then conflict "no storage on this node holds snippets, and the step asks for all of $tv or nothing: add snippets to the content of a storage (Datacenter > Storage > Content), or let it leave fields out"; return 1; fi
    info "no storage on this node holds snippets: the cloud-init options of Proxmox carry what they can of $tv, and the rest is left out (the plan check lists it)"
    return 0
  fi
  for f in user ${cinet:+net}; do
    vol=$sstore:snippets/sf-$vmid-$name-$f.yaml
    p=$(pvesm path "$vol" 2>/dev/null) || p=
    [[ -n $p ]] || { conflict "could not find where $sstore keeps snippets"; return 1; }
    [[ ! -e $p ]] || { conflict "$vol is already there: it is left alone (remove it, or choose another VMID)"; return 1; }
  done
  info "cloud-init: user-data${cinet:+ and network-config} from $tv go to $sstore:snippets/sf-$vmid-$name-user.yaml${cinet:+ and $sstore:snippets/sf-$vmid-$name-net.yaml}, set as cicustom"
}

# pve_vm_ci: the cloud-init of the VM. Login only, and a template on a node with no snippets storage, through the qm set options Proxmox makes its
# seed from (a template brings its own as one base64 word, a line each, checked here again). A template with a snippets storage also writes the
# rendered files there, root only, with their slots filled, and sets them as cicustom; each snippet is listed in $made first, so the undo removes it.
pve_vm_ci() { local keyf line o v f p vol cc= re="^[A-Za-z0-9_][A-Za-z0-9_.:+/,= -]*$"
  local -a ca=()
  if [[ -n $ciud && -z $sstore ]]; then
    if [[ $ciqm =~ ^[A-Za-z0-9+/]*=*$ ]]; then
      while IFS= read -r line; do
        o=${line%% *}; v=${line#* }
        case $o in --ide2|--ciuser|--ipconfig0|--serial0|--vga|--nameserver|--searchdomain|--ciupgrade) ;; *) ca=(); break ;; esac
        [[ $line == *" "* && $v =~ $re ]] || { ca=(); break; }
        ca+=("$o" "$v")
      done < <(printf "%s" "$ciqm" | base64 -d 2>/dev/null)
    fi
    ((${#ca[@]})) || { conflict "the Proxmox options the controller rendered for this step are not in their form: generate the script again"; return 1; }
    try qm set "$vmid" "${ca[@]}" >/dev/null || return 1
    if [[ -n $key ]]; then
      keyf=$tmp/key.pub; printf "%s\n" "$key" >"$keyf"
      try qm set "$vmid" --sshkeys "$keyf" >/dev/null || return 1
    fi
  else
@PVE_CLOUDINIT@  fi
  [[ -n $ciud && -n $sstore ]] || return 0
  for f in user ${cinet:+net}; do
    vol=$sstore:snippets/sf-$vmid-$name-$f.yaml
    p=$(pvesm path "$vol" 2>/dev/null) || p=
    [[ -n $p && ! -e $p ]] || { conflict "$vol is already there, or where it goes is not known: it is left alone"; return 1; }
    printf "%s\n" "$p" >>"$made/snippets"
    mkdir -p -- "${p%/*}" 2>/dev/null
    if [[ $f == user ]]; then v=$ciud; cc+=${cc:+,}user=$vol; else v=$cinet; cc+=${cc:+,}network=$vol; fi
    sf_ci_put "$p" "$v" && sf_ci_fill "$p" || { conflict "$sf_ci_why"; return 1; }
  done
  try qm set "$vmid" --cicustom "$cc" >/dev/null || return 1
  ok "cloud-init of $ci set as cicustom: $cc"
}
""".replace('@PVE_CLOUDINIT@', cloudinit.pve_native_bash())      # Login only's qm set options, from the renderer (cloudinit.PVE_NATIVE)

ANSIBLE_HEAD = ('APPLY=1; ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { :; }; skip() { echo "skip: $*"; }\n'
                'doing() { echo "changed: $*"; }; act() { echo "changed: $*"; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }; later() { conflict "$*"; }\n')


def _vm_helpers() -> str:
    """The cloud image catalog and the download-and-check function of vm-create, which t_pve_vm calls: an export holds one step, so it carries them."""
    from . import steps_vm
    return changes.bash_fn(steps_vm.bash(), 'sf_vm_image', 'sf_vm_fetch')


def ansible_of(fn: str, args: tuple, destructive=False, args_of=None):
    def render(t, conn=None):
        q = shlex.quote
        p = t['params']
        words = changes.words_of(p, args) + (args_of(conn, t) if args_of else [])
        task = changes.shell_task(t, ANSIBLE_HEAD + (_vm_helpers() if fn == 't_pve_vm' else '') + BASH + f'\n{fn} ' + ' '.join(q(w) for w in words) + '\n')
        if destructive:
            task.update(tags=['destructive'], when='storageforge_destructive | default(false) | bool')
        return task
    return render


def _guest_at(conn, host: str, vmid) -> dict | None:
    """The Proxmox guest the last reading of host holds under vmid, or None."""
    from . import workloads
    return next((x for x in workloads.listing(conn, host)['workloads'] if x['runtime'] == 'proxmox' and str(x.get('vmid')) == str(vmid)), None)


def _new_vmid(conn, h, p, say):
    """The VMID check of the create steps: a VMID given must be free and in range; none given, Proxmox picks the next free one."""
    if p.get('vmid'):
        w = _guest_at(conn, h['name'], p['vmid'])
        if w:
            say('crit', f'VMID {p["vmid"]} is already {w.get("name")} on {h["name"]}: the script leaves it alone')
        elif not VMID_MIN <= int(p['vmid']) <= VMID_MAX:
            say('crit', f'a VMID is between {VMID_MIN} and {VMID_MAX}')
    else:
        say('note', 'no VMID given: the script asks Proxmox for the next free one')


def guest_check(conn, h, p, say) -> dict | None:
    """The part of the check both steps share: a node, a sensible VMID, and what the last reading holds under that VMID. Returns the guest or None."""
    if not pvenode.is_proxmox_host(conn, h['name']):
        say('crit', f'{h["name"]} is not a Proxmox VE node: these steps run qm and pct there, so the guest shows in Proxmox. Use the generic steps on a plain host')
        return None
    vmid = int(p['vmid'])
    if not VMID_MIN <= vmid <= VMID_MAX:
        say('crit', f'a VMID is between {VMID_MIN} and {VMID_MAX}')
    w = _guest_at(conn, h['name'], vmid)
    if not w:
        say('note', f'VMID {vmid} was not in the last reading of {h["name"]}: the script looks when it runs')
        return None
    if (w['kind'] == 'vm') != (p['kind'] == 'qemu'):
        say('crit', f'VMID {vmid} is {"a VM" if w["kind"] == "vm" else "a container"} on {h["name"]}: choose {"qemu" if w["kind"] == "vm" else "lxc"}')
    if w.get('name') != p['name']:
        say('crit', f'VMID {vmid} is named {w.get("name")} on {h["name"]}, not {p["name"]}: the script leaves another guest alone')
    return w


def check_action(conn, c, h, p, say):
    w = guest_check(conn, h, p, say)
    if p['action'] == 'snapshot':
        if not SNAPSHOT.fullmatch(p.get('snapshot') or ''):
            say('crit', 'name the snapshot: it starts with a letter and holds letters, digits, - and _ (up to 40)')
    elif p.get('snapshot'):
        say('note', 'the snapshot name is used by the snapshot action only')
    if not w or w.get('name') != p['name']:
        return
    state = w.get('state')
    if p['action'] == 'start' and state == 'running':
        say('ok', f'{p["name"]} ({p["vmid"]}) is already running')
    elif p['action'] in ('shutdown', 'stop') and state != 'running':
        say('ok', f'{p["name"]} ({p["vmid"]}) is already stopped')
    elif p['action'] == 'reboot' and state != 'running':
        say('warn', f'{p["name"]} ({p["vmid"]}) is {state}: only a running guest reboots')
    elif p['action'] == 'stop':
        say('warn', f'stop is as pulling the power on {p["name"]}: shutdown asks the guest to stop first')


def check_remove(conn, c, h, p, say):
    w = guest_check(conn, h, p, say)
    say('warn', 'destroying a guest deletes its disks' + (' and takes it out of backup jobs and replication' if p.get('purge') else ''))
    if w and w.get('name') == p['name'] and w.get('state') == 'running':
        say('crit', f'{p["name"]} ({p["vmid"]}) is running: stop it first (a Proxmox action step before this one)')


ACTION_ARGS = ('kind', 'vmid', 'name', 'action', 'snapshot')
REMOVE_ARGS = ('kind', 'vmid', 'name', 'purge')
KIND = F('kind', 'choice', 'Kind of guest', options=KINDS, required=True, default='qemu')
VMID = F('vmid', 'vmid', 'VMID', required=True, placeholder='101')
NAME = F('name', 'name', 'Name', required=True, placeholder='web-01')

changes.register('pve-action', {'group': 'Proxmox VE', 'label': 'Start, stop or snapshot a Proxmox guest', 'fields': [
    KIND, VMID, NAME, F('action', 'choice', 'Action', options=ACTIONS, required=True, default='start'),
    F('snapshot', 'name', 'Snapshot name (snapshot only)', placeholder='before-upgrade')],
    'help': 'Runs qm or pct on the node, so Proxmox shows it. The name must be the one the guest has: another guest with the same VMID is left alone. '
            'Shutdown asks the guest to stop, stop pulls the power.'},
    ACTION_ARGS, lambda p: f'Proxmox {p["kind"]} {p["name"]} ({p["vmid"]}): {p["action"]}' + (f' as {p["snapshot"]}' if p['action'] == 'snapshot' and p.get('snapshot') else ''),
    check_action, ansible_of('t_pve_action', ACTION_ARGS))

changes.register('pve-remove', {'group': 'Proxmox VE', 'label': 'Remove a Proxmox guest', 'destructive': True, 'confirm_of': 'name', 'fields': [
    KIND, VMID, NAME, F('purge', 'bool', 'Also take it out of backup jobs and replication', default=True),
    F('confirm', 'confirm', 'Type its name again to confirm', required=True)],
    'help': 'Destroys a stopped guest and its disks with qm or pct destroy. The name must be the one the guest has.'},
    REMOVE_ARGS, lambda p: f'Remove Proxmox {p["kind"]} {p["name"]} ({p["vmid"]})', check_remove, ansible_of('t_pve_remove', REMOVE_ARGS, destructive=True))
# ── a container ─────────────────────────────────────────────────────
CT_ARGS = ('vmid', 'hostname', 'template', 'storage', 'disk_gb', 'cores', 'memory_mb', 'bridge', 'ip', 'gateway', 'ssh_key', 'password_secret', 'unprivileged', 'onboot', 'start')
HOSTNAME = re.compile(r'[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*')


def check_ct(conn, c, h, p, say):
    from . import inframeasure
    if not pvenode.is_proxmox_host(conn, h['name']):
        say('crit', f'{h["name"]} is not a Proxmox VE node: this step runs pct there, so the container shows in Proxmox. Use the generic LXC step on a plain host')
        return
    if not HOSTNAME.fullmatch(p['hostname']):
        say('crit', 'a container hostname is letters, digits and hyphens, with dots between labels')
    _new_vmid(conn, h, p, say)
    node = (inframeasure.reading(conn, h['name']) or {}).get('proxmox_node')
    if not node:
        say('note', f'the storages and templates of {h["name"]} are not read yet: the script checks when it runs')
    else:
        _storage_check(node, p, h['name'], say)
    if p['ip'] != 'dhcp':
        if not p.get('gateway'):
            say('warn', f'{p["ip"]} has no gateway: the container reaches only its own network')
    elif p.get('gateway'):
        say('note', 'the gateway is used with a fixed address only: with dhcp it is ignored')
    if not (p.get('ssh_key') or p.get('password_secret')):
        say('warn', 'no SSH key and no root password: the only way in is pct enter on the node')
    if p.get('password_secret'):
        say('note', f'the secret {p["password_secret"]} reaches {h["name"]} on the runner stdin in an apply; the container is started once to set the root password through chpasswd'
                    + ('' if p.get('start') else ', then stopped again'))
    if not p.get('unprivileged'):
        say('warn', 'a privileged container has root of the node inside it: prefer unprivileged unless it needs more')


def _storage_check(node: dict, p: dict, host: str, say):
    stores = {s['name']: s for s in node.get('storages') or []}
    have = ', '.join(sorted(stores)) or 'none'
    root = stores.get(p['storage'])
    if not root:
        say('crit', f'{host} has no storage {p["storage"]}: it has {have}')
    elif root.get('content') and 'rootdir' not in root['content']:
        say('crit', f'{p["storage"]} does not hold container disks (content {", ".join(root["content"])}): choose one with rootdir, such as {", ".join(n for n, s in sorted(stores.items()) if "rootdir" in (s.get("content") or [])) or "none here"}')
    elif not root.get('active'):
        say('warn', f'{p["storage"]} is not active on {host}')
    volids = {t['volid'] for t in node.get('templates') or []}
    tmpl = p['template']
    if ':' in tmpl:
        tstore = stores.get(tmpl.split(':', 1)[0])
        if not tstore or 'vztmpl' not in (tstore.get('content') or []):
            say('crit', f'{tmpl.split(":", 1)[0]} does not hold container templates on {host}: pick a storage with vztmpl ({", ".join(n for n, s in sorted(stores.items()) if "vztmpl" in (s.get("content") or [])) or "none here"})')
        elif tmpl not in volids:
            say('warn', f'{tmpl} was not in the last reading of {host}: the script checks again when it runs')
        else:
            say('ok', f'{tmpl} is on {host}')
    elif any(v.split('/', 1)[-1] == tmpl for v in volids):
        say('ok', f'{tmpl} is already on {host}')
    elif not any('vztmpl' in (s.get('content') or []) for s in stores.values()):
        say('crit', f'no storage on {host} holds container templates (content vztmpl): enable it on one in Proxmox first')
    else:
        say('warn', f'{tmpl} is not on {host}: it will be downloaded with pveam')


changes.CHECKS['pveip'] = re.compile(r'dhcp|((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)/(3[0-2]|[12]?\d)')
changes.CHECKS['pvetemplate'] = re.compile(r'([A-Za-z0-9][A-Za-z0-9_.-]{0,63}:vztmpl/)?[A-Za-z0-9][A-Za-z0-9_.+:-]{0,127}')
changes.register('pve-ct', {'group': 'Proxmox VE', 'label': 'Create a Proxmox container', 'fields': [
    F('vmid', 'vmid', 'VMID (empty: the next free one)', placeholder='105'),
    F('hostname', 'name', 'Hostname', required=True, placeholder='web-01'),
    F('template', 'pvetemplate', 'Template (storage:vztmpl/file, or a name to download)', required=True, placeholder='debian-13-standard_13.0-1_amd64.tar.zst'),
    F('storage', 'name', 'Storage for the root disk', required=True, placeholder='local-lvm'),
    F('disk_gb', 'number', 'Root disk, GiB', default='8'), F('cores', 'number', 'Cores', default='1'), F('memory_mb', 'number', 'Memory, MiB', default='512'),
    F('bridge', 'iface', 'Bridge', default='vmbr0'), F('ip', 'pveip', 'Address (dhcp, or address/prefix)', default='dhcp', placeholder='10.0.0.5/24'),
    F('gateway', 'ipv4', 'Gateway (fixed address only)', placeholder='10.0.0.1'),
    F('ssh_key', 'pubkey', 'SSH public key for root'),
    F('password_secret', 'secret', 'Vault secret holding the root password', placeholder='ct-root'),
    F('unprivileged', 'bool', 'Unprivileged', default=True), F('onboot', 'bool', 'Start with the node'), F('start', 'bool', 'Start it now')],
    'help': 'Created with pct on the node, so Proxmox shows it. A template name that is not on the node is downloaded with pveam first. The root password comes from the vault '
            'and never appears on a command line. An existing VMID is left alone.'},
    CT_ARGS, lambda p: f'Proxmox container {p["hostname"]} on {p["storage"]}', check_ct, ansible_of('t_pve_ct', CT_ARGS))


# ── a VM ────────────────────────────────────────────────────────────
VM_ARGS = ('vmid', 'name', 'source', 'iso', 'image', 'storage', 'disk_gb', 'cores', 'memory_mb', 'bridge', 'ostype', 'user', 'ssh_key', 'onboot', 'start')


def check_vm(conn, c, h, p, say):
    from . import inframeasure, steps_vm
    if not pvenode.is_proxmox_host(conn, h['name']):
        say('crit', f'{h["name"]} is not a Proxmox VE node: this step runs qm there, so the VM shows in Proxmox. Use the generic VM steps on a plain host')
        return
    if not HOSTNAME.fullmatch(p['name']):
        say('crit', 'a VM name is letters, digits and hyphens, with dots between labels')
    if p['source'] == 'iso' and (not p.get('iso') or p.get('image')):
        say('crit', 'from an ISO: name the ISO image and leave the cloud image empty')
    elif p['source'] == 'image' and (not p.get('image') or p.get('iso')):
        say('crit', 'from a cloud image: choose the image and leave the ISO empty')
    _new_vmid(conn, h, p, say)
    node = (inframeasure.reading(conn, h['name']) or {}).get('proxmox_node')
    if not node:
        say('note', f'the storages and ISO images of {h["name"]} are not read yet: the script checks when it runs')
    else:
        stores = {s['name']: s for s in node.get('storages') or []}
        disks = stores.get(p['storage'])
        if not disks:
            say('crit', f'{h["name"]} has no storage {p["storage"]}: it has {", ".join(sorted(stores)) or "none"}')
        elif disks.get('content') and 'images' not in disks['content']:
            say('crit', f'{p["storage"]} does not hold VM disks (content {", ".join(disks["content"])}): choose one with images, such as '
                        + (', '.join(n for n, s in sorted(stores.items()) if 'images' in (s.get('content') or [])) or 'none here'))
        if p['source'] == 'iso' and p.get('iso') and p['iso'] not in {i['volid'] for i in node.get('isos') or []}:
            say('crit', f'{p["iso"]} is not among the ISO images of {h["name"]}: upload it in Proxmox first')
    if p['source'] == 'image':
        if p.get('image') in steps_vm.IMAGES:
            say('ok', f'{steps_vm.IMAGES[p["image"]][0]}, downloaded to a temporary folder and checked against the checksum its publisher lists')
        if not p.get('ssh_key'):
            say('warn', f'no SSH key: there is no way to log in as {p["user"]} (a cloud image has no password)')
        _say_template(conn, h, p, node, say)
    elif p.get('ssh_key'):
        say('note', 'the SSH key and user are used with a cloud image only: an ISO installs by hand')
    if p['source'] == 'iso':
        say('note', 'it boots from the ISO: finish the install on its console in Proxmox')


STORE_ID = re.compile(r'[A-Za-z][A-Za-z0-9_.-]{0,63}')     # a Proxmox VE storage ID, which a snippet's volume names before its colon
FILE_STORES = ('dir', 'nfs', 'cifs', 'cephfs', 'glusterfs', 'btrfs')       # the kinds of storage whose content may hold snippets


def _say_template(conn, h, p, node, say):
    """The check of a cloud-init template on a pve-vm step: the template as every VM step checks it (rendered as the snippet would be),
    then where it goes. A storage of the node whose content holds snippets takes the rendered files as cicustom snippets (snippet_storage
    chooses one); with none, Proxmox's own cloud-init options carry what they can, and every field they cannot is listed: a warn, or a
    crit with cloudinit_strict. Without a reading of the node, the script looks."""
    tmpl = cloudinit_store.say_step(conn, p, 'pve-snippet', say, login=p.get('user') or 'admin', host=h['name'], step='pve-vm')
    if tmpl is None:
        return
    m = cloudinit_store.FIELD.fullmatch(p['cloudinit'])
    tv, host, strict = f'{m["name"]} v{m["version"]}', h['name'], bool(p.get('cloudinit_strict'))
    snip = p.get('snippet_storage') or ''
    if snip and not STORE_ID.fullmatch(snip):
        say('crit', f'{snip} is not a Proxmox VE storage ID (a letter, then letters, digits, _ . -)')
        return
    stem = f'sf-{p.get("vmid") or "VMID"}-{p["name"]}'
    files = f'user-data{" and network-config" if tmpl["network"]["mode"] != "image" else ""} of {tv}'
    where = f'{stem}-user.yaml' + (f' and {stem}-net.yaml' if tmpl['network']['mode'] != 'image' else '')
    stays = (f'a snippet stays on {host} when the VM is removed outside StorageForge, and a VM that moves to another node needs its snippets '
             'on a storage both nodes share')
    if not node:
        say('note', f'the storages of {host} are not read yet: the script writes the {files} as snippets when a storage of the node holds them, and '
                    + ('stops otherwise' if strict else "otherwise sets what Proxmox's own cloud-init options carry and leaves the rest out"))
        say('note', stays)
        return
    stores = {s['name']: s for s in node.get('storages') or []}
    holding = sorted(n for n, s in stores.items() if 'snippets' in (s.get('content') or []) and s.get('active'))
    if snip:
        if snip not in stores:
            say('crit', f'{host} has no storage {snip}: ' + (f'{", ".join(holding)} {"holds" if len(holding) == 1 else "hold"} snippets' if holding else 'none holds snippets'))
            return
        if 'snippets' not in (stores[snip].get('content') or []):
            say('crit', f'{snip} does not hold snippets on {host} (content {", ".join(stores[snip].get("content") or []) or "none"}): add snippets to its content'
                        + (f', or choose {" or ".join(holding)}' if holding else ''))
            return
        if not stores[snip].get('active'):
            say('warn', f'{snip} is not active on {host}: the script stops unless it is when it runs')
        chosen = snip
    elif holding:
        chosen = holding[0]
        if len(holding) > 1:
            say('note', f'{", ".join(holding)} hold snippets: the script takes {chosen}, and the snippet storage field chooses another')
    else:
        try:
            left = cloudinit_store.render_step(conn, p, 'pve-native')[0].qm['left_out']
        except (LookupError, ValueError):
            left = None
        if left is None:
            return
        text = (f"no storage on {host} holds snippets, so Proxmox's own cloud-init options carry what they can: the login account and its key, the "
                'addresses and gateway of the first card, DNS servers and search domain, and upgrading packages. ')
        if left:
            fit = next((n for n, s in sorted(stores.items()) if s.get('type') in FILE_STORES), 'local')
            say('crit' if strict else 'warn', text + f'These fields of {tv} cannot be carried and are left out: {", ".join(left)}. To carry them, add snippets '
                                                     f"to a storage's content (Datacenter > Storage > {fit} > Content) and measure {host} again")
        else:
            say('ok', text + f'They carry all of {tv}')
        return
    say('ok', f'{files} go to {chosen}:snippets/{where}, set as cicustom')
    say('note', stays)


def validate_vm(conn, body: dict) -> dict:
    """Before a plan is checked or saved: a source brings its own field and not the other's, and a cloud-init template comes with a cloud
    image only (an ISO installs by hand and runs no cloud-init)."""
    for i, t in enumerate(body.get('tasks') or [], 1):
        if t.get('type') != 'pve-vm':
            continue
        p = t.get('params') or {}
        src, iso, image = str(p.get('source') or ''), str(p.get('iso') or '').strip(), str(p.get('image') or '').strip()
        if src == 'iso' and not iso:
            raise ValueError(f'task {i}: a VM from an ISO needs the ISO image')
        if src == 'iso' and image:
            raise ValueError(f'task {i}: a VM from an ISO takes no cloud image')
        if src == 'image' and not image:
            raise ValueError(f'task {i}: a VM from a cloud image needs the image')
        if src == 'image' and iso:
            raise ValueError(f'task {i}: a VM from a cloud image takes no ISO')
        tmpl = str(p.get('cloudinit') or '').strip()
        if src == 'iso' and tmpl and tmpl.lower() != cloudinit_store.LOGIN_ONLY:
            raise ValueError(f'task {i}: a VM from an ISO takes no cloud-init template: it runs no cloud-init through this step')
    return body


def _vm_title(p):
    return f'Proxmox VM {p["name"]} from {p.get("iso") or p.get("image")}'


def _vm_fields():
    from . import steps_vm
    return [F('vmid', 'vmid', 'VMID (empty: the next free one)', placeholder='106'),
            F('name', 'name', 'Name', required=True, placeholder='app-01'),
            F('source', 'choice', 'Install from', options=['iso', 'image'], required=True, default='image'),
            F('iso', 'pveiso', 'ISO image on the node (iso only)', placeholder='local:iso/debian-13.iso'),
            F('image', 'choice', 'Cloud image (image only)', options=[''] + list(steps_vm.IMAGES), default=''),
            F('storage', 'name', 'Storage for the disk', required=True, placeholder='local-lvm'),
            F('disk_gb', 'number', 'Disk, GiB', default='32'), F('cores', 'number', 'Cores', default='2'), F('memory_mb', 'number', 'Memory, MiB', default='2048'),
            F('bridge', 'iface', 'Bridge', default='vmbr0'), F('ostype', 'choice', 'Guest type', options=['l26', 'win11', 'other'], default='l26'),
            F('user', 'name', 'Login user (cloud image only)', default='admin'), F('ssh_key', 'pubkey', 'SSH public key (cloud image only)'),
            F('onboot', 'bool', 'Start with the node'), F('start', 'bool', 'Start it now'),
            # a cloud-init template, pinned when the plan is saved (cloudinit_store.pin_steps), with a cloud image only; none of these is a word
            # of t_pve_vm's line (VM_ARGS), so a step without a template keeps its line
            F('cloudinit', 'cloudinit', 'Cloud-init template (cloud image only; empty: the login account only)', added=True, placeholder='web-base'),
            F('cloudinit_values', 'tvalues', "The template's parameters", added=True, placeholder='address=10.0.4.21%2F24'),
            F('snippet_storage', 'name', 'Storage for its snippets (empty: the first that holds snippets)', added=True, placeholder='local'),
            F('cloudinit_strict', 'bool', 'Refuse rather than leave fields out (no snippets storage)', added=True)]


def _vm_args_of(conn, t) -> list[str]:
    """More words for t_pve_vm: none for Login only, which Proxmox's own qm set options carry (an empty word would add '' to its line).
    With a cloud-init template, the version its plan pinned (a name never pinned, a vault key changed since, or a secret it names is
    refused): its user-data and network-config as the snippets hold them, its qm set options for a node with no snippets storage
    (cloudinit.pve_qm_word), the storage the step names for its snippets, whether to refuse rather than leave fields out, and its label."""
    p = t['params']
    if not str(p.get('cloudinit') or '').strip():
        return []
    pinned = cloudinit_store.resolve(conn, p.get('cloudinit'))
    if pinned is None:
        return []
    if p.get('source') != 'image':
        raise ValueError('a VM from an ISO takes no cloud-init template: it runs no cloud-init through this step')
    if not HOSTNAME.fullmatch(str(p.get('name') or '')):
        raise ValueError('with a cloud-init template, a VM name is letters, digits and hyphens, with dots between labels: it names its snippets')
    snip = str(p.get('snippet_storage') or '')
    if snip and not STORE_ID.fullmatch(snip):
        raise ValueError(f'{snip} is not a Proxmox VE storage ID')
    vm = cloudinit_store.vm_of(p, pinned)
    r = cloudinit.render(pinned['body'], vm, 'pve-snippet')
    native = cloudinit.render(pinned['body'], vm, 'pve-native')
    return [cloudinit.word(r.files['user-data']), cloudinit.word(r.files['network-config']), cloudinit.word(cloudinit.pve_qm_word(native)),
            snip, '1' if p.get('cloudinit_strict') else '', cloudinit_store.label(pinned, r)]


_vm_plain = ansible_of('t_pve_vm', VM_ARGS, args_of=_vm_args_of)


def _vm_ansible(t, conn=None):
    """The pve-vm step as one shell task. With a cloud-init template it carries only the functions t_pve_vm calls and the cloud-init kit,
    so its words leave room under the kernel's 128 KiB limit on the one argument bash -c takes; without one, the task is as it was."""
    if not str(t['params'].get('cloudinit') or '').strip():
        return _vm_plain(t, conn)
    q = shlex.quote
    words = changes.words_of(t['params'], VM_ARGS) + _vm_args_of(conn, t)
    return changes.shell_task(t, ANSIBLE_HEAD + _vm_helpers() + changes.bash_fn(BASH, 'pve_free_vmid', 'pve_vm_undo', 'pve_vm_make', 'pve_vm_snippets',
                                                                                 'pve_vm_ci', 't_pve_vm')
                              + cloudinit.BASH + '\nt_pve_vm ' + ' '.join(q(w) for w in words) + '\n')


changes.CHECKS['pveiso'] = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}:iso/[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}')
changes.PREPARE.append(validate_vm)
changes.LONG_RUN['pve-vm'] = lambda p: p.get('source') == 'image'     # a cloud image is downloaded and imported
changes.register('pve-vm', {'group': 'Proxmox VE', 'label': 'Create a Proxmox VM', 'fields': _vm_fields(),
    'help': 'Created with qm on the node, so Proxmox shows it. From an ISO on the node it boots the installer. From a cloud image it downloads the image to a temporary folder, '
            'checks it against the publisher checksum, imports it as the disk and sets a cloud-init login for your key. An existing VMID is left alone. '
            'A cloud-init template goes to the node as snippets when a storage holds them, or else through Proxmox\'s own options, as far as they carry it.'},
    VM_ARGS, _vm_title, check_vm, _vm_ansible, args_of=_vm_args_of)

changes.EXTRA_BASH.append(BASH)
