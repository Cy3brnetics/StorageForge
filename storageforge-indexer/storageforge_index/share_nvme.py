"""NVMe over TCP shares: the kernel's nvmet target on the server, nvme-cli on the one client.

NVMe/TCP exports a block device, not a folder. The server backs it with a sparse file NAME.img in the share's folder, attached to a loop
device (or with a block device the share names instead) and exports it as namespace 1 of the subsystem
nqn.2026-11.org.storageforge:<server>.<name> through configfs. Only the client's host NQN, nqn.2026-11.org.storageforge:host:<client>,
may connect (attr_allow_any_host is 0). configfs is empty after a reboot, so a script StorageForge writes
(/etc/storageforge/nvmet/NAME.sh) rebuilds the configuration, and a oneshot unit storageforge-nvmet-NAME.service runs it at boot.

Client: a unit named like every other share unit connects at boot (nvme connect -t tcp), finds the namespace by its subsystem NQN, makes
a filesystem only when the disk is blank and the mount asks for one, and mounts it by UUID. Stopping the unit unmounts and disconnects.

A block device with an ordinary filesystem must be mounted by one host at a time, so the share allows exactly one client mount.
"""
from __future__ import annotations

import re

from . import netshares
from .blockshares import BASH as BLOCK_BASH, BOOT, format_note, one_client
from .moves import host_slug
from .netshares import Driver, Field

NAME = re.compile(r'[a-z0-9][a-z0-9._-]{0,40}')
DEVICE = re.compile(r'/dev/[A-Za-z0-9][A-Za-z0-9._/-]{0,100}')
PREFIX = 'nqn.2026-11.org.storageforge'
CHAP_DHGROUPS = ('null', 'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192')


def nqn(server: str, name: str) -> str:
    return f'{PREFIX}:{host_slug(server)}.{name}'


BASH = BLOCK_BASH + r"""
nvme_nqn() { echo "nqn.2026-11.org.storageforge:$SERVER.$1"; }   # SHARE NAME -> its subsystem NQN
# The two functions below are copied into the boot script of each share (declare -f), so they use no helper of this script and no glob
# (set -f is in force here). NVMET, NQN, DEV, FILE, PORT, ADDR, FAM, HOSTS, CHAP_FILE, CHAP_DHGROUP, TLS and TLS_PSK_FILE are variables of the caller.
nvmet_up() {
  local dev=$DEV s p ns h l want k
  modprobe nvmet; modprobe nvmet-tcp
  mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config
  if [[ -n $FILE ]]; then
    [[ -f $FILE ]] || { echo "$FILE is missing" >&2; return 1; }
    dev=$(losetup -j "$FILE" -O NAME -n | head -n 1)
    if [[ -n $dev ]]; then
      losetup -c "$dev" 2>/dev/null || true
    else
      dev=$(losetup -f --show "$FILE")
    fi
  fi
  [[ -b $dev ]] || { echo "$dev is not a block device" >&2; return 1; }
  s=$NVMET/subsystems/$NQN; ns=$s/namespaces/1; p=$NVMET/ports/$PORT
  [[ -d $s ]] || mkdir "$s"
  echo 0 >"$s/attr_allow_any_host"
  [[ -d $ns ]] || mkdir "$ns"
  if [[ $(cat "$ns/device_path") != "$dev" || $(cat "$ns/enable") != 1 ]]; then
    echo 0 >"$ns/enable" 2>/dev/null || true
    echo "$dev" >"$ns/device_path"
    echo 1 >"$ns/enable"
  elif [[ ${REVALIDATE:-0} == 1 ]]; then
    if [[ -w $ns/revalidate_size ]]; then
      echo 1 >"$ns/revalidate_size"
    else
      echo 0 >"$ns/enable" 2>/dev/null || true
      echo 1 >"$ns/enable"
    fi
  fi
  for h in ${HOSTS[@]+"${HOSTS[@]}"}; do
    [[ -d $NVMET/hosts/$h ]] || mkdir "$NVMET/hosts/$h"
    if [[ -n ${CHAP_FILE:-} ]]; then
      [[ -r $CHAP_FILE ]] || { echo "CHAP key file $CHAP_FILE is missing" >&2; return 1; }
      [[ -w $NVMET/hosts/$h/dhchap_key ]] || { echo "kernel lacks nvmet dhchap_key (Linux 6.0+ with NVME_TARGET_AUTH required)" >&2; return 1; }
      IFS= read -r k <"$CHAP_FILE"
      printf "%s" "$k" >"$NVMET/hosts/$h/dhchap_key"; k=
      [[ -w $NVMET/hosts/$h/dhchap_hash ]] && printf "%s" "hmac(sha512)" >"$NVMET/hosts/$h/dhchap_hash"
      [[ -w $NVMET/hosts/$h/dhchap_dhgroup ]] && printf "%s" "${CHAP_DHGROUP:-null}" >"$NVMET/hosts/$h/dhchap_dhgroup"
    fi
    [[ -L $s/allowed_hosts/$h ]] || ln -s "$NVMET/hosts/$h" "$s/allowed_hosts/$h"
  done
  want=" ${HOSTS[*]-} "
  while IFS= read -r l; do
    [[ $want == *" $l "* ]] || rm -f -- "$s/allowed_hosts/$l"
  done < <(find "$s/allowed_hosts" -mindepth 1 -maxdepth 1 -printf "%f\n")
  if [[ ${TLS:-0} == 1 ]]; then
    [[ -r ${TLS_PSK_FILE:-} ]] || { echo "TLS PSK file ${TLS_PSK_FILE:-} is missing" >&2; return 1; }
    command -v tlshd >/dev/null || { echo "tlshd (ktls-utils) is required for NVMe/TCP TLS" >&2; return 1; }
    grep -q -- "--keyfile" < <(nvme tls-key --help 2>&1) || { echo "nvme-cli 2.10+ with tls-key --import --keyfile is required (never passing PSK on argv)" >&2; return 1; }
    nvme tls-key --import --keyfile "$TLS_PSK_FILE" >/dev/null || { echo "failed to import NVMe TLS PSK from $TLS_PSK_FILE" >&2; return 1; }
  fi
  if [[ ! -d $p ]]; then
    mkdir "$p"
    echo "$ADDR" >"$p/addr_traddr"; echo tcp >"$p/addr_trtype"; echo "$PORT" >"$p/addr_trsvcid"; echo "$FAM" >"$p/addr_adrfam"
  fi
  if [[ ${TLS:-0} == 1 ]]; then
    [[ -w $p/param_tsas && -w $p/param_sectype ]] || { echo "kernel lacks nvmet TLS configfs attributes (Linux 6.7+ with NVME_TARGET_TCP_TLS required)" >&2; return 1; }
    echo tls1.3 >"$p/param_tsas"
    echo tls >"$p/param_sectype"
  fi
  [[ -L $p/subsystems/$NQN ]] || ln -s "$s" "$p/subsystems/$NQN"
}
nvmet_teardown() { # NQN -> the subsystem, its namespaces, its allowed hosts and its links on the ports gone; a port left with none goes too
  local s=$NVMET/subsystems/$1 l n
  while IFS= read -r l; do
    rm -f -- "$l"; rmdir "${l%/subsystems/*}" 2>/dev/null || true
  done < <(find "$NVMET/ports" -mindepth 3 -maxdepth 3 -type l -name "$1" 2>/dev/null)
  [[ -d $s ]] || return 0
  while IFS= read -r l; do rm -f -- "$s/allowed_hosts/$l"; done < <(find "$s/allowed_hosts" -mindepth 1 -maxdepth 1 -printf "%f\n")
  while IFS= read -r n; do
    echo 0 >"$s/namespaces/$n/enable" 2>/dev/null || true
    rmdir "$s/namespaces/$n"
  done < <(find "$s/namespaces" -mindepth 1 -maxdepth 1 -type d -printf "%f\n")
  rmdir "$s"
}
nvmet_main() { # the end of every boot script: what it does with its first word
  cat <<"EOF"
case ${1:-} in
  up) nvmet_up ;;
  down)
    nvmet_teardown "$NQN" || true
    if [[ -n $FILE ]]; then
      d=$(losetup -j "$FILE" -O NAME -n | head -n 1)
      [[ -z $d ]] || losetup -d "$d" || true
    fi ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
EOF
}
nvmet_ours() { # the StorageForge subsystems of this server that are in configfs now
  find "$NVMET/subsystems" -mindepth 1 -maxdepth 1 -name "nqn.2026-11.org.storageforge:$SERVER.*" -printf "%f\n" 2>/dev/null | sort || true
}
server_nvme() {
  local NVMET=${SF_NVMET_ROOT:-/sys/kernel/config/nvmet} dir=${SF_NVMET_DIR:-/etc/storageforge/nvmet}
  local modconf=${SF_NVMET_MODLOAD:-/etc/modules-load.d/storageforge-nvmet.conf}
  local i j idx=() keep=() scripts=" " want=" " name n file dev size port param unit script body ubody hosts hl h changed grew addr fam clients f rc chap_sec chap_dh chap_file tls tls_sec tls_file src
  mapfile -t idx < <(indices_of NVME)
  for i in ${idx[@]+"${idx[@]}"}; do
    n=$(nvme_nqn "${E_NAME[$i]}"); want+="$n "; keep+=("storageforge-nvmet-${E_NAME[$i]}.service"); scripts+="${E_NAME[$i]}.sh "
  done
  if ((!${#idx[@]})) && ! compgen -G "/etc/systemd/system/storageforge-nvmet-*" >/dev/null && [[ ! -d $dir && ! -e $modconf ]] && [[ -z $(nvmet_ours) ]]; then
    return 0
  fi
  section "NVMe over TCP server (kernel nvmet)"
  if ((${#idx[@]})); then
    if command -v modinfo >/dev/null && ! { modinfo nvmet-tcp >/dev/null 2>&1 || [[ -d /sys/module/nvmet_tcp ]]; }; then
      conflict "this kernel has no nvmet-tcp module: NVMe over TCP needs Linux 5.0 or later built with NVME_TARGET_TCP"; return 0
    fi
    MANAGED_FILES+=("$modconf")
    own_file "$modconf" "nvmet"$'\n'"nvmet-tcp" || true
    if ((APPLY)); then
      modprobe nvmet && modprobe nvmet-tcp || { conflict "could not load the nvmet and nvmet-tcp modules"; return 0; }
      mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config || { conflict "could not mount configfs"; return 0; }
    elif [[ ! -d $NVMET ]]; then missing "the nvmet and nvmet-tcp modules are not loaded"; fi
    addr=$SERVER_ADDR; fam=ipv4
    if [[ $addr == *:* ]]; then fam=ipv6
    elif [[ ! $addr =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then info "$addr is a name, not an address: the port listens on 0.0.0.0, and the firewall rule limits who may reach it"; addr=0.0.0.0; fi
  fi
  for i in ${idx[@]+"${idx[@]}"}; do
    name=${E_NAME[$i]}; n=$(nvme_nqn "$name"); param=${E_PARAM[$i]}; file=; unit=storageforge-nvmet-$name.service; script=$dir/$name.sh; grew=0
    dev=$(par device "$param"); size=$(par size_gb "$param"); port=$(par port "$param"); port=${port:-4420}
    chap_sec=$(par chap_secret "$param"); chap_dh=$(par chap_dhgroup "$param"); chap_dh=${chap_dh:-null}; chap_file=
    tls=$(par tls "$param"); tls_sec=$(par tls_psk_secret "$param"); tls_file=
    if [[ -n $dev ]]; then
      if [[ ! -b $dev ]]; then conflict "$dev is not a block device on $(uname -n)"; continue; fi
      if command -v lsblk >/dev/null && [[ -n $(lsblk -nro MOUNTPOINT "$dev" 2>/dev/null | tr -d "[:space:]") ]]; then
        conflict "$dev (or a partition of it) is mounted here: a disk in use cannot also be exported"; continue
      fi
      ok "backing device $dev"
    else
      file=${E_PATH[$i]}/$name.img
      share_dir "${E_PATH[$i]}"
      rc=0; blk_image "$file" "$size" GB 1 || rc=$?
      if ((rc == 1)); then continue; fi
      if ((rc == 3)); then grew=1; fi
    fi
    if [[ -n $chap_sec ]]; then
      chap_file=$dir/$name.dhchap; scripts+="$name.dhchap "
      if ((APPLY)); then
        src=$(secret "$chap_sec")
        [[ -n $src ]] || { conflict "vault secret $chap_sec for NVMe DH-HMAC-CHAP is not on this host: deploy from StorageForge"; continue; }
        (umask 077; mkdir -p "$dir" && install -m 600 -- "$src" "$chap_file") || { conflict "could not write $chap_file"; continue; }
      elif [[ -s $chap_file ]]; then ok "$chap_file (refreshed from vault secret $chap_sec on --apply)"
      else missing "$chap_file (from vault secret $chap_sec)"; fi
    fi
    if [[ $tls == 1 ]]; then
      tls_file=$dir/$name.tlspsk; scripts+="$name.tlspsk "
      if ((APPLY)); then
        command -v tlshd >/dev/null || { conflict "tlshd (ktls-utils) is required on $(uname -n) for NVMe/TCP TLS"; continue; }
        grep -q -- "--keyfile" < <(nvme tls-key --help 2>&1) || { conflict "nvme-cli 2.10+ (nvme tls-key --import --keyfile) is required for NVMe/TCP TLS so the PSK never appears on argv"; continue; }
        src=$(secret "$tls_sec")
        [[ -n $src ]] || { conflict "vault secret $tls_sec for NVMe TLS PSK is not on this host: deploy from StorageForge"; continue; }
        (umask 077; mkdir -p "$dir" && install -m 600 -- "$src" "$tls_file") || { conflict "could not write $tls_file"; continue; }
      elif [[ -s $tls_file ]]; then ok "$tls_file (refreshed from vault secret $tls_sec on --apply)"
      else missing "$tls_file (from vault secret $tls_sec)"; fi
    fi
    hosts=(); hl=
    for j in "${!C_PROTO[@]}"; do
      [[ ${C_PROTO[$j]} == NVME && ${C_NAME[$j]} == "$name" ]] || continue
      h="nqn.2026-11.org.storageforge:host:${C_HOST[$j]}"; hosts+=("$h"); hl+=$(printf "%q " "$h")
    done
    body=$(printf "NVMET=%q\nNQN=%q\nDEV=%q\nFILE=%q\nPORT=%q\nADDR=%q\nFAM=%q\nHOSTS=(%s)\nCHAP_FILE=%q\nCHAP_DHGROUP=%q\nTLS=%q\nTLS_PSK_FILE=%q\n" "$NVMET" "$n" "$dev" "$file" "$port" "$addr" "$fam" "$hl" "$chap_file" "$chap_dh" "${tls:-0}" "$tls_file")
    body="#!/bin/bash"$'\n'"# Written by StorageForge: puts the NVMe over TCP subsystem $n back in configfs, which a reboot empties. Run by $unit."$'\n'"set -eu"$'\n'"$body"$'\n'"$(declare -f nvmet_up nvmet_teardown)"$'\n'"$(nvmet_main)"
    ubody="# Written by StorageForge: the NVMe over TCP share $name of $SERVER.
[Unit]
Description=StorageForge NVMe over TCP share $name: export $n
Wants=network-online.target
After=network-online.target${file:+
RequiresMountsFor=${E_PATH[$i]}}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash \"$script\" up
ExecStop=/bin/bash \"$script\" down

[Install]
WantedBy=multi-user.target"
    MANAGED_FILES+=("$script")
    changed=0
    own_file "$script" "$body" && changed=1
    unit_file "$unit" "$ubody" && changed=1
    if ((APPLY)); then
      if systemctl is-active -q "$unit"; then
        if ((changed)); then systemctl restart "$unit" || conflict "could not restart $unit: journalctl -u $unit"
        elif ((grew)); then REVALIDATE=1 /bin/bash "$script" up && doing "revalidated resized NVMe namespace for $n" || conflict "could not revalidate resized NVMe namespace for $n"; fi
      else systemctl enable --now "$unit" >/dev/null 2>&1 || conflict "$unit did not start: journalctl -u $unit"; fi
    fi
    if [[ -d $NVMET/subsystems/$n/allowed_hosts && -L $NVMET/ports/$port/subsystems/$n ]]; then ok "$n is exported on port $port"
    elif ((!APPLY)); then missing "$n is not exported yet"
    else conflict "$n is not in configfs after $unit started: journalctl -u $unit"; fi
    clients=$(printf "%s " "${E_CLIENTS[$i]}")
    open_port "NVMe over TCP $name" "$port/tcp" "$clients"
  done
  # What StorageForge made for shares the design no longer has: units (their stop takes the export down), anything still in
  # configfs under this server NQN prefix, and the scripts. Subsystems of anyone else are never looked at.
  drop_units storageforge-nvmet- ${keep[@]+"${keep[@]}"}
  while IFS= read -r n; do
    [[ -n $n && $want != *" $n "* ]] || continue
    if ((APPLY)); then nvmet_teardown "$n" && doing "removed the subsystem $n" || conflict "could not remove the subsystem $n"
    else missing "would remove the subsystem $n"; fi
  done < <(nvmet_ours)
  while IFS= read -r f; do
    [[ -n $f && $scripts != *" $f "* ]] || continue
    if ((APPLY)); then rm -f -- "$dir/$f"; doing "removed $dir/$f"; else missing "would remove $dir/$f"; fi
  done < <(find "$dir" -maxdepth 1 \( -name "*.sh" -o -name "*.dhchap" -o -name "*.tlspsk" \) -printf "%f\n" 2>/dev/null | sort)
  if ((!${#idx[@]})) && [[ -e $modconf ]]; then
    if ((APPLY)); then backup "$modconf"; rm -f -- "$modconf"; doing "removed $modconf"; else missing "would remove $modconf"; fi
  fi
  return 0
}
nvme_client_sh() { # the part of a client script that does not depend on the mount: blockshares.BOOT's text, then its own
  cat <<"EOF"
""" + BOOT + r"""dev_of() { # the namespace of the subsystem NQN
  local s d
  for s in /sys/class/nvme-subsystem/nvme-subsys*; do
    [[ -r $s/subsysnqn && $(cat "$s/subsysnqn") == "$NQN" ]] || continue
    for d in "$s"/nvme*n*; do [[ -e $d ]] && { echo "/dev/${d##*/}"; return 0; }; done
  done
  return 1
}
start() {
  local dev= uuid n tls_flag=
  modprobe nvme-tcp 2>/dev/null
  if [[ ${TLS:-0} == 1 ]]; then
    [[ -r ${TLS_PSK_FILE:-} ]] || { echo "TLS PSK file ${TLS_PSK_FILE:-} is missing" >&2; return 1; }
    nvme tls-key --import --keyfile "$TLS_PSK_FILE" >/dev/null || return 1
    tls_flag=--tls
  fi
  if ! dev_of >/dev/null; then
    if [[ -n ${CHAP_CFG:-} ]]; then
      [[ -r $CHAP_CFG ]] || { echo "NVMe CHAP config $CHAP_CFG is missing" >&2; return 1; }
      nvme connect-all --config "$CHAP_CFG" || return 1
    else
      nvme connect -t tcp -a "$ADDR" -s "$PORT" -n "$NQN" ${tls_flag:+$tls_flag} || return 1
    fi
  fi
  for n in $(seq 1 30); do dev=$(dev_of) && break; sleep 1; done
  [[ -b $dev ]] || { echo "no namespace for $NQN after connecting" >&2; return 1; }
  udevadm settle 2>/dev/null || true
  blk_ready "$dev" "$FORMAT" || return 1
  uuid=$(blkid -p -o value -s UUID "$dev" 2>/dev/null) || uuid=
  [[ -n $uuid ]] || { echo "$dev holds no filesystem: choose a format for the mount, or make one by hand" >&2; return 1; }
  mkdir -p "$TARGET"
  mountpoint -q "$TARGET" || mount ${OPTS:+-o "$OPTS"} "UUID=$uuid" "$TARGET"
}
stop() {
  if mountpoint -q "$TARGET"; then umount "$TARGET" || return 1; fi
  nvme disconnect -n "$NQN" >/dev/null 2>&1 || true
  return 0
}
case ${1:-} in
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
EOF
}
nvme_script() { echo "${SF_NVME_DIR:-/etc/storageforge/nvme}/$SERVER/$(share_unit "$1" | tr -c "A-Za-z0-9_.\n-" _).sh"; }   # TARGET -> its client script
client_nvme() {
  local i=$1 t=${C_TARGET[$1]} n port fmt unit script hostnqn cur body ubody changed=0 etc=${SF_NVME_ETC:-/etc/nvme} cdir=${SF_NVME_DIR:-/etc/storageforge/nvme}/$SERVER
  local chap_sec chap_cfg= tls tls_sec tls_file= src k tls_json=false
  n=$(nvme_nqn "${C_NAME[$i]}"); port=$(par port "${C_PARAM[$i]}"); fmt=$(par format "${C_PARAM[$i]}")
  chap_sec=$(par chap_secret "${C_PARAM[$i]}"); tls=$(par tls "${C_PARAM[$i]}"); tls_sec=$(par tls_psk_secret "${C_PARAM[$i]}")
  unit=$(share_unit "$t").service; script=$(nvme_script "$t"); hostnqn=nqn.2026-11.org.storageforge:host:$ME
  section "mount ${C_SOURCE[$i]} at $t (NVMe over TCP)"
  need_cmd nvme "NVMe tools" nvme-cli nvme-cli nvme-cli nvme-cli || return 0
  if command -v modinfo >/dev/null && ! { modinfo nvme-tcp >/dev/null 2>&1 || [[ -d /sys/module/nvme_tcp ]]; }; then
    conflict "this kernel has no nvme-tcp module: NVMe over TCP needs Linux 5.0 or later built with NVME_TCP"; return 0
  fi
  # The server lets in only this name, so a hostnqn another tool made is never overwritten: that is for the operator to decide.
  cur=$(head -n 1 "$etc/hostnqn" 2>/dev/null || true)
  if [[ $cur == "$hostnqn" ]]; then ok "$etc/hostnqn is $hostnqn"
  elif [[ -z $cur || $cur == nqn.2026-11.org.storageforge:host:* ]]; then
    if ((APPLY)); then mkdir -p "$etc" && printf "%s\n" "$hostnqn" >"$etc/hostnqn" && durable "$etc/hostnqn" && doing "wrote $etc/hostnqn ($hostnqn)"
    else missing "$etc/hostnqn ($hostnqn)"; fi
  else conflict "$etc/hostnqn holds $cur, which StorageForge did not write, and $SERVER only lets $hostnqn in: remove that file (or replace its line) and deploy again"; return 0; fi
  own_file "${SF_NVME_MODLOAD:-/etc/modules-load.d/storageforge-nvme-tcp.conf}" "nvme-tcp" || true
  if [[ $fmt != none && -n $fmt ]] && ! command -v "mkfs.$fmt" >/dev/null; then
    if ((APPLY)); then conflict "mkfs.$fmt is not installed: install $([[ $fmt == xfs ]] && echo xfsprogs || echo e2fsprogs)"; return 0
    else missing "mkfs.$fmt (install $([[ $fmt == xfs ]] && echo xfsprogs || echo e2fsprogs))"; fi
  fi
  if [[ $tls == 1 ]]; then
    tls_file=${script%.sh}.tlspsk; tls_json=true
    if ((APPLY)); then
      command -v tlshd >/dev/null || { conflict "tlshd (ktls-utils) is required on $(uname -n) for NVMe/TCP TLS"; return 0; }
      grep -q -- "--keyfile" < <(nvme tls-key --help 2>&1) || { conflict "nvme-cli 2.10+ (nvme tls-key --import --keyfile) is required for NVMe/TCP TLS so the PSK never appears on argv"; return 0; }
      src=$(secret "$tls_sec")
      [[ -n $src ]] || { conflict "vault secret $tls_sec for NVMe TLS PSK is not on this host: deploy from StorageForge"; return 0; }
      (umask 077; mkdir -p "$cdir" && install -m 600 -- "$src" "$tls_file") || { conflict "could not write $tls_file"; return 0; }
    elif [[ -s $tls_file ]]; then ok "$tls_file (refreshed from vault secret $tls_sec on --apply)"
    else missing "$tls_file (from vault secret $tls_sec)"; fi
  fi
  if [[ -n $chap_sec ]]; then
    chap_cfg=${script%.sh}.json
    if ((APPLY)); then
      grep -q -- "--config" < <(nvme connect-all --help 2>&1) || { conflict "this nvme-cli has no --config option to pass a DH-HMAC-CHAP key without putting it on argv: install nvme-cli 2.0 or later"; return 0; }
      src=$(secret "$chap_sec")
      [[ -n $src ]] || { conflict "vault secret $chap_sec for NVMe DH-HMAC-CHAP is not on this host: deploy from StorageForge"; return 0; }
      IFS= read -r k <"$src"
      (umask 077; mkdir -p "$cdir" && printf '[{"hostnqn":"%s","subsystems":[{"nqn":"%s","ports":[{"transport":"tcp","traddr":"%s","trsvcid":"%s","dhchap_key":"%s","tls":%s}]}]}]\n' "$hostnqn" "$n" "$SERVER_ADDR" "${port:-4420}" "$k" "$tls_json" >"$chap_cfg" && chmod 600 "$chap_cfg") || { k=; conflict "could not write $chap_cfg"; return 0; }
      k=; doing "wrote $chap_cfg (0600) from vault secret $chap_sec"
    elif [[ -s $chap_cfg ]]; then ok "$chap_cfg (refreshed from vault secret $chap_sec on --apply)"
    else missing "$chap_cfg (from vault secret $chap_sec)"; fi
  fi
  body=$(printf "NQN=%q\nADDR=%q\nPORT=%q\nFORMAT=%q\nTARGET=%q\nOPTS=%q\nCHAP_CFG=%q\nTLS=%q\nTLS_PSK_FILE=%q\n" "$n" "$SERVER_ADDR" "${port:-4420}" "${fmt:-none}" "$t" "${C_OPTS[$i]}" "$chap_cfg" "${tls:-0}" "$tls_file")
  body="#!/bin/bash"$'\n'"# Written by StorageForge: connects $n from $SERVER_ADDR and mounts it at $t. Run by $unit."$'\n'"set -u"$'\n'"$body"$'\n'"$(nvme_client_sh)"
  ubody="# Written by StorageForge: the NVMe over TCP share ${C_NAME[$i]} of $SERVER at $t.
[Unit]
Description=StorageForge NVMe over TCP share ${C_NAME[$i]} of $SERVER at $t
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=90
ExecStart=/bin/bash \"$script\" start
ExecStop=/bin/bash \"$script\" stop
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target"
  own_file "$script" "$body" && changed=1
  unit_file "$unit" "$ubody" && changed=1
  if ((APPLY)); then
    if systemctl is-active -q "$unit"; then
      ((changed)) && { systemctl restart "$unit" 2>/dev/null || true; }
    else systemctl enable --now "$unit" >/dev/null 2>&1 || conflict "$unit did not start: journalctl -u $unit"; fi
  fi
  if timeout -k 2 10 mountpoint -q "$t"; then ok "mounted"
  elif ((APPLY)); then conflict "$t is not mounted: journalctl -u $unit"
  else missing "not mounted"; fi
}
cleanup_nvme() { # subsystems of this server that no mount here uses are disconnected, and the scripts of dropped mounts removed
  local i want=" " keep=" " s n f b sys=${SF_NVME_SYS:-/sys/class/nvme-subsystem} dir=${SF_NVME_DIR:-/etc/storageforge/nvme}/$SERVER
  for i in "${!C_HOST[@]}"; do
    [[ ${C_HOST[$i]} == "$ME" && ${C_PROTO[$i]} == NVME ]] || continue
    b=$(basename "$(nvme_script "${C_TARGET[$i]}")" .sh)
    want+="$(nvme_nqn "${C_NAME[$i]}") "; keep+="$b.sh $b.json $b.tlspsk "
  done
  [[ -d $sys || -d $dir ]] || return 0
  section "NVMe over TCP subsystems of $SERVER no mount uses"
  local found=0
  while IFS= read -r s; do
    n=$(cat "$s/subsysnqn" 2>/dev/null || true)
    [[ $n == "nqn.2026-11.org.storageforge:$SERVER."* && $want != *" $n "* ]] || continue
    found=1
    if ((!APPLY)); then missing "would disconnect $n"
    elif nvme disconnect -n "$n" >/dev/null 2>&1; then doing "disconnected $n"
    else conflict "could not disconnect $n (is it mounted?)"; fi
  done < <(find "$sys" -mindepth 1 -maxdepth 1 -name "nvme-subsys*" 2>/dev/null | sort)
  while IFS= read -r f; do
    [[ -n $f && $keep != *" $f "* ]] || continue
    found=1
    if ((APPLY)); then rm -f -- "$dir/$f"; doing "removed $dir/$f"; else missing "would remove $dir/$f"; fi
  done < <(find "$dir" -maxdepth 1 \( -name "*.sh" -o -name "*.json" -o -name "*.tlspsk" \) -printf "%f\n" 2>/dev/null | sort)
  ((found)) || ok "nothing to remove"
  return 0
}
"""


class Nvme(Driver):
    def normalize(self, s: dict) -> dict:
        out = netshares.clean(self.fields, s)
        if out.get('device') and not DEVICE.fullmatch(out['device']):
            raise ValueError('the block device is a path under /dev, such as /dev/sdb or /dev/vg0/lv-nvme')
        if out.get('device') and '..' in out['device']:
            raise ValueError('the block device is a path under /dev, such as /dev/sdb or /dev/vg0/lv-nvme')
        if out.get('device') and out.get('size_gb'):
            raise ValueError('give either a size (a file in the share folder) or a block device, not both')
        return out

    def check(self, conn, hs, srv, e, say):
        st = e.get('settings') or {}
        if not NAME.fullmatch(e['name'] or ''):
            say('crit', 'an NVMe over TCP share needs a name of lowercase letters, digits, . _ - (it is part of the subsystem name)')
        if not st.get('size_gb') and not st.get('device'):
            say('crit', 'set the size of the disk in GB (a file in the share folder) or a block device on the server to export')
        elif st.get('size_gb') and re.search(r'\s', e['path'] or ''):
            say('crit', f'{e["path"]} has a space in it: the disk file lives there, so use a folder without spaces')
        if not one_client(e, say):
            say('crit', 'name the one client that connects: only its NVMe host name is let in')
        if st.get('device'):
            say('note', f'{st["device"]} on {srv["name"]} is exported whole: whatever is on it is what the client sees, and it must not be mounted on the server')
        elif st.get('size_gb'):
            say('note', f'the disk is a sparse {st["size_gb"]} GB file, {e["path"]}/{e["name"]}.img, which takes space as the client writes')
        say('note', 'the kernel target (nvmet-tcp) needs Linux 5.0 or later on the server, and nvme-tcp on the client; '
                    'the deploy loads the modules and keeps them loaded at boot')
        chap = st.get('chap_secret') or ''
        dhg = st.get('chap_dhgroup') or 'null'
        tls = bool(st.get('tls'))
        if chap:
            say('note', f'DH-HMAC-CHAP authentication uses vault secret {chap} (kernel 6.0+ on both ends, delivered via 0600 file and nvme-cli --config, never on argv)')
            if dhg != 'null':
                say('warn', f'DH-HMAC-CHAP dhgroup {dhg} uses classical finite-field DH (no post-quantum option); leave at null for pure symmetric HMAC')
            else:
                say('note', 'DH-HMAC-CHAP uses dhgroup null (pure HMAC-SHA512 over the symmetric secret, quantum-safe)')
        if tls:
            if not st.get('tls_psk_secret'):
                say('crit', 'NVMe/TCP TLS needs a vault secret with the configured TLS PSK (NVMeTLSkey-1:...)')
            else:
                say('note', f'NVMe/TCP TLS 1.3 with PSK secret {st["tls_psk_secret"]} (kernel 6.7+, tlshd from ktls-utils, nvme-cli 2.10+ for --import --keyfile)')
        if not chap and not tls:
            say('warn', 'NVMe over TCP has no password or encryption here: the only check is the client host NQN, which anyone who knows it can claim. '
                        'Keep it on a trusted network or VLAN')
        elif chap and not tls:
            say('note', 'DH-HMAC-CHAP authenticates the client but traffic is unencrypted unless TLS is also enabled')
        if not (e.get('clients') or '').strip():
            say('note', 'no client addresses: the firewall port is opened to any source')

    def check_mount(self, conn, srv, e, mt, ch, say):
        who = f'{ch["name"]}:{mt["path"]}'
        say('note', f'{who} connects as {PREFIX}:host:{host_slug(ch["name"])}, set in /etc/nvme/hostnqn')
        format_note(who, (mt.get('settings') or {}).get('format') or 'none', say)

    def server_params(self, e, srv, hs):
        st = e.get('settings') or {}
        return {'size_gb': st.get('size_gb') or '', 'device': st.get('device') or '', 'port': st.get('port') or 4420,
                'chap_secret': st.get('chap_secret') or '', 'chap_dhgroup': st.get('chap_dhgroup') or 'null',
                'tls': bool(st.get('tls')), 'tls_psk_secret': st.get('tls_psk_secret') or ''}

    def client_params(self, e, mt, srv, hs):
        st = e.get('settings') or {}
        return {'port': st.get('port') or 4420, 'format': (mt.get('settings') or {}).get('format') or 'none',
                'chap_secret': st.get('chap_secret') or '',
                'tls': bool(st.get('tls')), 'tls_psk_secret': st.get('tls_psk_secret') or ''}

    def server_secrets(self, e):
        st = e.get('settings') or {}
        return list(dict.fromkeys(k for k in (st.get('chap_secret'), st.get('tls_psk_secret') if st.get('tls') else None) if k))

    def client_secrets(self, e, mt):
        return self.server_secrets(e)

    def client_source(self, e, address):
        return f'nvme-tcp://{address}/{e["name"]}'


netshares.register(Nvme(
    key='NVME', label='NVMe over TCP',
    help='The kernel NVMe target exports a disk (a file in the share folder, or a block device) to one client, which mounts it as a local disk. One client only; optional DH-HMAC-CHAP and TLS PSK.',
    clients_label='Client addresses', clients_help='Addresses or subnets the firewall port is opened to. The one client that connects is the mount below.',
    fields=[Field('size_gb', 'int', 'Disk size (GB)', 'The disk is a sparse file NAME.img in the share folder. Leave empty to export a block device instead.',
                  options=(1, 1048576), placeholder='100'),
            Field('device', 'path', 'Block device instead', 'A disk or logical volume on the server that nothing mounts, such as /dev/vg0/nvme.', placeholder='/dev/vg0/nvme'),
            Field('port', 'int', 'TCP port', 'NVMe over TCP is 4420.', default=4420, options=(1, 65535)),
            Field('chap_secret', 'secret', 'DH-HMAC-CHAP vault secret', 'Optional vault secret holding a DHHC-1:... key (kernel 6.0+ on both ends).', placeholder='nvme-chap-key'),
            Field('chap_dhgroup', 'choice', 'DH-HMAC-CHAP DH group', 'null is pure HMAC over the symmetric secret (quantum-safe, recommended). ffdhe groups are classical finite-field DH.',
                  options=CHAP_DHGROUPS, default='null'),
            Field('tls', 'bool', 'Require TLS (PSK)', 'NVMe/TCP over TLS 1.3 with a configured PSK (kernel 6.7+ and tlshd from ktls-utils).', default=False),
            Field('tls_psk_secret', 'secret', 'TLS PSK vault secret', 'Vault secret holding an NVMeTLSkey-1:... PSK (imported from a file via nvme tls-key --import --keyfile).', placeholder='nvme-tls-psk')],
    mount_fields=[Field('format', 'choice', 'Make a filesystem', 'Only when the disk is blank. none expects a filesystem already on it.',
                        options=('none', 'ext4', 'xfs'), default='none')],
    needs_client='NVMe tools', bash=BASH))
