"""Plan steps for bonds, addresses, routes and DHCP, written in whatever the host configures its network with: netplan,
NetworkManager, systemd-networkd or ifupdown (docs/change-plans.md).

The script works out which one runs (netplan first, as it writes for networkd or NetworkManager itself), writes the change in
that system's own files or connections, so the host still shows it and a reboot keeps it, and applies it now. Each change is
a file or a connection of its own where the system allows, so taking it away again never touches what the host's admin wrote.
What another file already says is not edited: the step says which file it is in and leaves it to a person.

A change that could cut the path StorageForge comes in on carries the rollback timer of steps_infra.py: the change is
journalled, a systemd timer puts it back after the minutes given, and only a second signed run from the controller (which
can only happen while the path still works) stops the timer. Without a timer, such a change is refused on the host.
"""
from __future__ import annotations

import ipaddress
import re
import shlex

from . import changes
from .changes import F
from .steps_infra import BASH as INFRA_BASH, ROLLBACK, _address_clash, _check_iface, _check_ssh_path, _controller_ips, _net, _nets

BOND_MODES = ['active-backup', '802.3ad', 'balance-rr', 'balance-xor', 'broadcast', 'balance-tlb', 'balance-alb']
IFACE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,14}')
STATE = F('state', 'choice', 'Add or remove', options=['present', 'absent'], default='present')
LIST_NAME = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,27}')       # an nft set name, and with _v4 or _v6 after it, an ipset name of at most 31
# an address-list entry: an address, a network, or a range of addresses as RouterOS writes it (10.0.0.1-10.0.0.9)
changes.CHECKS['netentry'] = re.compile(r'[0-9a-fA-F:.]{2,45}(/\d{1,3}|-[0-9a-fA-F:.]{2,45})?')
changes.CHECKS.setdefault('ipv4', re.compile(r'(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}'))     # as steps_netconsole.py has it

# NAT rules, address lists and drops by address list, built whole from one file per rule or entry under $DIR/net and loaded in
# one go, so taking one out never touches the others, the rollback timer only has to put a file back or take one away and load
# again, and storageforge-fwrules boot loads the same files after a reboot. The step functions below write the files.
NETRULES = r"""#!/usr/bin/env bash
# storageforge-netrules: written by StorageForge. Builds the NAT rules, address lists and drops by address list that plans asked
# for from the files under $DIR/net, and loads them whole: in nftables as table inet storageforge_net, or in iptables chains
# SF-NAT-PRE, SF-NAT-POST, SF-LIST-IN and SF-LIST-FWD with ipset sets. storageforge-fwrules boot runs load after a reboot.
set -u
export LC_ALL=C PATH=${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
DIR=${SF_FW_DIR:-/etc/storageforge/firewall}
NET=$DIR/net
TABLE=storageforge_net

# nftables where it is installed. SF_NET_BACKEND=iptables keeps a host that runs iptables on it although nft is there too
backend() {
  case ${SF_NET_BACKEND:-} in nft|iptables) echo "$SF_NET_BACKEND"; return ;; esac
  if command -v nft >/dev/null; then echo nft; elif command -v iptables >/dev/null; then echo iptables; else echo none; fi
}

# A NAT file holds: chain action proto dport to-address to-port interface source destination source-list destination-list.
# A drop file holds: hook src|dst list proto port interface. A list is a folder of files of one entry each. - is empty.
lists() {
  local d f a
  {
    for d in "$NET"/sets/*/; do [[ -d $d ]] && basename "$d"; done
    for f in "$NET"/nat/*; do [[ -e $f ]] || continue; read -r -a a <"$f"; [[ ${a[9]:--} != - ]] && echo "${a[9]}"; [[ ${a[10]:--} != - ]] && echo "${a[10]}"; done
    for f in "$NET"/filter/*; do [[ -e $f ]] || continue; read -r -a a <"$f"; echo "${a[2]}"; done
  } | sort -u
}
entries() { cat "$NET/sets/$1"/* 2>/dev/null | sort -u; }
has_any() { compgen -G "$NET/nat/*" >/dev/null || compgen -G "$NET/filter/*" >/dev/null || compgen -G "$NET/sets/*/*" >/dev/null; }

# ── nftables ────────────────────────────────────────────────────────
nft_nat() { # the eleven words of a NAT file, then its name
  local chain=$1 proto=$3 dport=$4 to=$5 tport=$6 iface=$7 src=$8 daddr=$9 slist=${10} dlist=${11} key=${12} r=""
  if [[ $iface != - ]]; then if [[ $chain == dstnat ]]; then r+="iifname \"$iface\" "; else r+="oifname \"$iface\" "; fi; fi
  [[ $src != - ]] && r+="ip saddr $src "
  [[ $daddr != - ]] && r+="ip daddr $daddr "
  [[ $slist != - ]] && r+="ip saddr @${slist}_v4 "
  [[ $dlist != - ]] && r+="ip daddr @${dlist}_v4 "
  # a port only after its protocol, and a protocol without a port as meta l4proto: a bare "tcp" is not a match nft knows
  if [[ $dport != - ]]; then r+="$proto dport $dport "; elif [[ $proto != - ]]; then r+="meta l4proto $proto "; fi
  if [[ $chain == dstnat ]]; then r+="dnat ip to $to"; else r+="snat ip to $to"; fi
  [[ $tport != - ]] && r+=":$tport"
  printf '    %s comment "sf-nat-%s"\n' "$r" "$key"
}
nft_drop() { # the six words of a drop file, then its name: one rule for each family, each with its own set
  local hook=$1 dir=$2 list=$3 proto=$4 port=$5 iface=$6 key=$7 m="" r fam
  [[ $iface != - ]] && m+="iifname \"$iface\" "
  for fam in 4 6; do
    r=$m
    if [[ $fam == 4 ]]; then r+="ip ${dir:0:1}addr @${list}_v4 "; else r+="ip6 ${dir:0:1}addr @${list}_v6 "; fi
    # forwarded traffic to a published port has been sent on to the container's port by then: match the port it came in on
    if [[ $port != - && $hook == forward ]]; then r+="meta l4proto $proto ct original proto-dst $port "
    elif [[ $port != - ]]; then r+="$proto dport $port "
    elif [[ $proto != - ]]; then r+="meta l4proto $proto "; fi
    printf '    %sdrop comment "sf-list-%s"\n' "$r" "$key"
  done
}
nft_chain() { # name hook type priority rules
  [[ -n $5 ]] || return 0
  printf '  chain %s {\n    type %s hook %s priority %s; policy accept;\n%s\n  }\n' "$1" "$3" "$2" "$4" "$5"
}
build_nft() {
  local name line e4 e6 f a pre="" post="" input="" fwd=""
  echo "table inet $TABLE {}"
  echo "delete table inet $TABLE"
  echo "table inet $TABLE {"
  while read -r name; do
    [[ -n $name ]] || continue
    e4="" e6=""
    while read -r line; do
      [[ -n $line ]] || continue
      if [[ $line == *:* ]]; then e6+="${e6:+, }$line"; else e4+="${e4:+, }$line"; fi
    done < <(entries "$name")
    # auto-merge: 10.0.0.0/8 and 10.1.0.0/16 in one list are one interval, not a conflict that refuses the whole load
    printf '  set %s_v4 {\n    type ipv4_addr; flags interval; auto-merge;\n' "$name"
    [[ -n $e4 ]] && printf '    elements = { %s }\n' "$e4"
    printf '  }\n  set %s_v6 {\n    type ipv6_addr; flags interval; auto-merge;\n' "$name"
    [[ -n $e6 ]] && printf '    elements = { %s }\n' "$e6"
    echo "  }"
  done < <(lists)
  for f in "$NET"/nat/*; do
    [[ -e $f ]] || continue
    read -r -a a <"$f"
    if [[ ${a[0]} == dstnat ]]; then pre+=$(nft_nat "${a[@]}" "${f##*/}")$'\n'; else post+=$(nft_nat "${a[@]}" "${f##*/}")$'\n'; fi
  done
  for f in "$NET"/filter/*; do
    [[ -e $f ]] || continue
    read -r -a a <"$f"
    if [[ ${a[0]} == forward ]]; then fwd+=$(nft_drop "${a[@]}" "${f##*/}")$'\n'; else input+=$(nft_drop "${a[@]}" "${f##*/}")$'\n'; fi
  done
  nft_chain prerouting prerouting nat dstnat "${pre%$'\n'}"
  nft_chain postrouting postrouting nat srcnat "${post%$'\n'}"
  # before the drops and accepts of storageforge-fwrules (-150), so an address on a drop list is not let in by them
  nft_chain input input filter -160 "${input%$'\n'}"
  nft_chain forward forward filter -160 "${fwd%$'\n'}"
  echo "}"
}
load_nft() {
  if ! has_any; then nft delete table inet "$TABLE" 2>/dev/null; rm -f "$DIR/net.nft"; return 0; fi
  build_nft >"$DIR/net.nft.new"
  nft -c -f "$DIR/net.nft.new" || { rm -f "$DIR/net.nft.new"; return 1; }
  mv -f "$DIR/net.nft.new" "$DIR/net.nft"
  nft -f "$DIR/net.nft"
}

# ── iptables and ipset ──────────────────────────────────────────────
ipt_nat() { # the eleven words of a NAT file, then its name
  local chain=$1 proto=$3 dport=$4 to=$5 tport=$6 iface=$7 src=$8 daddr=$9 slist=${10} dlist=${11} key=${12} r
  if [[ $chain == dstnat ]]; then r="-A SF-NAT-PRE"; [[ $iface != - ]] && r+=" -i $iface"; else r="-A SF-NAT-POST"; [[ $iface != - ]] && r+=" -o $iface"; fi
  [[ $src != - ]] && r+=" -s $src"
  [[ $daddr != - ]] && r+=" -d $daddr"
  [[ $slist != - ]] && r+=" -m set --match-set ${slist}_v4 src"
  [[ $dlist != - ]] && r+=" -m set --match-set ${dlist}_v4 dst"
  [[ $proto != - ]] && r+=" -p $proto"
  [[ $dport != - ]] && r+=" --dport ${dport/-/:}"           # iptables writes a range 8000:8100
  r+=" -m comment --comment sf-nat-$key"
  if [[ $chain == dstnat ]]; then r+=" -j DNAT --to-destination $to"; else r+=" -j SNAT --to-source $to"; fi
  [[ $tport != - ]] && r+=":$tport"
  echo "$r"
}
ipt_drop() { # family, the six words of a drop file, then its name
  local fam=$1 hook=$2 dir=$3 list=$4 proto=$5 port=$6 iface=$7 key=$8 r
  if [[ $hook == forward ]]; then r="-A SF-LIST-FWD"; else r="-A SF-LIST-IN"; fi
  [[ $iface != - ]] && r+=" -i $iface"
  r+=" -m set --match-set ${list}_v$fam $dir"
  [[ $proto != - ]] && r+=" -p $proto"
  if [[ $port != - && $hook == forward ]]; then r+=" -m conntrack --ctorigdstport ${port/-/:} --ctdir ORIGINAL"
  elif [[ $port != - ]]; then r+=" --dport ${port/-/:}"; fi
  echo "$r -m comment --comment sf-list-$key -j DROP"
}
ipt_fam() { if [[ $1 == 6 ]]; then echo ip6tables; else echo iptables; fi; }
ipt_jump() { # family table chain target: one jump at the top, made once
  local t; t=$(ipt_fam "$1")
  "$t" -t "$2" -C "$3" -j "$4" 2>/dev/null || "$t" -t "$2" -I "$3" 1 -j "$4"
}
load_ipt() {
  local name line f a fam fams=(4) in
  command -v ip6tables >/dev/null && fams=(4 6)
  if [[ -n $(lists) ]]; then
    command -v ipset >/dev/null || { echo "an address list needs ipset on a host without nftables, and it is not installed" >&2; return 1; }
    while read -r name; do
      [[ -n $name ]] || continue
      printf 'create %s_v4 hash:net family inet -exist\ncreate %s_v6 hash:net family inet6 -exist\nflush %s_v4\nflush %s_v6\n' "$name" "$name" "$name" "$name"
      while read -r line; do [[ -n $line ]] || continue; if [[ $line == *:* ]]; then echo "add ${name}_v6 $line -exist"; else echo "add ${name}_v4 $line -exist"; fi; done < <(entries "$name")
    done < <(lists) | ipset restore || return 1
  fi
  {
    printf '*nat\n:SF-NAT-PRE - [0:0]\n:SF-NAT-POST - [0:0]\n'
    for f in "$NET"/nat/*; do [[ -e $f ]] || continue; read -r -a a <"$f"; ipt_nat "${a[@]}" "${f##*/}"; done
    echo COMMIT
  } >"$DIR/net.ipt.new"
  for fam in "${fams[@]}"; do
    {
      printf '*filter\n:SF-LIST-IN - [0:0]\n:SF-LIST-FWD - [0:0]\n'
      for f in "$NET"/filter/*; do [[ -e $f ]] || continue; read -r -a a <"$f"; ipt_drop "$fam" "${a[@]}" "${f##*/}"; done
      echo COMMIT
    } >"$DIR/net$fam.ipt.new"
  done
  # every part checked before any is loaded, so a refused rule changes nothing
  iptables-restore --test --noflush <"$DIR/net.ipt.new" || return 1
  for fam in "${fams[@]}"; do "$(ipt_fam "$fam")-restore" --test --noflush <"$DIR/net$fam.ipt.new" || return 1; done
  iptables-restore --noflush <"$DIR/net.ipt.new" || return 1
  ipt_jump 4 nat PREROUTING SF-NAT-PRE && ipt_jump 4 nat POSTROUTING SF-NAT-POST || return 1
  for fam in "${fams[@]}"; do
    "$(ipt_fam "$fam")-restore" --noflush <"$DIR/net$fam.ipt.new" || return 1
    # Docker sends published ports through FORWARD before its own rules only by DOCKER-USER
    in=FORWARD; "$(ipt_fam "$fam")" -S DOCKER-USER >/dev/null 2>&1 && in=DOCKER-USER
    ipt_jump "$fam" filter INPUT SF-LIST-IN && ipt_jump "$fam" filter "$in" SF-LIST-FWD || return 1
  done
  rm -f "$DIR"/net*.ipt.new
}

# ── whether a rule or a list is in what is loaded now ───────────────
live() { # nat KEY | list KEY | set NAME
  case $(backend) in
    nft)
      if [[ $1 == set ]]; then nft list set inet "$TABLE" "$2_v4" >/dev/null 2>&1
      else grep -qF "comment \"sf-$1-$2\"" < <(nft list table inet "$TABLE" 2>/dev/null); fi ;;
    iptables)
      case $1 in
        set) ipset list -n "$2_v4" >/dev/null 2>&1 ;;
        nat) grep -qF "sf-nat-$2" < <(iptables -t nat -S SF-NAT-PRE 2>/dev/null; iptables -t nat -S SF-NAT-POST 2>/dev/null) ;;
        list) grep -qF "sf-list-$2" < <(iptables -S 2>/dev/null) ;;
      esac ;;
    *) return 1 ;;
  esac
}

load() {
  mkdir -p "$DIR"
  case $(backend) in
    nft) load_nft ;;
    iptables) load_ipt ;;
    *) has_any || return 0; echo "neither nft nor iptables is installed on this host" >&2; return 1 ;;
  esac
}

cmd=${1:-}; [[ $# -gt 0 ]] && shift
case $cmd in
  backend) backend ;;
  load) load ;;
  live) live "$@" ;;
  *) echo "usage: storageforge-netrules backend|load|live" >&2; exit 2 ;;
esac
"""

# Uses act, try, later, durable, fw_tool, fw_arm, net_guard and net_is_ssh_path of the change script. No apostrophes: the
# script text is checked for values that could end a quoted word.
BASH = r"""
# ── network: bonds, addresses, routes and DHCP ──────────────────────
nw_backend() {
  if command -v netplan >/dev/null && compgen -G "/etc/netplan/*.yaml" >/dev/null; then echo netplan
  elif command -v nmcli >/dev/null && [[ $(nmcli -t -f RUNNING general 2>/dev/null) == running ]]; then echo nm
  elif systemctl is-active -q systemd-networkd 2>/dev/null; then echo networkd
  elif [[ -r /etc/network/interfaces ]] && command -v ifup >/dev/null; then echo ifupdown
  else echo none; fi
}
nw_said() { case $1 in netplan) echo netplan ;; nm) echo NetworkManager ;; networkd) echo systemd-networkd ;; ifupdown) echo ifupdown ;; *) echo "nothing that keeps it" ;; esac; }
nw_name_ok() { [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,14}$ ]]; }
nw_tag() { printf "%s" "$*" | tr -c "A-Za-z0-9_.-" "-"; }
nw_v() { if [[ $1 == *:* ]]; then echo 6; else echo 4; fi; }
nw_none() { conflict "nothing on this host keeps network settings across a reboot (no netplan, NetworkManager, systemd-networkd or ifupdown): set it up by hand"; }
nw_other() { conflict "$1 says so in $2, which is not a file of StorageForge: change it there by hand"; }
# the route to where this SSH session comes from, and whether a destination covers it
nw_client() { [[ -n ${SSH_CONNECTION:-} ]] && echo "${SSH_CONNECTION%% *}"; }
nw_int() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $(( (a << 24) | (b << 16) | (c << 8) | d )); }
# nw_covers NETWORK ADDRESS: 0 if the address is inside. IPv4 in bash; IPv6 by python3 where there is one, or taken as inside
nw_covers() { local net=${1%/*} len=${1#*/} m
  [[ $1 == */* ]] || len=32
  if [[ $net == *:* || $2 == *:* ]]; then
    [[ $net == *:* && $2 == *:* ]] || return 1
    command -v python3 >/dev/null || return 0
    python3 -c "import ipaddress, sys; sys.exit(0 if ipaddress.ip_address(sys.argv[2]) in ipaddress.ip_network(sys.argv[1], strict=False) else 1)" "$1" "$2" 2>/dev/null; return
  fi
  ((len == 0)) && return 0
  m=$(( (0xFFFFFFFF << (32 - len)) & 0xFFFFFFFF ))
  (( ($(nw_int "$net") & m) == ($(nw_int "$2") & m) ))
}

# a route that covers where this session comes from could send the reply elsewhere
nw_route_guard() { local cl; cl=$(nw_client)
  [[ -n $cl && -z $2 ]] && nw_covers "$1" "$cl" || return 0
  conflict "this session comes from $cl, inside $1: stage a rollback timer, or this could cut the host off for good"; return 1
}

# ── netplan ─────────────────────────────────────────────────────────
NP_DIR=/etc/netplan
np_type() { local t v
  if command -v netplan >/dev/null; then
    for t in ethernets bonds bridges vlans wifis; do v=$(netplan get "$t.$1" 2>/dev/null) || continue; [[ -n $v && $v != null ]] && { echo "$t"; return 0; }; done
  fi
  if [[ -d /sys/class/net/$1/bonding ]]; then echo bonds; elif [[ -d /sys/class/net/$1/bridge ]]; then echo bridges; elif [[ -r /proc/net/vlan/$1 ]]; then echo vlans; else echo ethernets; fi
}
# np_head IFACE: the first lines of a netplan file that says something about IFACE
np_head() { printf "network:\n  version: 2\n  %s:\n    \"%s\":\n" "$(np_type "$1")" "$1"; }
# np_write FILE TEXT ROLLBACK: a netplan file of StorageForge, checked by netplan generate, then applied; the timer undoes it
np_write() { local f=$1 text=$2 roll=$3 bak= out
  fw_tool
  if [[ -e $f ]]; then bak=$f.storageforge-$STAMP; cp -a "$f" "$bak"; fi
  if [[ -n $bak ]]; then fw_arm "$roll" "mv -f $bak $f; netplan apply"; else fw_arm "$roll" "rm -f $f; netplan apply"; fi
  install -d -m 0755 "$NP_DIR"
  (umask 077; printf "%s\n" "$text" >"$f.new"); mv -f "$f.new" "$f"; chmod 0600 "$f"
  if ! out=$(netplan generate 2>&1); then
    if [[ -n $bak ]]; then mv -f "$bak" "$f"; else rm -f "$f"; fi
    conflict "netplan generate refused it, so it is taken out again: $(tail -n 2 <<<"$out" | tr "\n" " ")"; return 1
  fi
  durable "$f"; try netplan apply
}
np_remove() { local f=$1 roll=$2
  fw_tool
  cp -a "$f" "$f.storageforge-$STAMP"; fw_arm "$roll" "mv -f $f.storageforge-$STAMP $f; netplan apply"
  rm -f "$f"; durable "$NP_DIR"; try netplan apply
}
np_other() { local f; for f in "$NP_DIR"/*.yaml; do [[ -e $f && $f != */90-storageforge-* ]] || continue; grep -qF -- "$1" "$f" 2>/dev/null && { echo "$f"; return 0; }; done; return 1; }

# whether another file of netplan defines this very route (the destination and the gateway), not merely mentions the gateway: a default
# route through it says nothing about a route to another network through it
np_other_route() { local dst=$1 via=$2 f d=${1//./\\.} v=${2//./\\.} dflt=0
  [[ $dst == 0.0.0.0/0 || $dst == ::/0 ]] && { dflt=1; d="(default|0\\.0\\.0\\.0/0|::/0)"; }
  for f in "$NP_DIR"/*.yaml; do [[ -e $f && $f != */90-storageforge-* ]] || continue
    if grep -qE -- "via:[[:space:]]*.?$v.?[[:space:]]*$" "$f" 2>/dev/null && grep -qE -- "to:[[:space:]]*.?$d.?[[:space:]]*$" "$f" 2>/dev/null; then echo "$f"; return 0; fi
    if ((dflt)) && grep -qE -- "gateway[46]:[[:space:]]*.?$v.?[[:space:]]*$" "$f" 2>/dev/null; then echo "$f"; return 0; fi
  done; return 1; }

# ── NetworkManager ──────────────────────────────────────────────────
nm_con() { nmcli -g GENERAL.CONNECTION device show "$1" 2>/dev/null | head -n 1; }
nm_get() { nmcli -g "$2" connection show "$1" 2>/dev/null | tr -d "\\\\"; }
nm_has() { [[ ", $1, " == *", $2, "* ]]; }
# nm_change IFACE ROLLBACK UNDO-SETTINGS -- SETTINGS: modify the connection on IFACE, reapply it, and journal the way back
nm_change() { local iface=$1 roll=$2 con undo=() set=() u
  shift 2; while [[ $# -gt 0 && $1 != -- ]]; do undo+=("$1"); shift; done; shift; set=("$@")
  con=$(nm_con "$iface"); [[ -n $con ]] || { conflict "NetworkManager has no connection on $iface: set it up by hand"; return 1; }
  fw_tool
  printf -v u "nmcli connection modify %q" "$con"; printf -v u "%s%s; nmcli device reapply %q" "$u" "$(printf " %q" "${undo[@]}")" "$iface"
  fw_arm "$roll" "$u"
  try nmcli connection modify "$con" "${set[@]}" || return 1
  try nmcli device reapply "$iface"
}

# ── systemd-networkd ────────────────────────────────────────────────
# the copy a removal puts back when it is undone: not in /run, which a reboot empties before boot-late of storageforge-fwrules runs
NW_UNDO=/var/lib/storageforge/undo
nd_unit() { networkctl status "$1" 2>/dev/null | sed -n "s/^ *Network File: //p" | head -n 1; }
# nd_dropin IFACE NAME TEXT ROLLBACK: a drop-in beside the file that manages IFACE, reloaded and reconfigured; the timer undoes it
nd_dropin() { local iface=$1 name=$2 text=$3 roll=$4 unit dir
  unit=$(nd_unit "$iface"); [[ -n $unit && $unit != n/a ]] || { conflict "systemd-networkd does not manage $iface: set it up by hand"; return 1; }
  dir=/etc/systemd/network/${unit##*/}.d
  fw_tool
  fw_arm "$roll" "rm -f $dir/$name; networkctl reload; networkctl reconfigure $iface"
  mkdir -p "$dir"; printf "%s\n" "$text" >"$dir/$name"; durable "$dir"
  networkctl reload || true; try networkctl reconfigure "$iface"
}
nd_drop_off() { local iface=$1 f=$2 roll=$3
  fw_tool
  mkdir -p "$NW_UNDO"; cp -a "$f" "$NW_UNDO/sf-undo-${f##*/}-$STAMP"; fw_arm "$roll" "mv -f $NW_UNDO/sf-undo-${f##*/}-$STAMP $f; networkctl reload; networkctl reconfigure $iface"
  rm -f "$f"; durable "${f%/*}"; networkctl reload || true; try networkctl reconfigure "$iface"
}
nd_dhcp() { local unit f; unit=$(nd_unit "$1"); [[ -n $unit && -e $unit ]] || return 0   # the DHCP= that wins: the last of the file and its drop-ins
  for f in "$unit" /etc/systemd/network/"${unit##*/}".d/*.conf; do [[ -e $f ]] && grep -h "^DHCP=" "$f"; done | tail -n 1; }
nd_ours() { local unit; unit=$(nd_unit "$1"); [[ -n $unit ]] && ls "/etc/systemd/network/${unit##*/}.d/$2" 2>/dev/null; }
nd_other() { local unit f; unit=$(nd_unit "$1"); [[ -n $unit && -e $unit ]] || return 1
  for f in "$unit" /etc/systemd/network/"${unit##*/}".d/*.conf; do [[ -e $f && ${f##*/} != sf-* ]] || continue; grep -qE -- "$2" "$f" && { echo "$f"; return 0; }; done; return 1; }

# the same for systemd-networkd: a file of the interface's unit with this Gateway and this Destination (or none, for the default route)
nd_other_route() { local dst=$1 via=$2 iface=$3 unit f d=${1//./\\.} v=${2//./\\.} dflt=0
  [[ $dst == 0.0.0.0/0 || $dst == ::/0 ]] && dflt=1
  unit=$(nd_unit "$iface"); [[ -n $unit && -e $unit ]] || return 1
  for f in "$unit" /etc/systemd/network/"${unit##*/}".d/*.conf; do [[ -e $f && ${f##*/} != sf-* ]] || continue
    grep -qE -- "^Gateway=$v$" "$f" || continue
    if ((dflt)); then
      ! grep -q -- "^Destination=" "$f" || grep -qE -- "^Destination=(0\\.0\\.0\\.0/0|::/0)$" "$f" || continue
    else
      grep -qE -- "^Destination=$d$" "$f" || continue
    fi
    echo "$f"; return 0
  done; return 1; }

# ── ifupdown ────────────────────────────────────────────────────────
IF_D=/etc/network/interfaces.d
if_sourced() { grep -Eqs "^[[:space:]]*source(-directory)?[[:space:]]+/etc/network/interfaces\.d" /etc/network/interfaces; }
if_other() { local f; for f in /etc/network/interfaces "$IF_D"/*; do [[ -e $f && ${f##*/} != sf-* ]] || continue; grep -qE -- "$1" "$f" && { echo "$f"; return 0; }; done; return 1; }
# if_file NAME TEXT ROLLBACK UNDO-NOW: a file of StorageForge in interfaces.d; the timer takes it out and runs UNDO-NOW
if_file() { local f=$IF_D/$1 text=$2 roll=$3 now=$4
  if_sourced || { conflict "/etc/network/interfaces does not read $IF_D (source $IF_D/*): add that line by hand first"; return 1; }
  fw_tool
  fw_arm "$roll" "rm -f $f; $now"
  mkdir -p "$IF_D"; printf "%s\n" "$text" >"$f"; durable "$f"
}
IF_ROUTES=/etc/storageforge/net/routes
if_route_hook() { # ifupdown has no place for a route of its own: a hook puts back the routes of an interface each time it comes up
  [[ -x /etc/network/if-up.d/storageforge-routes ]] && return 0
  mkdir -p /etc/network/if-up.d "${IF_ROUTES%/*}"
  cat >/etc/network/if-up.d/storageforge-routes <<"SF_HOOK"
#!/bin/sh
# Written by StorageForge: the routes change plans asked for, put back each time their interface comes up.
[ -r /etc/storageforge/net/routes ] || exit 0
while read -r dev dst via metric; do
  [ "$dev" = "$IFACE" ] || continue
  ip route replace "$dst" via "$via" dev "$dev" ${metric:+metric "$metric"} 2>/dev/null || true
done </etc/storageforge/net/routes
SF_HOOK
  chmod 0755 /etc/network/if-up.d/storageforge-routes
}

# ── the steps ───────────────────────────────────────────────────────
t_net_address() { local iface=$1 addr=$2 state=${3:-present} roll=$4 b live=0 tag f where k
  nw_name_ok "$iface" || { conflict "$iface is not an interface name"; return 0; }
  ip link show "$iface" >/dev/null 2>&1 || { later "$iface is not on this host"; return 0; }
  grep -qF " $addr " < <(ip -o addr show dev "$iface" 2>/dev/null) && live=1
  b=$(nw_backend); tag=$(nw_tag "$iface-$addr"); k=ipv$(nw_v "$addr")
  case $b in
    netplan) f=$NP_DIR/90-storageforge-addr-$tag.yaml; [[ -e $f ]] && where=ours || where=$(np_other "$addr") ;;
    nm) nm_has "$(nm_get "$(nm_con "$iface")" "$k.addresses")" "$addr" && where=ours ;;
    networkd) f=sf-address-$tag.conf; [[ -n $(nd_ours "$iface" "$f") ]] && where=ours || where=$(nd_other "$iface" "^Address=${addr//./\\.}$") ;;
    ifupdown) f=sf-addr-$tag; [[ -e $IF_D/$f ]] && where=ours || where=$(if_other "address[[:space:]]+${addr%/*}(/|[[:space:]]|$)") ;;
    *) nw_none; return 0 ;;
  esac
  if [[ $state == absent ]]; then
    if ((!live)) && [[ -z ${where:-} ]]; then ok "$iface does not have $addr"; return 0; fi
    [[ -z ${where:-} || $where == ours ]] || { nw_other "$addr on $iface" "$where"; return 0; }
    net_guard "$iface" "$roll" || return 0
    act "take $addr off $iface, with $(nw_said "$b")" || return 0
    if [[ ${where:-} == ours ]]; then
      case $b in
        netplan) np_remove "$f" "$roll" || return 0 ;;
        nm) nm_change "$iface" "$roll" "+$k.addresses" "$addr" -- "-$k.addresses" "$addr" || return 0 ;;
        networkd) nd_drop_off "$iface" "$(nd_ours "$iface" "$f")" "$roll" || return 0 ;;
        ifupdown) fw_tool; mkdir -p "$NW_UNDO"; cp -a "$IF_D/$f" "$NW_UNDO/sf-undo-$f-$STAMP"; fw_arm "$roll" "mv -f $NW_UNDO/sf-undo-$f-$STAMP $IF_D/$f; ip addr add $addr dev $iface"; rm -f "$IF_D/$f" ;;
      esac
    fi
    grep -qF " $addr " < <(ip -o addr show dev "$iface" 2>/dev/null) && ip addr del "$addr" dev "$iface"
    ok "$addr is off $iface"
    return 0
  fi
  if ((live)) && [[ -n ${where:-} ]]; then ok "$iface has $addr, and $(nw_said "$b") keeps it"; return 0; fi
  act "give $iface $addr, with $(nw_said "$b")" || return 0
  if [[ -z ${where:-} ]]; then
    case $b in
      netplan) np_write "$f" "$(np_head "$iface"; printf "      addresses: [\"%s\"]\n" "$addr")" "$roll" || return 0 ;;
      nm) local m; m=$(nm_get "$(nm_con "$iface")" "$k.method")
          if [[ $m == disabled || $m == link-local || $m == ignore ]]; then nm_change "$iface" "$roll" "-$k.addresses" "$addr" "$k.method" "$m" -- "+$k.addresses" "$addr" "$k.method" manual || return 0
          else nm_change "$iface" "$roll" "-$k.addresses" "$addr" -- "+$k.addresses" "$addr" || return 0; fi ;;
      networkd) nd_dropin "$iface" "$f" "$(printf "[Network]\nAddress=%s" "$addr")" "$roll" || return 0 ;;
      ifupdown) if_file "$f" "$(printf "iface %s %s static\n    address %s" "$iface" "$([[ $k == ipv6 ]] && echo inet6 || echo inet)" "$addr")" "$roll" "ip addr del $addr dev $iface" || return 0 ;;
    esac
  fi
  grep -qF " $addr " < <(ip -o addr show dev "$iface" 2>/dev/null) || try ip addr add "$addr" dev "$iface" || return 0
  ok "$iface has $addr"
}

t_net_route() { local dst=$1 via=$2 dev=$3 metric=$4 state=${5:-present} roll=$6 b live=0 tag f where k v to cl
  v=$(nw_v "$dst"); k=ipv$v
  [[ -n $dev ]] || dev=$(ip -o route get "$via" 2>/dev/null | sed -n "s/.* dev \([^ ]*\).*/\1/p")
  [[ -n $dev ]] || { conflict "no interface reaches $via: name the interface"; return 0; }
  nw_name_ok "$dev" || { conflict "$dev is not an interface name"; return 0; }
  grep -qE " via ${via//./\\.} .*dev $dev( |$)" < <(ip -"$v" -o route show to exact "$dst" 2>/dev/null) && live=1
  b=$(nw_backend); tag=$(nw_tag "$dev-$dst-$via"); to=$dst
  [[ $dst == 0.0.0.0/0 || $dst == ::/0 ]] && to=default
  case $b in
    netplan) f=$NP_DIR/90-storageforge-route-$tag.yaml; [[ -e $f ]] && where=ours || where=$(np_other_route "$dst" "$via") ;;
    nm) nm_has "$(nm_get "$(nm_con "$dev")" "$k.routes")" "$dst $via${metric:+ $metric}" && where=ours ;;
    networkd) f=sf-route-$tag.conf; [[ -n $(nd_ours "$dev" "$f") ]] && where=ours || where=$(nd_other_route "$dst" "$via" "$dev") ;;
    ifupdown) grep -qsx -- "$dev $dst $via${metric:+ $metric}" "$IF_ROUTES" && where=ours ;;
    *) nw_none; return 0 ;;
  esac
  if [[ $state == absent ]]; then
    if ((!live)) && [[ -z ${where:-} ]]; then ok "there is no route to $dst via $via"; return 0; fi
    [[ -z ${where:-} || $where == ours ]] || { nw_other "the route to $dst via $via" "$where"; return 0; }
    nw_route_guard "$dst" "$roll" || return 0
    act "remove the route to $dst via $via on $dev, with $(nw_said "$b")" || return 0
    if [[ ${where:-} == ours ]]; then
      case $b in
        netplan) np_remove "$f" "$roll" || return 0 ;;
        nm) nm_change "$dev" "$roll" "+$k.routes" "$dst $via${metric:+ $metric}" -- "-$k.routes" "$dst $via${metric:+ $metric}" || return 0 ;;
        networkd) nd_drop_off "$dev" "$(nd_ours "$dev" "$f")" "$roll" || return 0 ;;
        ifupdown) fw_tool; fw_arm "$roll" "echo $dev $dst $via $metric >>$IF_ROUTES; ip route replace $dst via $via dev $dev"
                  grep -vx -- "$dev $dst $via${metric:+ $metric}" "$IF_ROUTES" >"$IF_ROUTES.new" || true; mv -f "$IF_ROUTES.new" "$IF_ROUTES" ;;
      esac
    fi
    ((live)) && ip -"$v" route del "$dst" via "$via" dev "$dev" 2>/dev/null
    ok "the route to $dst via $via is gone"
    return 0
  fi
  if ((live)) && [[ -n ${where:-} ]]; then ok "the route to $dst via $via is there, and $(nw_said "$b") keeps it"; return 0; fi
  nw_route_guard "$dst" "$roll" || return 0
  act "route $dst via $via on $dev${metric:+ (metric $metric)}, with $(nw_said "$b")" || return 0
  if [[ -z ${where:-} ]]; then
    case $b in
      netplan) np_write "$f" "$(np_head "$dev"; printf "      routes:\n        - to: \"%s\"\n          via: \"%s\"\n" "$to" "$via"; [[ -n $metric ]] && printf "          metric: %s\n" "$metric")" "$roll" || return 0 ;;
      nm) nm_change "$dev" "$roll" "-$k.routes" "$dst $via${metric:+ $metric}" -- "+$k.routes" "$dst $via${metric:+ $metric}" || return 0 ;;
      networkd) nd_dropin "$dev" "$f" "$(printf "[Route]\nDestination=%s\nGateway=%s" "$dst" "$via"; [[ -n $metric ]] && printf "\nMetric=%s" "$metric")" "$roll" || return 0 ;;
      ifupdown) fw_tool; fw_arm "$roll" "grep -vx -- \"$dev $dst $via${metric:+ $metric}\" $IF_ROUTES >$IF_ROUTES.new || true; mv -f $IF_ROUTES.new $IF_ROUTES; ip route del $dst via $via dev $dev"
                if_route_hook; printf "%s\n" "$dev $dst $via${metric:+ $metric}" >>"$IF_ROUTES"; durable "$IF_ROUTES" ;;
    esac
  fi
  ip -"$v" route replace "$dst" via "$via" dev "$dev" ${metric:+metric "$metric"} 2>/dev/null || grep -qF " via $via " < <(ip -"$v" -o route show to exact "$dst") || { conflict "ip route replace $dst via $via dev $dev failed"; return 0; }
  ok "route to $dst via $via on $dev"
}

t_net_dhcp() { local iface=$1 family=${2:-ipv4} state=${3:-on} roll=$4 b want4= want6= f m4 m6 cur tag on
  nw_name_ok "$iface" || { conflict "$iface is not an interface name"; return 0; }
  ip link show "$iface" >/dev/null 2>&1 || { later "$iface is not on this host"; return 0; }
  on=false; [[ $state == on ]] && on=true
  [[ $family == ipv6 ]] || want4=$on; [[ $family == ipv4 ]] || want6=$on
  b=$(nw_backend); tag=$(nw_tag "$iface")
  case $b in
    netplan) f=$NP_DIR/90-storageforge-dhcp-$tag.yaml
             cur=$(cat "$f" 2>/dev/null || true)
             if { [[ -z $want4 ]] || grep -q "dhcp4: $want4" <<<"$cur"; } && { [[ -z $want6 ]] || grep -q "dhcp6: $want6" <<<"$cur"; }; then ok "netplan has DHCP $state for $family on $iface"; return 0; fi ;;
    nm) local con; con=$(nm_con "$iface"); [[ -n $con ]] || { conflict "NetworkManager has no connection on $iface: set it up by hand"; return 0; }
        m4=$(nm_get "$con" ipv4.method); m6=$(nm_get "$con" ipv6.method)
        if { [[ -z $want4 ]] || [[ ($want4 == true && $m4 == auto) || ($want4 == false && $m4 != auto) ]]; } && { [[ -z $want6 ]] || [[ ($want6 == true && ($m6 == auto || $m6 == dhcp)) || ($want6 == false && $m6 != auto && $m6 != dhcp) ]]; }; then ok "NetworkManager has DHCP $state for $family on $iface"; return 0; fi ;;
    networkd) cur=$(nd_dhcp "$iface")
              f=$(case $family-$state in (ipv4-on) echo ipv4 ;; (ipv6-on) echo ipv6 ;; (both-on) echo yes ;; (*) echo no ;; esac)
              if [[ $cur == "DHCP=$f" ]]; then ok "systemd-networkd has DHCP=$f on $iface"; return 0; fi ;;
    ifupdown) f=sf-dhcp-$tag
              if [[ $state == on && -e $IF_D/$f ]]; then ok "ifupdown has DHCP on $iface"; return 0; fi
              if [[ $state == off && ! -e $IF_D/$f ]] && ! if_other "^[[:space:]]*iface[[:space:]]+${iface}[[:space:]]+inet6?[[:space:]]+(dhcp|auto)" >/dev/null; then ok "ifupdown has no DHCP on $iface"; return 0; fi
              local other; other=$(if_other "^[[:space:]]*iface[[:space:]]+${iface}[[:space:]]") && [[ -n $other ]] && { nw_other "how $iface gets its address" "$other"; return 0; } ;;
    *) nw_none; return 0 ;;
  esac
  net_guard "$iface" "$roll" || return 0
  act "DHCP $state for $family on $iface, with $(nw_said "$b")" || return 0
  case $b in
    netplan) np_write "$f" "$(np_head "$iface"; [[ -n $want4 ]] && printf "      dhcp4: %s\n" "$want4"; [[ -n $want6 ]] && printf "      dhcp6: %s\n" "$want6")" "$roll" || return 0 ;;
    nm) local set=() undo=() has
        if [[ -n $want4 ]]; then has=$(nm_get "$con" ipv4.addresses); undo+=(ipv4.method "$m4"); set+=(ipv4.method "$([[ $want4 == true ]] && echo auto || { [[ -n $has ]] && echo manual || echo disabled; })"); fi
        if [[ -n $want6 ]]; then has=$(nm_get "$con" ipv6.addresses); undo+=(ipv6.method "$m6"); set+=(ipv6.method "$([[ $want6 == true ]] && echo auto || { [[ -n $has ]] && echo manual || echo disabled; })"); fi
        nm_change "$iface" "$roll" "${undo[@]}" -- "${set[@]}" || return 0 ;;
    networkd) nd_dropin "$iface" sf-dhcp.conf "$(printf "[Network]\nDHCP=%s" "$f")" "$roll" || return 0 ;;
    ifupdown) if [[ $state == on ]]; then
                if_file "$f" "$(printf "auto %s\n" "$iface"; [[ -n $want4 ]] && printf "iface %s inet dhcp\n" "$iface"; [[ -n $want6 ]] && printf "iface %s inet6 auto\n" "$iface")" "$roll" "ifdown $iface; ifup $iface" || return 0
                try ifup "$iface" || return 0
              else
                fw_tool; mkdir -p "$NW_UNDO"; cp -a "$IF_D/$f" "$NW_UNDO/sf-undo-$f-$STAMP"; fw_arm "$roll" "mv -f $NW_UNDO/sf-undo-$f-$STAMP $IF_D/$f; ifup $iface"
                ifdown "$iface" 2>/dev/null || true; rm -f "$IF_D/$f"
              fi ;;
  esac
  ok "DHCP $state for $family on $iface"
}

t_net_bond() { local name=$1 ports=$2 mode=${3:-active-backup} address=$4 dhcp=$5 roll=$6 b p arr=() have
  nw_name_ok "$name" || { conflict "$name is not an interface name"; return 0; }
  IFS=, read -ra arr <<<"$ports"
  ((${#arr[@]})) || { conflict "a bond needs at least one interface"; return 0; }
  for p in "${arr[@]}"; do nw_name_ok "$p" || { conflict "$p is not an interface name"; return 0; }; done
  if [[ -d /sys/class/net/$name/bonding ]]; then
    have=$(cat "/sys/class/net/$name/bonding/slaves" 2>/dev/null)
    for p in "${arr[@]}"; do [[ " $have " == *" $p "* ]] || { conflict "bond $name exists without $p (it has ${have:-no ports}): change it by hand"; return 0; }; done
    ok "bond $name exists over ${have// /, } ($(cut -d" " -f1 "/sys/class/net/$name/bonding/mode" 2>/dev/null))"; return 0
  fi
  ip link show "$name" >/dev/null 2>&1 && { conflict "$name exists and is not a bond"; return 0; }
  for p in "${arr[@]}"; do
    ip link show "$p" >/dev/null 2>&1 || { later "$p is not on this host"; return 0; }
    net_guard "$p" "$roll" || return 0
    [[ -n $(ip -o link show "$p" | sed -n "s/.* master \([^ ]*\) .*/\1/p") ]] && { conflict "$p is in $(ip -o link show "$p" | sed -n "s/.* master \([^ ]*\) .*/\1/p") already"; return 0; }
  done
  b=$(nw_backend)
  [[ $b == none ]] && { nw_none; return 0; }
  act "create bond $name ($mode) over ${arr[*]}$([[ -n $address ]] && echo " at $address")$([[ -n $dhcp ]] && echo ", by DHCP"), with $(nw_said "$b")" || return 0
  fw_tool
  case $b in
    netplan) local f=$NP_DIR/90-storageforge-bond-$(nw_tag "$name").yaml text q=() other
             for p in "${arr[@]}"; do
               other=$(np_other "\"$p\"" || np_other "$p:") || true
               if [[ -n $other ]] && grep -q "addresses" < <(grep -A3 -E "^[[:space:]]*\"?$p\"?:" "$other"); then nw_other "addresses of $p" "$other"; return 0; fi
               q+=("\"$p\"")
             done
             text=$(printf "network:\n  version: 2\n  ethernets:\n"; for p in "${arr[@]}"; do printf "    \"%s\":\n      dhcp4: false\n      dhcp6: false\n" "$p"; done
                    printf "  bonds:\n    \"%s\":\n      interfaces: [%s]\n      parameters:\n        mode: \"%s\"\n        mii-monitor-interval: 100\n" "$name" "$(IFS=,; echo "${q[*]}" | sed "s/,/, /g")" "$mode"
                    [[ -n $address ]] && printf "      addresses: [\"%s\"]\n" "$address"; [[ -n $dhcp ]] && printf "      dhcp4: true\n"; true)
             np_write "$f" "$text" "$roll" || return 0 ;;
    nm) local undo="nmcli connection delete sf-$name"
        for p in "${arr[@]}"; do undo+="; nmcli connection delete sf-$name-$p; nmcli device connect $p"; done
        fw_arm "$roll" "$undo"
        try nmcli connection add type bond ifname "$name" con-name "sf-$name" bond.options "mode=$mode,miimon=100" \
          ipv4.method "$([[ -n $dhcp ]] && echo auto || { [[ -n $address ]] && echo manual || echo disabled; })" ${address:+ipv4.addresses "$address"} ipv6.method disabled || return 0
        for p in "${arr[@]}"; do try nmcli connection add type bond-slave ifname "$p" master "$name" con-name "sf-$name-$p" || return 0; done
        try nmcli connection up "sf-$name" || return 0
        for p in "${arr[@]}"; do try nmcli connection up "sf-$name-$p" || return 0; done ;;
    networkd) local d=/etc/systemd/network
        fw_arm "$roll" "rm -f $d/05-sf-$name.netdev $d/05-sf-$name.network $d/05-sf-$name-*.network; networkctl reload; ip link del $name; for p in ${arr[*]}; do networkctl reconfigure \$p; done"
        printf "[NetDev]\nName=%s\nKind=bond\n[Bond]\nMode=%s\nMIIMonitorSec=100ms\n" "$name" "$mode" >"$d/05-sf-$name.netdev"
        { printf "[Match]\nName=%s\n[Network]\nLinkLocalAddressing=no\n" "$name"; [[ -n $address ]] && printf "Address=%s\n" "$address"; printf "DHCP=%s\n" "$([[ -n $dhcp ]] && echo ipv4 || echo no)"; } >"$d/05-sf-$name.network"
        for p in "${arr[@]}"; do printf "[Match]\nName=%s\n[Network]\nBond=%s\n" "$p" "$name" >"$d/05-sf-$name-$p.network"; done
        durable "$d"; networkctl reload || true
        for p in "${arr[@]}"; do networkctl reconfigure "$p" 2>/dev/null || true; done ;;
    ifupdown) command -v ifenslave >/dev/null || [[ -e /etc/network/if-pre-up.d/ifenslave ]] || { conflict "ifupdown makes bonds with ifenslave, which is not installed (package ifenslave)"; return 0; }
        for p in "${arr[@]}"; do if other=$(if_other "^[[:space:]]*iface[[:space:]]+${p}[[:space:]]"); then nw_other "$p" "$other"; return 0; fi; done
        if_file "sf-bond-$(nw_tag "$name")" "$(printf "auto %s\niface %s inet %s\n" "$name" "$name" "$([[ -n $dhcp ]] && echo dhcp || { [[ -n $address ]] && echo static || echo manual; })"
            [[ -n $address ]] && printf "    address %s\n" "$address"; printf "    bond-slaves %s\n    bond-mode %s\n    bond-miimon 100\n" "${arr[*]}" "$mode")" "$roll" "ifdown $name" || return 0
        try ifup "$name" || return 0 ;;
  esac
  ok "bond $name"
}

# ── NAT rules, address lists and drops by address list ─────────────
# Each is one file under /etc/storageforge/firewall/net that storageforge-netrules builds into the firewall whole. The timer
# journals the way back as putting the file back or taking it away, then loading again: the other rules stay as they are.
nw_tool() { # the program that builds them. A report uses a throwaway copy, as fw_tool does
  fw_tool
  [[ -n ${NW:-} ]] && return 0
  local to
  if ((APPLY)); then to=/usr/local/sbin/storageforge-netrules; else to=$(mktemp); fi
  cat >"$to.new" <<'SF_NETRULES'
@NETRULES@SF_NETRULES
  chmod 0755 "$to.new"; mv -f "$to.new" "$to"
  NW=$to
}
nw_net_dir() { echo "${SF_FW_DIR:-/etc/storageforge/firewall}/net"; }
nw_key() { printf "%s" "$*" | sha256sum | cut -c1-12; }
# nw_put KIND FILE WORDS ROLLBACK SAID: write a rule or entry, load, and journal taking it away again
# the words go into a file and into the line the timer runs, so they are only what an address, a port or a name is made of
nw_plain() { [[ $1 =~ ^[A-Za-z0-9_.:/@\ -]+$ ]] || { conflict "not a plain address, port or name: $1"; return 1; }; }
nw_put() { local kind=$1 f=$2 words=$3 roll=$4 said=$5 key=${2##*/}
  nw_plain "$words" || return 0
  if [[ -r $f && $(<"$f") == "$words" ]] && "$NW" live "$kind" "$([[ $kind == set ]] && basename "$(dirname "$f")" || echo "$key")"; then ok "$said is in place"; return 0; fi
  act "$said" || return 0
  fw_arm "$roll" "rm -f $f; rmdir $(dirname "$f") 2>/dev/null || true; $NW load"
  mkdir -p "$(dirname "$f")"; printf "%s\n" "$words" >"$f"
  if "$NW" load; then durable "$f"; ok "$said is in place"
  else rm -f "$f"; rmdir "$(dirname "$f")" 2>/dev/null; conflict "the firewall refused $said, so it is taken out again"; fi
}
# nw_drop KIND FILE ROLLBACK SAID: take a rule or entry away, load, and journal putting it back
nw_drop() { local f=$2 roll=$3 said=$4 words
  [[ -e $f ]] || { ok "$said is not there"; return 0; }
  act "take away $said" || return 0
  words=$(<"$f")
  nw_plain "$words" || return 0
  fw_arm "$roll" "mkdir -p $(dirname "$f"); echo $words >$f; $NW load"
  rm -f "$f"; rmdir "$(dirname "$f")" 2>/dev/null
  if "$NW" load; then durable "$(dirname "$f")"; ok "$said is gone"
  else mkdir -p "$(dirname "$f")"; printf "%s\n" "$words" >"$f"; conflict "the firewall refused to load without $said, so it stays"; fi
}

t_fw_nat() { local chain=$1 action=$2 proto=$3 dport=$4 to=$5 tport=$6 iface=$7 src=$8 daddr=$9 slist=${10} dlist=${11} state=${12:-present} roll=${13:-} v words said
  for v in proto dport tport iface src daddr slist dlist; do [[ -n ${!v} ]] || printf -v "$v" "%s" -; done
  [[ $chain == dstnat && $action == dst-nat || $chain == srcnat && $action == src-nat ]] || { conflict "chain $chain takes $([[ $chain == dstnat ]] && echo dst-nat || echo src-nat)"; return 0; }
  [[ $dport == - && $tport == - || $proto == tcp || $proto == udp ]] || { conflict "a port needs the protocol tcp or udp"; return 0; }
  dport=${dport/:/-}; tport=${tport/:/-}
  words="$chain $action $proto $dport $to $tport $iface $src $daddr $slist $dlist"
  said="NAT $chain$([[ $proto != - ]] && echo " $proto")$([[ $dport != - ]] && echo "/$dport")$([[ $src != - ]] && echo " from $src")$([[ $slist != - ]] && echo " from list $slist")$([[ $daddr != - ]] && echo " to $daddr")$([[ $dlist != - ]] && echo " to list $dlist") to $to$([[ $tport != - ]] && echo ":$tport")"
  nw_tool
  local f; f=$(nw_net_dir)/nat/$(nw_key "$words")
  if [[ $state == absent ]]; then nw_drop nat "$f" "$roll" "$said"; else nw_put nat "$f" "$words" "$roll" "$said"; fi
}

t_fw_set() { local name=$1 addr=$2 state=${3:-present} roll=${4:-} f
  [[ $name =~ ^[A-Za-z][A-Za-z0-9_-]{0,27}$ ]] || { conflict "an address list is named by a letter, then up to 27 letters, digits, _ or -"; return 0; }
  nw_tool
  f=$(nw_net_dir)/sets/$name/$(nw_key "$addr")
  if [[ $state == absent ]]; then nw_drop set "$f" "$roll" "$addr in list $name"; else nw_put set "$f" "$addr" "$roll" "$addr in list $name"; fi
}

t_fw_list() { local hook=$1 dir=$2 name=$3 proto=$4 port=$5 iface=$6 state=${7:-present} roll=${8:-} v words f said
  for v in proto port iface; do [[ -n ${!v} ]] || printf -v "$v" "%s" -; done
  [[ $name =~ ^[A-Za-z][A-Za-z0-9_-]{0,27}$ ]] || { conflict "an address list is named by a letter, then up to 27 letters, digits, _ or -"; return 0; }
  [[ $port == - || $proto == tcp || $proto == udp ]] || { conflict "a port needs the protocol tcp or udp"; return 0; }
  port=${port/:/-}
  words="$hook $dir $name $proto $port $iface"
  nw_tool
  f=$(nw_net_dir)/filter/$(nw_key "$words")
  said="a drop of $hook traffic $([[ $dir == src ]] && echo from || echo to) list $name$([[ $proto != - ]] && echo " ($proto$([[ $port != - ]] && echo "/$port"))")$([[ $iface != - ]] && echo " on $iface")"
  if [[ $state == absent ]]; then nw_drop list "$f" "$roll" "$said"; else nw_put list "$f" "$words" "$roll" "$said"; fi
}
""".replace('@NETRULES@', NETRULES)


# ── checks against the index ────────────────────────────────────────
def configured(conn, h) -> dict:
    """What the host's network files say (netfacts, read at the last scan): {'manager', 'interfaces': {name: {...}}}, or {}."""
    return (_net(conn, h) or {}).get('config') or {}


def _say_config(conn, h, iface, say):
    cfg = configured(conn, h)
    if not cfg:
        return None
    mine = (cfg.get('interfaces') or {}).get(iface)
    if cfg.get('manager') in (None, 'none'):
        say('crit', f'{h["name"]} has no netplan, NetworkManager, systemd-networkd or ifupdown at the last scan: nothing would keep this across a reboot')
    elif mine:
        say('note', f'{iface} is set up in {mine.get("source") or cfg["manager"]} ({cfg["manager"]}); the step writes a file of its own beside it')
    return mine


def _ip(text):
    try:
        return ipaddress.ip_interface(text) if '/' in text else ipaddress.ip_address(text)
    except ValueError:
        return None


def _check_net_address(conn, c, h, p, say):
    a = _ip(p['address'])
    if not a or '/' not in p['address']:
        say('crit', f'{p["address"]} is not an address with its prefix, such as 10.0.5.2/24')
        return
    iface = _check_iface(conn, h, p['iface'], say)
    mine = _say_config(conn, h, p['iface'], say)
    live = bool(iface) and any(x.get('ip') == str(a.ip) for x in iface.get('addresses') or [])
    if p['state'] == 'absent':
        if iface and not live and not (mine and p['address'] in mine.get('addresses', [])):
            say('ok', f'{p["iface"]} does not have {p["address"]}: nothing to do')
            return
        if str(a.ip) == h.get('ssh_host'):
            say('crit' if not p['rollback'] else 'warn', f'The controller reaches {h["name"]} on {a.ip}' + (': the rollback timer puts it back if the path is lost' if p['rollback'] else ': stage a rollback timer'))
        if mine and p['address'] in mine.get('addresses', []):
            say('warn', f'{mine.get("source")} sets {p["address"]}: the script takes off only an address a step of the controller set, and says so for this one')
        return
    if live:
        say('ok', f'{p["iface"]} has {p["address"]} already' + ('' if mine and p['address'] in mine.get('addresses', []) else ': the script checks it is kept across a reboot'))
        return
    _address_clash(conn, h, p['address'], say)


def _check_net_route(conn, c, h, p, say):
    dst, via = _ip(p['dst']), _ip(p['via'])
    if not dst or '/' not in p['dst']:
        say('crit', f'{p["dst"]} is not a network such as 10.9.0.0/16 (0.0.0.0/0 for the default route)')
        return
    if not via or '/' in p['via']:
        say('crit', f'{p["via"]} is not a gateway address')
        return
    if dst.version != via.version:
        say('crit', 'the network and the gateway are not of the same IP version')
        return
    if p['iface']:
        _check_iface(conn, h, p['iface'], say)
        _say_config(conn, h, p['iface'], say)
    net = _net(conn, h)
    for r in (net or {}).get('routes') or []:
        if (r.get('dst') == str(dst.network) or (r.get('dst') == 'default' and dst.network.prefixlen == 0)) and r.get('via') == str(via) and r.get('family') == dst.version:
            if p['state'] != 'absent':
                say('ok', f'the route to {p["dst"]} via {p["via"]} is there already: the script checks it is kept across a reboot')
            break
    else:
        if p['state'] == 'absent' and net:
            say('ok', f'there is no route to {p["dst"]} via {p["via"]} at the last scan')
    ctrl = _controller_ips(conn, h)
    hit = [x for x in ctrl if _ip(x) and _ip(x).version == dst.version and _ip(x) in dst.network]
    if hit and not p['rollback']:
        say('crit', f'The controller comes in from {", ".join(hit)}, inside {p["dst"]}: stage a rollback timer, or a wrong gateway cuts the host off')
    elif hit:
        say('warn', f'The controller comes in from {", ".join(hit)}, inside {p["dst"]}: the rollback timer puts the routes back if the path is lost')


def _check_net_dhcp(conn, c, h, p, say):
    iface = _check_iface(conn, h, p['iface'], say)
    _say_config(conn, h, p['iface'], say)
    _check_ssh_path(conn, h, iface, p['rollback'], say)
    if p['state'] == 'off' and iface and not any(x.get('scope') == 'global' for x in iface.get('addresses') or []):
        say('warn', f'{p["iface"]} has no other address at the last scan: with DHCP off it has none')
    elif p['state'] == 'on':
        say('note', 'the address DHCP gives may differ from the one it has now')


def _check_net_bond(conn, c, h, p, say):
    net = _net(conn, h)
    names = {i['name']: i for i in (net or {}).get('interfaces') or []}
    ports = [x for x in (p['ports'] or '').split(',') if x]
    if not ports:
        say('crit', 'a bond needs at least one interface')
    for port in ports:
        if not IFACE.fullmatch(port):
            say('crit', f'{port} is not an interface name')
            return
    if p['name'] in names:
        if names[p['name']].get('kind') == 'bond':
            say('ok', f'bond {p["name"]} exists already')
        else:
            say('crit', f'{p["name"]} exists and is not a bond')
        return
    if p['address']:
        _, bad = _nets(p['address'])
        if bad or '/' not in p['address']:
            say('crit', f'not an address with its prefix: {p["address"]}')
        else:
            _address_clash(conn, h, p['address'], say)
    if p['address'] and p['dhcp']:
        say('warn', 'both an address and DHCP: the bond gets both')
    for port in ports:
        iface = _check_iface(conn, h, port, say)
        if iface and iface.get('master'):
            say('crit', f'{port} is in {iface["master"]} already')
        _check_ssh_path(conn, h, iface, p['rollback'], say)
        if iface and any(x.get('scope') == 'global' for x in iface.get('addresses') or []) and not (p['address'] or p['dhcp']):
            say('warn', f'{port} has an address and the bond is given none: it is lost')
    if p['mode'] == '802.3ad':
        say('note', '802.3ad needs the switch ports set up as one LACP group, or the bond passes no traffic')


def _ansible(fn: str, args: tuple):
    def render(t):
        q = shlex.quote
        p = t['params']
        call = ' '.join(q(w) for w in changes.words_of(p, args))
        helpers = changes.bash_fn(INFRA_BASH, 'net_is_ssh_path', 'net_guard')
        head = ('set -u; APPLY=1; STAMP=$(date +%Y%m%d-%H%M%S); ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }\n'
                'info() { echo "$*"; }; act() { echo "changed: $*"; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }; later() { conflict "$*"; }; durable() { sync; }\n'
                'fw_arm() { [[ -n $1 ]] || return 0; conflict "a rollback timer is not available from an Ansible export: leave the rollback empty"; }; fw_tool() { :; }\n')
        return changes.shell_task(t, head + helpers + BASH + f'\n{fn} {call}\n')
    return render


def _ansible_net(fn: str, args: tuple):
    """The netrules program as a file of its own, then the same step function the script runs. A rollback timer needs the
    storageforge-fwrules program, so a playbook refuses one instead of dropping it."""
    def render(t):
        q = shlex.quote
        call = ' '.join(q(w) for w in changes.words_of(t['params'], args))
        head = ('set -u; APPLY=1; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }\n'
                'act() { echo "changed: $*"; }; durable() { sync; }\n'
                'fw_arm() { [[ -n $1 ]] || return 0; conflict "a rollback timer is not available from an Ansible export: leave the rollback empty"; }\n'
                'nw_tool() { NW=/usr/local/sbin/storageforge-netrules; }\n')
        body = changes.bash_fn(BASH, 'nw_net_dir', 'nw_key', 'nw_plain', 'nw_put', 'nw_drop', fn)
        return [{'name': 'storageforge-netrules', 'ansible.builtin.copy': {'dest': '/usr/local/sbin/storageforge-netrules', 'mode': '0755', 'content': NETRULES}},
                changes.shell_task(t, head + body + f'{fn} {call}\n')]
    return render


def _reg_net(kind, spec, args, title_of, check_of):
    changes.register(kind, spec, args, title_of, check_of, _ansible_net('t_' + kind.replace('-', '_'), args))


def _reg(kind, spec, args, title_of, check_of):
    changes.register(kind, spec, args, title_of, check_of, _ansible('t_' + kind.replace('-', '_'), args))


_reg('net-bond', {'group': 'Network', 'label': 'Create a bond', 'fields': [
    F('name', 'iface', 'Bond', required=True, placeholder='bond0'), F('ports', 'word', 'Interfaces to put in it', required=True, placeholder='eth1,eth2'),
    F('mode', 'choice', 'Mode', options=BOND_MODES, default='active-backup'), F('address', 'cidr', 'Address', placeholder='10.0.5.2/24'),
    F('dhcp', 'bool', 'Address by DHCP'), ROLLBACK],
    'help': 'With netplan, NetworkManager, systemd-networkd or ifupdown, whichever the host uses. Moving the interface the controller comes in on needs a rollback timer.'},
    ('name', 'ports', 'mode', 'address', 'dhcp', 'rollback'), lambda p: f'Create bond {p["name"]} ({p["mode"]}) over {p["ports"]}', _check_net_bond)

_reg('net-address', {'group': 'Network', 'label': 'Add or remove an address', 'fields': [
    F('iface', 'iface', 'Interface', required=True), F('address', 'cidr', 'Address with its prefix', required=True, placeholder='10.0.5.2/24'), STATE, ROLLBACK],
    'help': 'Kept in a file or setting of its own, in whatever the host uses. An address another file sets is not taken off: the step names the file.'},
    ('iface', 'address', 'state', 'rollback'), lambda p: f'{"Take" if p["state"] == "absent" else "Give"} {p["iface"]} {p["address"]}' + (' off' if p['state'] == 'absent' else ''),
    _check_net_address)

_reg('net-route', {'group': 'Network', 'label': 'Add or remove a route', 'fields': [
    F('dst', 'cidr', 'To network (0.0.0.0/0 for the default route)', required=True, placeholder='10.9.0.0/16'), F('via', 'cidr', 'Via gateway', required=True, placeholder='10.0.5.1'),
    F('iface', 'iface', 'On interface (the one that reaches the gateway if empty)'), F('metric', 'number', 'Metric'), STATE, ROLLBACK],
    'help': 'A route that covers where the controller comes in from needs a rollback timer: a wrong gateway would cut the host off.'},
    ('dst', 'via', 'iface', 'metric', 'state', 'rollback'),
    lambda p: f'{"Remove the route" if p["state"] == "absent" else "Route"} {p["dst"]} via {p["via"]}' + (f' on {p["iface"]}' if p['iface'] else ''), _check_net_route)

PORT = re.compile(r'\d{1,5}([-:]\d{1,5})?')


def _port_ok(v: str) -> bool:
    if not PORT.fullmatch(v):
        return False
    lo, _, hi = v.replace(':', '-').partition('-')
    return 0 < int(lo) <= 65535 and (not hi or int(lo) <= int(hi) <= 65535)


def _list_names(p, where, *keys):
    for k in keys:
        if p.get(k) and not LIST_NAME.fullmatch(p[k]):
            raise ValueError(f'{where}: an address list is named by a letter, then up to 27 letters, digits, _ or -: {p[k]!r} is not')


def _validate_fw_nat(p, where):
    """What the script would refuse, refused when the plan is saved: a port needs tcp or udp, and the action follows the chain."""
    _list_names(p, where, 'src_list', 'dst_list')
    want = {'dstnat': 'dst-nat', 'srcnat': 'src-nat'}[p['chain']]
    if p['action'] != want:
        raise ValueError(f'{where}: chain {p["chain"]} takes the action {want}')
    for k in ('dport', 'to_port'):
        if p[k] and not _port_ok(p[k]):
            raise ValueError(f'{where}: {p[k]!r} is not a port or a range of ports')
    if (p['dport'] or p['to_port']) and p['proto'] not in ('tcp', 'udp'):
        raise ValueError(f'{where}: a port needs the protocol tcp or udp')
    for k in ('to_addr', 'source', 'dst_addr'):
        a = _ip(p[k]) if p[k] else None
        if p[k] and (a is None or a.version != 4):
            raise ValueError(f'{where}: {p[k]} is not an IPv4 address or network (NAT here is IPv4 only)')
    if '/' in p['to_addr']:
        raise ValueError(f'{where}: NAT goes to one address, not a network')


def _validate_fw_list(p, where):
    _list_names(p, where, 'list_name')
    if p['port'] and not _port_ok(p['port']):
        raise ValueError(f'{where}: {p["port"]!r} is not a port or a range of ports')
    if p['port'] and p['proto'] not in ('tcp', 'udp'):
        raise ValueError(f'{where}: a port needs the protocol tcp or udp')


def _entry_ok(v: str) -> bool:
    a, _, b = v.partition('-')
    if not b:
        return _ip(v) is not None
    try:
        lo, hi = ipaddress.ip_address(a), ipaddress.ip_address(b)
    except ValueError:
        return False
    return lo.version == hi.version and lo <= hi


def _validate_fw_set(p, where):
    _list_names(p, where, 'list_name')
    if not _entry_ok(p['address']):
        raise ValueError(f'{where}: {p["address"]} is not an address, a network or a range of addresses')


def _check_fw_nat(conn, c, h, p, say):
    if p.get('iface'):
        _check_iface(conn, h, p['iface'], say)
    if p['chain'] == 'dstnat' and not (p['dport'] or p['source'] or p['dst_addr'] or p['src_list'] or p['dst_list'] or p['iface']):
        say('warn', f'this sends everything that reaches the host to {p["to_addr"]}, SSH too: give it a port, an address or an interface')
    if not p.get('rollback'):
        say('note', 'a NAT rule on the path the controller comes in on can cut it off: consider a rollback timer')


def _check_fw_list(conn, c, h, p, say):
    if p.get('iface'):
        _check_iface(conn, h, p['iface'], say)
    if not p.get('rollback'):
        say('note', 'if an address the controller comes from is on the list, this cuts it off: consider a rollback timer')


def _check_fw_set(conn, c, h, p, say):
    if not p.get('rollback'):
        say('note', 'an entry on a list that a drop uses can cut the controller off: consider a rollback timer')


_reg('net-dhcp', {'group': 'Network', 'label': 'DHCP on an interface', 'fields': [
    F('iface', 'iface', 'Interface', required=True), F('family', 'choice', 'For', options=['ipv4', 'ipv6', 'both'], default='ipv4'),
    F('state', 'choice', 'On or off', options=['on', 'off'], default='on'), ROLLBACK],
    'help': 'The address can change, so the interface the controller comes in on needs a rollback timer. With systemd-networkd, on for one family sets DHCP= to that family only.'},
    ('iface', 'family', 'state', 'rollback'), lambda p: f'DHCP {p["state"]} for {p["family"]} on {p["iface"]}', _check_net_dhcp)

NAT_ARGS = ('chain', 'action', 'proto', 'dport', 'to_addr', 'to_port', 'iface', 'source', 'dst_addr', 'src_list', 'dst_list', 'state', 'rollback')
_reg_net('fw-nat', {'group': 'Network', 'label': 'Add or remove a NAT rule', 'fields': [
    F('chain', 'choice', 'Chain', options=['dstnat', 'srcnat'], default='dstnat'),
    F('action', 'choice', 'Action (dst-nat in dstnat, src-nat in srcnat)', options=['dst-nat', 'src-nat'], default='dst-nat'),
    F('proto', 'choice', 'Protocol (none: every protocol, no port)', options=['tcp', 'udp', ''], default='tcp'),
    F('dport', 'port', 'Port or range it matches (the outside port of a forward)', placeholder='443'),
    F('to_addr', 'ipv4', 'To IPv4 address', required=True, placeholder='10.42.0.20'),
    F('to_port', 'port', 'To port or range', placeholder='443'),
    F('iface', 'iface', 'In interface (dstnat) or out interface (srcnat)'),
    F('source', 'cidr', 'Only from this address or network', placeholder='optional'),
    F('dst_addr', 'cidr', 'Only to this address or network', placeholder='203.0.113.5'),
    F('src_list', 'word', 'Only from addresses on this list'),
    F('dst_list', 'word', 'Only to addresses on this list'),
    STATE, ROLLBACK],
    'help': 'IPv4, in nftables (table inet storageforge_net) or iptables (chains SF-NAT-PRE and SF-NAT-POST). Kept in a file of its own under '
            '/etc/storageforge/firewall/net and loaded again at boot, so removing it takes away only this rule.'},
    NAT_ARGS,
    lambda p: f'{"Remove NAT" if p["state"] == "absent" else "NAT"} {p["chain"]} {p["proto"] or "any"}/{p["dport"] or "*"}' + (f' to {p["dst_addr"]}' if p.get('dst_addr') else '')
              + f' -> {p["to_addr"]}' + (f':{p["to_port"]}' if p.get('to_port') else ''),
    _check_fw_nat)
changes.VALIDATE['fw-nat'] = _validate_fw_nat

_reg_net('fw-set', {'group': 'Network', 'label': 'Add or remove an address-list entry', 'fields': [
    F('list_name', 'word', 'Address list name', required=True, placeholder='mgmt-lan'),
    F('address', 'netentry', 'Address, network or range', required=True, placeholder='10.42.0.0/24'),
    STATE, ROLLBACK],
    'help': 'The list is an IPv4 and an IPv6 set (name_v4, name_v6) in nftables table inet storageforge_net, or in ipset. A NAT rule or a drop '
            'by address list uses it; overlapping entries are merged. Loaded again at boot.'},
    ('list_name', 'address', 'state', 'rollback'),
    lambda p: f'{"Remove" if p["state"] == "absent" else "Add"} {p["address"]} {"from" if p["state"] == "absent" else "to"} list {p["list_name"]}',
    _check_fw_set)
changes.VALIDATE['fw-set'] = _validate_fw_set

LIST_ARGS = ('hook', 'direction', 'list_name', 'proto', 'port', 'iface', 'state', 'rollback')
_reg_net('fw-list', {'group': 'Network', 'label': 'Drop traffic from or to an address list', 'fields': [
    F('list_name', 'word', 'Address list', required=True, placeholder='blocked'),
    F('direction', 'choice', 'Addresses on the list are', options=['src', 'dst'], default='src'),
    F('hook', 'choice', 'Traffic', options=['input', 'forward'], default='input'),
    F('proto', 'choice', 'Protocol (none: every protocol)', options=['', 'tcp', 'udp'], default=''),
    F('port', 'port', 'Port or range', placeholder='22'),
    F('iface', 'iface', 'Only coming in on this interface'),
    STATE, ROLLBACK],
    'help': 'A drop in nftables table inet storageforge_net, before the rules of fw-rule, or in iptables chains SF-LIST-IN and SF-LIST-FWD '
            '(DOCKER-USER where Docker runs). Forward matches the port a container was published on. Loaded again at boot.'},
    LIST_ARGS,
    lambda p: f'{"Remove the drop" if p["state"] == "absent" else "Drop"} {p["hook"]} {"from" if p["direction"] == "src" else "to"} list {p["list_name"]}'
              + (f' {p["proto"]}/{p["port"]}' if p.get('port') else (f' {p["proto"]}' if p.get('proto') else '')),
    _check_fw_list)
changes.VALIDATE['fw-list'] = _validate_fw_list

changes.EXTRA_BASH.append(BASH)
