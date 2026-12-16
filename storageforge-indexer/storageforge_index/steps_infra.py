"""Change plan steps for firewalls, networks, hardening and workloads. Registered with changes.py, so they are checked, reported
first, deployed and audited like every other step, and each has a Bash function and an Ansible rendering from its first day.

The firewall writer is one program, storageforge-fwrules, that the script shows in full and installs on --apply. It works out
what the host runs (firewalld, ufw, nftables, iptables) and writes the rule in that system's own way, so the host's firewall
still lists it, and `ufw status` still tells the truth. Docker's published ports go through DOCKER-USER, which is the only
place a rule can stop them.

A step that could cut StorageForge off carries a rollback timer: the change is journalled, a systemd timer undoes it, and
only a second signed run from the controller (which can only happen if the path still works) stops the timer.
"""
from __future__ import annotations

import ipaddress
import re
import shlex

from . import changes, pvenode
from . import pqsign          # SFNET_DIR_BASH checks the directory's ML-DSA-87 signature with its bash
from . import ringpath        # SFNET_DIR_BASH writes the path probe's steer file where it reads it
from .changes import F
from .scriptkit import PKG_ADD

SMB, NFS, ISCSI = '445,139', '2049,111,20048', '3260'
SERVICE_PORTS = {'smb': SMB, 'nfs': NFS, 'iscsi': ISCSI}
SSHD_KEYS = ['PermitRootLogin', 'PasswordAuthentication', 'PermitEmptyPasswords', 'X11Forwarding', 'AllowTcpForwarding', 'AllowAgentForwarding', 'MaxAuthTries', 'MaxSessions',
             'LoginGraceTime', 'ClientAliveInterval', 'ClientAliveCountMax', 'LogLevel', 'TCPKeepAlive', 'Compression', 'UseDNS']
ACTION_RUNTIMES = ['docker', 'podman', 'libvirt', 'incus', 'lxc']
REMOVE_RUNTIMES = ['docker', 'podman', 'libvirt', 'incus']

changes.CHECKS.update({
    'port': re.compile(r'\d{1,5}([:-]\d{1,5})?'),
    'ports': re.compile(r'\d{1,5}([:-]\d{1,5})?(,\d{1,5}([:-]\d{1,5})?){0,31}'),
    'cidr': re.compile(r'[0-9a-fA-F:.]{2,45}(/\d{1,3})?'),
    'cidrs': re.compile(r'[0-9a-fA-F:.]{2,45}(/\d{1,3})?(,[0-9a-fA-F:.]{2,45}(/\d{1,3})?){0,63}'),
    'iface': re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,14}'),
    # where a WireGuard peer is called: a name or an IPv4 address and a port, or an IPv6 address in brackets and a port
    'endpoint': re.compile(r'([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9a-fA-F:]{2,39}\]):\d{1,5}'),
    'sysctl': re.compile(r'[a-z0-9_]+(\.[A-Za-z0-9_-]+){1,8}'),
    'word': re.compile(r'[A-Za-z0-9_.:+,/@=-]{1,200}'),
    'wgkey': re.compile(r'[A-Za-z0-9+/]{42,43}='),
    'image': re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}'),
    'publish': re.compile(r'[0-9a-fA-F:.\[\]/,tcpud]{1,400}'),
    'binds': re.compile(r'/[A-Za-z0-9_./@+=-]*:/[A-Za-z0-9_./@+=-]*(:[a-zA-Z,]+)?(,/[A-Za-z0-9_./@+=-]*:/[A-Za-z0-9_./@+=-]*(:[a-zA-Z,]+)?){0,31}'),
    'lines': re.compile(r'[^\0]{1,8000}'),
})

ACTION = F('action', 'choice', 'What to do', options=['allow', 'deny'], required=True)
PROTO = F('proto', 'choice', 'Protocol', options=['tcp', 'udp'], required=True)
ROLLBACK = F('rollback', 'number', 'Undo by itself after this many minutes unless the controller can still reach the host', placeholder='10')

# ── what runs on the host ───────────────────────────────────────────
# 2: named rollback units (sf-fw-rollback, sf-lock-rollback), pending markers undone at boot, the lock-* verbs and `version`.
# 3: the guard-* and opfwd-* verbs of an access hub of operator devices.
# 4: the relay-* verbs of a relay member of the storage network (its meters, steps_sfnetpath.py).
# 5: lock-has, lock-same and lock-del, for the mgmt-lockdown step (steps_lockdown.py): a second run that changes nothing, and absent.
# 6: the gwguard-* verbs of a management gateway (mgmtgw.py): its subnets shut off from the interface while no table that knows them is loaded.
# 7: opfwd-on takes the interfaces to forward on (net.ipv4.conf.<if>.forwarding, each value before kept), never the whole host, and a
#    table of its own drops what would leave one it turned on through any other interface; opfwd-ifs says which.
# A v1 program has no `version` verb: the reading reports it as 1 (inframeasure.py).
FWRULES_VERSION = 7
FWRULES = r"""#!/usr/bin/env bash
# storageforge-fwrules: written by StorageForge. Writes firewall rules a plan asked for, in whichever firewall this host runs.
set -u
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
FWRULES_VERSION=7
DIR=${SF_FW_DIR:-/etc/storageforge/firewall}
SHARES=storageforge_shares
RULES=storageforge_rules
TAG() { printf 'sf-rule-%s' "$1"; }

backend() {
  if command -v firewall-cmd >/dev/null && [[ $(firewall-cmd --state 2>/dev/null) == running ]]; then echo firewalld; return; fi
  if command -v ufw >/dev/null && grep -q '^Status: active' < <(ufw status 2>/dev/null); then echo ufw; return; fi
  # a native nftables ruleset: a table iptables-nft does not own, and not one of ours
  if command -v nft >/dev/null && grep -q . < <(nft list tables 2>/dev/null | grep -vE "^table (ip|ip6) (filter|nat|mangle|raw|security)$|storageforge"); then echo nftables; return; fi
  if command -v iptables-save >/dev/null && grep -qE '^-A|^:[A-Z]+ DROP' < <(iptables-save 2>/dev/null); then echo iptables; return; fi
  if command -v nft >/dev/null; then echo nftables; return; fi
  if command -v iptables >/dev/null; then echo iptables; return; fi
  echo none
}

docker_user() { command -v iptables >/dev/null && iptables -S DOCKER-USER >/dev/null 2>&1; }
family_of() { [[ $1 == *:* ]] && echo 6 || echo 4; }
ipt() { local fam=$1; shift; if [[ $fam == 6 ]]; then ip6tables "$@"; else iptables "$@"; fi; }

# ── nftables ────────────────────────────────────────────────────────
nft_match() { # proto port src iface
  local m=()
  [[ $4 != - ]] && m+=(iifname "\"$4\"")
  if [[ $3 != - ]]; then if [[ $(family_of "$3") == 6 ]]; then m+=(ip6 saddr "$3"); else m+=(ip saddr "$3"); fi; fi
  m+=("$1" dport "${2/:/-}")
  printf '%s ' "${m[@]}"
}
nft_drop_chains() { # hook: base chains that drop by default and would stop an allow from a table of ours
  nft list chains 2>/dev/null | awk -v h="$1" '/^table /{fam=$2; tab=$3} /chain /{ch=$2} $0 ~ "hook " h " " && /policy drop/ {print fam, tab, ch}' \
    | grep -vE "^(ip|ip6) (filter|nat|mangle|raw|security) |storageforge" || true
}
nft_has() { grep -qF "comment \"$(TAG "$1")\"" < <(nft list ruleset 2>/dev/null); }
nft_ensure() { # id action proto port src iface hook
  local id=$1 action=$2 proto=$3 port=$4 src=$5 iface=$6 hook=$7 c
  nft_has "$id" && return 0
  c=$(TAG "$id")
  if [[ $action == deny ]]; then
    nft -f - <<SF_NFT || return 1
table inet $RULES {
  chain $hook {
    type filter hook $hook priority -150; policy accept;
    $(nft_match "$proto" "$port" "$src" "$iface")drop comment "$c"
  }
}
SF_NFT
    return 0
  fi
  local any=0 fam tab ch
  while read -r fam tab ch; do
    [[ -n $fam ]] || continue
    any=1
    # shellcheck disable=SC2046
    nft insert rule "$fam" "$tab" "$ch" $(nft_match "$proto" "$port" "$src" "$iface")accept comment "\"$c\"" || return 1
  done < <(nft_drop_chains "$hook")
  if ((!any)); then # nothing here drops it: keep a counted rule, so `has` can answer and the map can see it was asked for
    nft -f - <<SF_NFT || return 1
table inet $RULES {
  chain $hook {
    type filter hook $hook priority -150; policy accept;
    $(nft_match "$proto" "$port" "$src" "$iface")counter comment "$c"
  }
}
SF_NFT
  fi
}
nft_remove() { # id
  local c fam tab ch handle table chain line; c=$(TAG "$1")
  while read -r fam tab; do
    while read -r ch; do
      [[ -n $ch ]] || continue
      while read -r handle; do
        [[ -n $handle ]] && nft delete rule "$fam" "$tab" "$ch" handle "$handle"
      done < <(nft -a list chain "$fam" "$tab" "$ch" 2>/dev/null | sed -n "s/.*comment \"$c\".* # handle \([0-9]*\)$/\1/p")
    done < <(nft list table "$fam" "$tab" 2>/dev/null | awk '/^[[:space:]]*chain /{print $2}')
  done < <(nft list tables 2>/dev/null | awk '{print $2, $3}')
}

# ── iptables, and Docker's published ports ──────────────────────────
ipt_spec() { # chain proto port src iface tag
  local spec=(-p "$2")
  if [[ $1 == DOCKER-USER ]]; then spec+=(-m conntrack --ctorigdstport "${3/-/:}" --ctdir ORIGINAL); else spec+=(--dport "${3/-/:}"); fi
  [[ $4 != - ]] && spec+=(-s "$4")
  [[ $5 != - ]] && spec+=(-i "$5")
  spec+=(-m comment --comment "$6")
  printf '%s\n' "${spec[@]}"
}
ipt_target() { if [[ $1 == deny ]]; then echo DROP; elif [[ $2 == DOCKER-USER ]]; then echo RETURN; else echo ACCEPT; fi; }
ipt_chain() { if [[ $1 == forward ]]; then if docker_user; then echo DOCKER-USER; else echo FORWARD; fi; else echo INPUT; fi; }
ipt_has() { local fam; for fam in 4 6; do command -v ip6tables >/dev/null || [[ $fam == 4 ]] || continue; grep -qF "$(TAG "$1")" < <(ipt "$fam" -S 2>/dev/null) && return 0; done; return 1; }
ipt_ensure() { # id action proto port src iface hook
  local id=$1 action=$2 proto=$3 port=$4 src=$5 iface=$6 hook=$7 chain fams=(4) fam spec=()
  ipt_has "$id" && return 0
  chain=$(ipt_chain "$hook")
  if [[ $src != - ]]; then fams=("$(family_of "$src")"); elif command -v ip6tables >/dev/null && ip6tables -S "$chain" >/dev/null 2>&1; then fams=(4 6); fi
  mapfile -t spec < <(ipt_spec "$chain" "$proto" "$port" "$src" "$iface" "$(TAG "$id")")
  for fam in "${fams[@]}"; do ipt "$fam" -I "$chain" 1 "${spec[@]}" -j "$(ipt_target "$action" "$chain")" || return 1; done
}
ipt_remove() { # id
  local fam line words
  for fam in 4 6; do
    { [[ $fam == 4 ]] || command -v ip6tables >/dev/null; } || continue
    while IFS= read -r line; do
      [[ -n $line ]] || continue
      read -r -a words <<<"${line/-A /-D }"
      words=("${words[@]//\"/}")
      ipt "$fam" "${words[@]}"
    done < <(ipt "$fam" -S 2>/dev/null | grep -F "$(TAG "$1")" || true)
  done
}

# ── firewalld and ufw keep their own rules across a reboot ──────────
fwd_rule() { # action proto port src
  local r=rule fam
  if [[ $4 != - ]]; then fam=ipv4; [[ $(family_of "$4") == 6 ]] && fam=ipv6; r+=" family=\"$fam\" source address=\"$4\""; fi
  r+=" port port=\"${3/:/-}\" protocol=\"$2\" $([[ $1 == allow ]] && echo accept || echo drop)"
  printf '%s' "$r"
}
ufw_args() { # action proto port src iface tag
  local a=("$1")
  [[ $5 != - ]] && a+=(in on "$5")
  a+=(proto "$2" from "$([[ $4 != - ]] && echo "$4" || echo any)" to any port "${3/-/:}" comment "$6")
  printf '%s\n' "${a[@]}"
}
ufw_has() { grep -qF "# $(TAG "$1")" < <(ufw status 2>/dev/null); }
ufw_remove() { # id
  local n
  while n=$(ufw status numbered 2>/dev/null | grep -F "# $(TAG "$1")" | sed -n 's/^\[ *\([0-9]*\)\].*/\1/p' | sort -rn | head -n 1); [[ -n $n ]]; do
    ufw --force delete "$n" >/dev/null || return 1
  done
}

# ── one rule, in whichever firewall this is ─────────────────────────
has() { # id action proto port src iface hook
  local b; b=$(backend)
  if [[ $7 == forward ]] && docker_user; then ipt_has "$1"; return; fi
  case $b in
    firewalld) firewall-cmd --permanent --query-rich-rule="$(fwd_rule "$2" "$3" "$4" "$5")" >/dev/null 2>&1 ;;
    ufw) ufw_has "$1" ;;
    nftables) nft_has "$1" ;;
    iptables) ipt_has "$1" ;;
    *) return 1 ;;
  esac
}
ensure() { # id action proto port src iface hook
  local b args=(); b=$(backend)
  if [[ $7 == forward ]] && docker_user; then ipt_ensure "$@"; return; fi
  case $b in
    firewalld)
      if [[ $6 != - ]]; then echo "firewalld ties interfaces to zones: put $6 in a zone, and leave the interface off this rule" >&2; return 2; fi
      if [[ $7 != input ]]; then echo "firewalld has no forward rule of this kind: use a policy object by hand" >&2; return 2; fi
      local r; r=$(fwd_rule "$2" "$3" "$4" "$5")
      firewall-cmd --quiet --permanent --add-rich-rule="$r" && firewall-cmd --quiet --add-rich-rule="$r" ;;
    ufw)
      ufw_has "$1" && return 0
      if [[ $7 != input ]]; then echo "ufw rule for forwarded traffic: use the route form by hand" >&2; return 2; fi
      mapfile -t args < <(ufw_args "$2" "$3" "$4" "$5" "$6" "$(TAG "$1")")
      # ufw takes the first match, so a deny has to come before the allows already there
      if [[ $2 == deny ]]; then ufw insert 1 "${args[@]}" >/dev/null 2>&1 || ufw "${args[@]}" >/dev/null; else ufw "${args[@]}" >/dev/null; fi ;;
    nftables) nft_ensure "$@" ;;
    iptables) ipt_ensure "$@" ;;
    *) echo "no firewall tool on this host: install nftables first" >&2; return 2 ;;
  esac
}
remove() { # id action proto port src iface hook
  local b; b=$(backend)
  if [[ $7 == forward ]] && docker_user; then ipt_remove "$1"; return; fi
  case $b in
    firewalld) local r; r=$(fwd_rule "$2" "$3" "$4" "$5"); firewall-cmd --quiet --permanent --remove-rich-rule="$r"; firewall-cmd --quiet --remove-rich-rule="$r" ;;
    ufw) ufw_remove "$1" ;;
    nftables) nft_remove "$1" ;;
    iptables) ipt_remove "$1" ;;
  esac
}

# ── what comes back after a reboot ──────────────────────────────────
keep() { mkdir -p "$DIR/rules"; printf '%s\n' "$*" >"$DIR/rules/$1"; }
forget() { rm -f "$DIR/rules/$1"; }

# ── share fences: only these clients may reach these ports ──────────
write_fences() {
  local f name ports clients iface
  {
    echo "table inet $SHARES {"
    echo '  chain input {'
    echo '    type filter hook input priority -190; policy accept;'
    echo '    iifname "lo" return'
    for f in "$DIR"/fences/*; do
      [[ -e $f ]] || continue
      read -r name ports clients iface <"$f"
      local c4=() c6=() c
      IFS=, read -r -a all <<<"$clients"
      for c in "${all[@]}"; do if [[ $(family_of "$c") == 6 ]]; then c6+=("$c"); else c4+=("$c"); fi; done
      local dport; dport=$(printf '{ %s }' "${ports//,/, }")
      dport=${dport//:/-}
      echo "    # $name"
      [[ $iface != - ]] && echo "    iifname != \"$iface\" meta l4proto { tcp, udp } th dport $dport drop"
      if ((${#c4[@]})); then echo "    meta nfproto ipv4 meta l4proto { tcp, udp } th dport $dport ip saddr != { $(IFS=,; echo "${c4[*]}" | sed 's/,/, /g') } drop"
      else echo "    meta nfproto ipv4 meta l4proto { tcp, udp } th dport $dport drop"; fi
      if ((${#c6[@]})); then echo "    meta nfproto ipv6 meta l4proto { tcp, udp } th dport $dport ip6 saddr != { $(IFS=,; echo "${c6[*]}" | sed 's/,/, /g') } drop"
      else echo "    meta nfproto ipv6 meta l4proto { tcp, udp } th dport $dport drop"; fi
    done
    echo '  }'
    echo '}'
  } >"$DIR/shares.nft.new"
  nft -c -f "$DIR/shares.nft.new" || { rm -f "$DIR/shares.nft.new"; return 1; }
  mv -f "$DIR/shares.nft.new" "$DIR/shares.nft"
  load_fences
}
load_fences() { # replaced in one go, so nothing is unfenced in between
  [[ -r $DIR/shares.nft ]] || return 0
  { echo "table inet $SHARES {}"; echo "delete table inet $SHARES"; cat "$DIR/shares.nft"; } | nft -f -
}
drop_fences_if_empty() {
  if ! compgen -G "$DIR/fences/*" >/dev/null; then
    nft delete table inet "$SHARES" 2>/dev/null
    rm -f "$DIR/shares.nft"
    return 0
  fi
  return 1
}

# ── the StorageForge network: default deny on its interface (accessrules.py) ──
# One table, written whole by the controller for this member and replaced in one go, so nothing on the interface is open in between.
# sfnet-set keeps the file it replaces under the stamp the plan gives, and sfnet-back puts that back (or takes the table away when
# there was none): the rollback timer runs it, so a set always comes with an arm before it (steps_sfnetrules.py).
SFNET=storageforge_sfnet
LOCK=storageforge_lockdown
tbl_load() { # table file [check]: the table in the file replaces the one loaded, in one transaction; with check, nft only reads it
  local c=(-f -); [[ ${3:-} == check ]] && c=(-c -f -)
  { echo "table inet $1 {}"; echo "delete table inet $1"; cat "$2"; } | nft "${c[@]}"
}
tbl_set() { # table kept file stamp: kept is the file under $DIR that boot loads again
  local t=$1 k=$DIR/$2 f=$3 stamp=$4
  [[ -r $f ]] || { echo "no such file: $f" >&2; return 1; }
  mkdir -p "$DIR"
  tbl_load "$t" "$f" check || { echo "nft refused the table $t: nothing changed" >&2; return 1; }
  if [[ -r $k ]]; then cp -f "$k" "$k.before-$stamp"; else : >"$k.before-$stamp"; fi
  cp -f "$f" "$k.new" && mv -f "$k.new" "$k"
  tbl_load "$t" "$k"
}
tbl_back() { # table kept stamp: what was there before that set, or nothing when there was nothing
  local t=$1 k=$DIR/$2 f=$DIR/$2.before-$3
  [[ -e $f ]] || { echo "nothing kept under $3" >&2; return 1; }
  if [[ -s $f ]]; then mv -f "$f" "$k"; tbl_load "$t" "$k"
  else rm -f "$f" "$k"; nft delete table inet "$t" 2>/dev/null || true; fi
}
sfnet_load() { tbl_load "$SFNET" "$@"; }
sfnet_set() { tbl_set "$SFNET" sfnet.nft "$@"; }    # file stamp
sfnet_back() { tbl_back "$SFNET" sfnet.nft "$@"; }  # stamp
sfnet_del() { # stamp: take the table away, keeping it for sfnet-back
  [[ -r $DIR/sfnet.nft ]] && mv -f "$DIR/sfnet.nft" "$DIR/sfnet.nft.before-$1"
  nft delete table inet "$SFNET" 2>/dev/null || true
}
sfnet_same() { [[ -r $DIR/sfnet.nft ]] && cmp -s "$1" "$DIR/sfnet.nft" && nft list table inet "$SFNET" >/dev/null 2>&1; }
sfnet_has() { [[ -r $DIR/sfnet.nft ]] || nft list table inet "$SFNET" >/dev/null 2>&1; }

# ── SF Edge: the forwards to an exit on a Proxmox VE host with one public address (steps_edgeexit.py) ──
# The same shape as sfnet: one table (ip storageforge_edge_dnat) written whole by the controller, the one it replaces kept under the
# plan's stamp for edgednat-back, which the rollback timer runs. The table never forwards 22 or 8006: refused here too.
EDGEDNAT=storageforge_edge_dnat
edgednat_load() { # file [check]
  local c=(-f -); [[ ${2:-} == check ]] && c=(-c -f -)
  { echo "table ip $EDGEDNAT {}"; echo "delete table ip $EDGEDNAT"; cat "$1"; } | nft "${c[@]}"
}
edgednat_set() { # file stamp
  [[ -r $1 ]] || { echo "no such file: $1" >&2; return 1; }
  if grep -Eq 'dport (22|8006)([^0-9]|$)|:(22|8006)([^0-9]|$)' "$1"; then echo "port 22 and 8006 are never forwarded to an exit" >&2; return 1; fi
  mkdir -p "$DIR"
  edgednat_load "$1" check || { echo "nft refused the forwards: nothing changed" >&2; return 1; }
  if [[ -r $DIR/edgednat.nft ]]; then cp -f "$DIR/edgednat.nft" "$DIR/edgednat.nft.before-$2"; else : >"$DIR/edgednat.nft.before-$2"; fi
  cp -f "$1" "$DIR/edgednat.nft.new" && mv -f "$DIR/edgednat.nft.new" "$DIR/edgednat.nft"
  edgednat_load "$DIR/edgednat.nft"
}
edgednat_back() { # stamp
  local f=$DIR/edgednat.nft.before-$1
  [[ -e $f ]] || { echo "nothing kept under $1" >&2; return 1; }
  if [[ -s $f ]]; then mv -f "$f" "$DIR/edgednat.nft"; edgednat_load "$DIR/edgednat.nft"
  else rm -f "$f" "$DIR/edgednat.nft"; nft delete table ip "$EDGEDNAT" 2>/dev/null || true; fi
}
edgednat_del() { # stamp
  [[ -r $DIR/edgednat.nft ]] && mv -f "$DIR/edgednat.nft" "$DIR/edgednat.nft.before-$1"
  nft delete table ip "$EDGEDNAT" 2>/dev/null || true
}
edgednat_same() { [[ -r $DIR/edgednat.nft ]] && cmp -s "$1" "$DIR/edgednat.nft" && nft list table ip "$EDGEDNAT" >/dev/null 2>&1; }
edgednat_has() { [[ -r $DIR/edgednat.nft ]] || nft list table ip "$EDGEDNAT" >/dev/null 2>&1; }

# ── SF Edge: the guard of the page of the edge controller, on the host of an exit (steps_edgectl.py) ──
# One table (inet storageforge_edge_ui) written whole by the controller and replaced in one go. It only ever narrows who reaches the
# port of the page, so it has no rollback timer.
EDGEUI=storageforge_edge_ui
edgeui_load() { # file [check]
  local c=(-f -); [[ ${2:-} == check ]] && c=(-c -f -)
  { echo "table inet $EDGEUI {}"; echo "delete table inet $EDGEUI"; cat "$1"; } | nft "${c[@]}"
}
edgeui_set() { # file
  [[ -r $1 ]] || { echo "no such file: $1" >&2; return 1; }
  if grep -qvE "^[[:space:]]*(table|add element) inet $EDGEUI[[:space:]]" \
      < <(grep -E '^[[:space:]]*(table|add|insert|create|flush|delete|destroy|replace|reset)[[:space:]]' "$1"); then
    echo "the guard of the page touches more than its own table: nothing changed" >&2; return 1
  fi
  mkdir -p "$DIR"
  edgeui_load "$1" check || { echo "nft refused the guard of the page: nothing changed" >&2; return 1; }
  cp -f "$1" "$DIR/edgeui.nft.new" && mv -f "$DIR/edgeui.nft.new" "$DIR/edgeui.nft"
  edgeui_load "$DIR/edgeui.nft"
}
edgeui_del() { rm -f "$DIR/edgeui.nft"; nft delete table inet "$EDGEUI" 2>/dev/null || true; }
edgeui_same() { [[ -r $DIR/edgeui.nft ]] && cmp -s "$1" "$DIR/edgeui.nft" && nft list table inet "$EDGEUI" >/dev/null 2>&1; }
edgeui_has() { [[ -r $DIR/edgeui.nft ]] || nft list table inet "$EDGEUI" >/dev/null 2>&1; }

# ── operator devices on an access hub (sfnetdevices.py) ─────────────
# What they may reach through the hub is the sfnet table's forward chain. When that table goes back to one from before them, or goes,
# guard-set shuts the operator slice out on the interface, in and through, until a table that knows them is loaded: that load runs
# guard-del. Boot loads the guard again. opfwd-on and opfwd-off turn forwarding on and back with the table, in a drop-in of their own.
GUARD=storageforge_sfnet_guard
OPFWD=${SF_SYSCTL_DIR:-/etc/sysctl.d}/90-storageforge-operators.conf
guard_set() { # iface slice
  [[ ${1:-} =~ ^[A-Za-z0-9_.@-]{1,15}$ && ${2:-} =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || { echo "usage: guard-set IFACE CIDR" >&2; return 2; }
  mkdir -p "$DIR"
  { echo "table inet $GUARD {"
    echo "  chain input {"
    echo "    type filter hook input priority -150; policy accept;"
    echo "    iifname \"$1\" ip saddr $2 counter drop comment \"sfnet-guard\""
    echo "  }"
    echo "  chain forward {"
    echo "    type filter hook forward priority -150; policy accept;"
    echo "    iifname \"$1\" ip saddr $2 counter drop comment \"sfnet-guard\""
    echo "    oifname \"$1\" ip daddr $2 counter drop comment \"sfnet-guard\""
    echo "  }"
    echo "}"; } >"$DIR/guard.nft.new"
  tbl_load "$GUARD" "$DIR/guard.nft.new" check || { rm -f "$DIR/guard.nft.new"; return 1; }
  mv -f "$DIR/guard.nft.new" "$DIR/guard.nft"
  tbl_load "$GUARD" "$DIR/guard.nft"
}
guard_del() { rm -f "$DIR/guard.nft"; nft delete table inet "$GUARD" 2>/dev/null || true; }
guard_has() { [[ -r $DIR/guard.nft ]] || nft list table inet "$GUARD" >/dev/null 2>&1; }
# A management gateway (mgmtgw.py) forwards into its subnets only through the sfnet table's forward chain. When that table goes back to
# one from before the gateway, or goes, gwguard-set shuts the subnets off from the interface, both ways, until a table that knows them
# is loaded: that load runs gwguard-del. Boot loads it again.
GWGUARD=storageforge_sfnet_gwguard
gwguard_set() { # iface cidr[,cidr...]
  [[ ${1:-} =~ ^[A-Za-z0-9_.@-]{1,15}$ && ${2:-} =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}(,[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}){0,63}$ ]] || { echo "usage: gwguard-set IFACE CIDR[,CIDR...]" >&2; return 2; }
  mkdir -p "$DIR"
  { echo "table inet $GWGUARD {"
    echo "  chain forward {"
    echo "    type filter hook forward priority -150; policy accept;"
    echo "    iifname \"$1\" ip daddr { ${2//,/, } } counter drop comment \"sfnet-gwguard\""
    echo "    oifname \"$1\" ip saddr { ${2//,/, } } counter drop comment \"sfnet-gwguard\""
    echo "  }"
    echo "}"; } >"$DIR/gwguard.nft.new"
  tbl_load "$GWGUARD" "$DIR/gwguard.nft.new" check || { rm -f "$DIR/gwguard.nft.new"; return 1; }
  mv -f "$DIR/gwguard.nft.new" "$DIR/gwguard.nft"
  tbl_load "$GWGUARD" "$DIR/gwguard.nft"
}
gwguard_del() { rm -f "$DIR/gwguard.nft"; nft delete table inet "$GWGUARD" 2>/dev/null || true; }
gwguard_has() { [[ -r $DIR/gwguard.nft ]] || nft list table inet "$GWGUARD" >/dev/null 2>&1; }
# Forwarding is turned on per interface (net.ipv4.conf.<if>.forwarding: what arrives on it may be forwarded), on the interfaces the
# controller names alone: the storage network interface, and on a management gateway its LAN legs. The drop-in keeps each key's value
# from before (# before KEY: V) and the interfaces (# ifs: a,b); systemd-sysctl applies it at boot and, through udev, to an interface
# made later, as wg-quick makes sf0. What arrives on an interface this turned on and would leave through one it did not name is dropped
# by table inet storageforge_opfwd, so the host forwards between those interfaces and nowhere else for it; a connection the host itself
# DNATs (a port Docker publishes) passes, as that is a port its owner published on purpose. An interface that forwarded already before
# gets no such rule: its forwarding was the host's own. A drop-in from before version 7
# turned on net.ipv4.ip_forward, the whole host (# before: V): opfwd-on with no interface writes that one still, only as the way back to it.
OPTBL=storageforge_opfwd
RE_IFS="^[A-Za-z0-9_.@-]{1,15}(,[A-Za-z0-9_.@-]{1,15}){0,15}$"
opfwd_key() { local i=${1//./\/}; printf "net.ipv4.conf.%s.forwarding" "$i"; }    # a dot in a name is a slash to sysctl
opfwd_ifs() { # the interfaces the drop-in forwards on, comma-separated; all: the whole host (a drop-in from before version 7)
  [[ -s $OPFWD ]] || return 0
  if grep -qs "^net.ipv4.ip_forward = 1$" "$OPFWD"; then echo all; return 0; fi
  sed -n "s/^# ifs: //p" "$OPFWD" | head -n 1
}
opfwd_befores() { # into the array B: each key the drop-in keeps a value from before for
  local line; B=()
  [[ -s $OPFWD ]] || return 0
  while IFS= read -r line; do
    if [[ $line =~ ^#\ before\ (net\.ipv4\.[A-Za-z0-9_./@-]+):\ ([01])$ ]]; then B[${BASH_REMATCH[1]}]=${BASH_REMATCH[2]}
    elif [[ $line =~ ^#\ before:\ ([01])$ ]]; then B[net.ipv4.ip_forward]=${BASH_REMATCH[1]}; fi
  done <"$OPFWD"
}
opfwd_restore() { # key value: the key back to its value from before, unless another drop-in of ours forwards the whole host, or (for an
  # interface) the whole host forwards now, which something else turned on since: that is left as it is
  local f; [[ $2 == [01] ]] || return 0
  for f in "${OPFWD%/*}"/90-storageforge-*.conf; do
    [[ -e $f && $f != "$OPFWD" ]] || continue
    grep -qs "ip_forward = 1$" "$f" && return 0
  done
  if [[ $1 != net.ipv4.ip_forward && $(sysctl -n net.ipv4.ip_forward 2>/dev/null) == 1 ]]; then return 0; fi
  sysctl -q -w "$1=$2" >/dev/null 2>&1 || true
}
opfwd_on() { # [iface[,iface...]]: forwarding on those interfaces alone; with none, the whole host (the way back to a drop-in from before 7)
  local want=${1:-} i k v; local -a ifs=() keys=() mine=(); local -A B=()
  if [[ -n $want && ! $want =~ $RE_IFS ]]; then echo "usage: opfwd-on [IFACE[,IFACE...]]" >&2; return 2; fi
  opfwd_befores
  if [[ -n $want ]]; then IFS=, read -ra ifs <<<"$want"; for i in "${ifs[@]}"; do keys+=("$(opfwd_key "$i")"); done
  else keys=(net.ipv4.ip_forward); fi
  for k in "${keys[@]}"; do sysctl -n "$k" >/dev/null 2>&1 || { echo "no such interface here: $k" >&2; return 1; }; done
  # what it no longer forwards on goes back first, the whole host before an interface: writing ip_forward sets every interface
  if [[ -n ${B[net.ipv4.ip_forward]+x} && $want ]]; then opfwd_restore net.ipv4.ip_forward "${B[net.ipv4.ip_forward]}"; unset "B[net.ipv4.ip_forward]"; fi
  for k in "${!B[@]}"; do
    [[ " ${keys[*]} " == *" $k "* ]] || { opfwd_restore "$k" "${B[$k]}"; unset "B[$k]"; }
  done
  for k in "${keys[@]}"; do
    if [[ -z ${B[$k]+x} ]]; then
      v=$(sysctl -n "$k" 2>/dev/null) || v=
      [[ $v == [01] ]] || { echo "no such interface here: $k" >&2; return 1; }
      B[$k]=$v
    fi
  done
  mkdir -p "${OPFWD%/*}"
  { printf "# storageforge-fwrules opfwd-on: forwarding for the storage network, on these interfaces alone\n"
    [[ -n $want ]] && printf "# ifs: %s\n" "$want"
    for k in "${keys[@]}"; do
      if [[ $k == net.ipv4.ip_forward ]]; then printf "# before: %s\n" "${B[$k]}"; else printf "# before %s: %s\n" "$k" "${B[$k]}"; fi
      printf "%s = 1\n" "$k"
    done; } >"$OPFWD.new" && mv -f "$OPFWD.new" "$OPFWD" || return 1
  for k in "${keys[@]}"; do sysctl -q -w "$k=1" >/dev/null || return 1; done
  # what arrives on an interface this turned on leaves through the named ones alone
  if [[ -n $want ]]; then
    for i in "${ifs[@]}"; do [[ ${B[$(opfwd_key "$i")]} == 0 ]] && mine+=("\"$i\""); done
  fi
  if ((${#mine[@]})); then
    mkdir -p "$DIR"
    { echo "table inet $OPTBL {"
      echo "  chain forward {"
      echo "    type filter hook forward priority -150; policy accept;"
      echo "    iifname { $(IFS=,; echo "${mine[*]}") } oifname != { $(printf "\"%s\"," "${ifs[@]}" | sed "s/,$//") } ct status dnat accept comment \"sfnet-opfwd-dnat\""
      echo "    iifname { $(IFS=,; echo "${mine[*]}") } oifname != { $(printf "\"%s\"," "${ifs[@]}" | sed "s/,$//") } counter drop comment \"sfnet-opfwd\""
      echo "  }"
      echo "}"; } >"$DIR/opfwd.nft.new"
    tbl_load "$OPTBL" "$DIR/opfwd.nft.new" check || { rm -f "$DIR/opfwd.nft.new"; return 1; }
    mv -f "$DIR/opfwd.nft.new" "$DIR/opfwd.nft"
    tbl_load "$OPTBL" "$DIR/opfwd.nft" || return 1
  else
    rm -f "$DIR/opfwd.nft"; nft delete table inet "$OPTBL" 2>/dev/null || true
  fi
}
opfwd_off() { # each key back to its value from before, unless another drop-in of ours (a hub of the hub topology) still forwards
  local k; local -A B=()
  opfwd_befores
  rm -f "$OPFWD" "$DIR/opfwd.nft"
  nft delete table inet "$OPTBL" 2>/dev/null || true
  if [[ -n ${B[net.ipv4.ip_forward]+x} ]]; then opfwd_restore net.ipv4.ip_forward "${B[net.ipv4.ip_forward]}"; unset "B[net.ipv4.ip_forward]"; fi
  for k in "${!B[@]}"; do opfwd_restore "$k" "${B[$k]}"; done
  return 0
}

# ── relays of the StorageForge network (steps_sfnetpath.py): the meters in front of a relay member's ports ──
# One table, written whole by the controller from the relay's allocations, replaced in one go like the sfnet table; relay-back puts
# back the one before (or none), and boot loads it again. The ports themselves are opened by `ensure`, each journalled apart.
RELAY=storageforge_relay
relay_del() { # stamp: take the table away, keeping it (or that there was none) for relay-back
  mkdir -p "$DIR"
  if [[ -r $DIR/relay.nft ]]; then mv -f "$DIR/relay.nft" "$DIR/relay.nft.before-$1"; else : >"$DIR/relay.nft.before-$1"; fi
  nft delete table inet "$RELAY" 2>/dev/null || true
}

# ── management lockdown: admin ports only over the StorageForge network (spec: steps_lockdown.py) ──
# The same three verbs as sfnet, always under the sf-lock-rollback unit, so a lockdown and an sfnet change share a window apart.
# lock-off is for a console: it takes the table away, keeps it aside, logs it and leaves lockdown.local-off, which `state` reports.
lock_off() {
  local t; t=$(date +%s)
  [[ -r $DIR/lockdown.nft ]] && mv -f "$DIR/lockdown.nft" "$DIR/lockdown.nft.off-$t"
  nft delete table inet "$LOCK" 2>/dev/null || true
  unit_stop sf-lock-rollback; rm -f "$(journal_of sf-lock-rollback)" "$DIR/pending.sf-lock-rollback"
  printf '%s\n' "$t" >"$DIR/lockdown.local-off"
  logger -t storageforge-fwrules "lockdown taken off at the console: the admin ports answer on every interface again" 2>/dev/null || true
  echo 'LOCKDOWN off'
}
lock_del() { # stamp: take the table away under the timer, keeping it (or that there was none) for lock-back
  mkdir -p "$DIR"
  if [[ -r $DIR/lockdown.nft ]]; then mv -f "$DIR/lockdown.nft" "$DIR/lockdown.nft.before-$1"; else : >"$DIR/lockdown.nft.before-$1"; fi
  nft delete table inet "$LOCK" 2>/dev/null || true
}

# ── the rollback timers ─────────────────────────────────────────────
# One unit per concern, each with its own journal, so a lockdown and a change of the sfnet rules in one window undo apart:
#   sf-fw-rollback    $DIR/journal       every fw-rule, sfnet and network step
#   sf-lock-rollback  $DIR/lock.journal  the lockdown table
# arm writes $DIR/pending.<unit> (the deadline), confirm takes it away. A transient timer dies with a reboot, so boot undoes every
# journal still pending before it loads anything; a journal with a line that is not this program's own (a network step's) waits for
# boot-late, which the second unit runs once the network managers are up. A line that fails is kept in <journal>.failed and logged,
# and `state` reports it. The copies a network step's line puts back are under $UNDO, which a reboot keeps.
UNDO=${SF_FW_UNDO:-/var/lib/storageforge/undo}
UNITS=(sf-fw-rollback sf-lock-rollback)
is_unit() { [[ $1 == sf-fw-rollback || $1 == sf-lock-rollback ]]; }
journal_of() { if [[ $1 == sf-lock-rollback ]]; then echo "$DIR/lock.journal"; else echo "$DIR/journal"; fi; }
unit_of() { # [unit]: the one named, or sf-fw-rollback when none is
  local u=${1:-sf-fw-rollback}
  is_unit "$u" || { echo "no such rollback unit: $u (${UNITS[*]})" >&2; return 1; }
  echo "$u"
}
unit_stop() { systemctl stop "$1.timer" 2>/dev/null; systemctl reset-failed "$1.service" "$1.timer" 2>/dev/null; return 0; }
timer_on() { grep -q "$1.timer" < <(systemctl list-timers --all --no-legend 2>/dev/null); }
arm() { # minutes [unit]: undoes what is in the unit's journal, unless `confirm` stops it first
  local mins=$1 u now at; u=$(unit_of "${2:-}") || return 2
  [[ $mins =~ ^[1-9][0-9]*$ ]] || { echo "a rollback timer is a number of minutes" >&2; return 2; }
  mkdir -p "$DIR"; now=$(date +%s)
  # a timer a failed run left behind still counts, and keeps its deadline: the plan confirms it once this run succeeds
  if timer_on "$u"; then
    at=$(head -n 1 "$DIR/pending.$u" 2>/dev/null)
    [[ $at =~ ^[0-9]+$ ]] && ((at > now)) || printf '%s\n' "$((now + mins * 60))" >"$DIR/pending.$u"
    echo "FW-ROLLBACK armed $mins"; return 0
  fi
  # the marker first, and new: should the timer not start, boot still undoes it; one an earlier failed arm left has no timer behind it
  printf '%s\n' "$((now + mins * 60))" >"$DIR/pending.$u"
  systemd-run --quiet --unit="$u" --on-active="${mins}min" --timer-property=AccuracySec=5s "$0" revert "$u" >/dev/null
  echo "FW-ROLLBACK armed $mins"
}
note() { # [unit] line: a line of shell that undoes one change
  local u=sf-fw-rollback
  if (($# > 1)) && is_unit "$1"; then u=$1; shift; fi
  mkdir -p "$DIR"; printf '%s\n' "$*" >>"$(journal_of "$u")"
}
confirm() { # [unit]: with no marker and no timer there is nothing left to confirm (a reboot or the timer undid it), and it says so
  local u live=0; u=$(unit_of "${1:-}") || return 2
  { [[ -e $DIR/pending.$u ]] || timer_on "$u"; } && live=1
  unit_stop "$u"; rm -f "$(journal_of "$u")" "$DIR/pending.$u"
  if ((!live)); then echo 'FW-ROLLBACK nothing-pending'; return 1; fi
  [[ $u == sf-fw-rollback ]] && rm -f "$UNDO"/sf-undo-*
  echo 'FW-ROLLBACK confirmed'
}
undo_line() { # one line of a journal, as written: it fails when any command in it fails, not only the last
  bash -c "trap 'e=1' ERR
$1
exit \${e:-0}"
}
revert() { # [unit]: the journal, last line first; a line that fails is kept in <journal>.failed
  local u j line lines=() bad=(); u=$(unit_of "${1:-}") || return 2
  j=$(journal_of "$u")
  unit_stop "$u"
  if [[ -r $j ]]; then
    mapfile -t lines < <(tac "$j")
    for line in "${lines[@]}"; do
      [[ -n $line ]] || continue
      undo_line "$line" || { echo "could not undo: $line" >&2; bad+=("$line"); }
    done
    rm -f "$j"
  fi
  rm -f "$DIR/pending.$u"
  if ((${#bad[@]})); then
    printf '%s\n' "${bad[@]}" >>"$j.failed"
    logger -t storageforge-fwrules "$u: ${#bad[@]} line(s) could not be undone, kept in $j.failed" 2>/dev/null || true
    echo "FW-ROLLBACK incomplete ${#bad[@]}"; return 1
  fi
  echo 'FW-ROLLBACK reverted'
}
fw_only() { # journal: every line is a call of this program, which works before the network is up
  local line; [[ -r $1 ]] || return 0
  while IFS= read -r line; do [[ -z $line || $line == "$0 "* ]] || return 1; done <"$1"
}
undo_pending() { # early|late: at boot, what a reboot left armed; early leaves a journal with a network step's lines to late
  local u; for u in "${UNITS[@]}"; do
    [[ -e $DIR/pending.$u ]] || continue
    if [[ $1 == early ]] && ! fw_only "$(journal_of "$u")"; then
      logger -t storageforge-fwrules "$u was not confirmed before the reboot: undone once the network is up" 2>/dev/null || true; continue
    fi
    if revert "$u"; then logger -t storageforge-fwrules "$u was not confirmed before the reboot: undone" 2>/dev/null || true
    else logger -t storageforge-fwrules "$u was not confirmed before the reboot: not all of it could be undone" 2>/dev/null || true; fi
  done
}
confirm_check() { # [unit]: what the controller reads before it confirms: the version, the unit, the table it guards and its counters
  local u t; u=$(unit_of "${1:-}") || return 2
  echo "FWRULES-VERSION $FWRULES_VERSION"
  if [[ -r $DIR/pending.$u ]]; then echo "UNIT $u pending $(head -n 1 "$DIR/pending.$u")"; else echo "UNIT $u idle"; fi
  if [[ $u == sf-lock-rollback ]]; then t=$LOCK; else t=$SFNET; fi
  if nft list table inet "$t" >/dev/null 2>&1; then echo "TABLE $t loaded"; nft list table inet "$t"; else echo "TABLE $t absent"; fi
}
pending() { # what boot would undo: one line per unit armed and not confirmed, with its deadline
  local u; for u in "${UNITS[@]}"; do [[ -r $DIR/pending.$u ]] && echo "$u $(head -n 1 "$DIR/pending.$u")"; done; return 0
}
state() { # what the reading reports, a line each: p unit deadline, f unit lines-not-undone, o when the lockdown was taken off at a console
  local u f; for u in "${UNITS[@]}"; do
    [[ -r $DIR/pending.$u ]] && printf 'p\t%s\t%s\n' "$u" "$(head -n 1 "$DIR/pending.$u")"
    f=$(journal_of "$u").failed; [[ -s $f ]] && printf 'f\t%s\t%s\n' "$u" "$(grep -c '' "$f")"
  done
  [[ -r $DIR/lockdown.local-off ]] && printf 'o\t%s\n' "$(head -n 1 "$DIR/lockdown.local-off")"
  return 0
}

cmd=${1:-}; [[ $# -gt 0 ]] && shift
case $cmd in
  version) echo "$FWRULES_VERSION" ;;
  backend) backend ;;
  has) has "$@" ;;
  ensure) ensure "$@" && keep "$@" ;;
  remove) remove "$@"; forget "$1" ;;
  boot) # after a reboot: first undo what nobody confirmed, then load again what nftables and iptables forget
    undo_pending early
    for f in "$DIR"/rules/*; do [[ -e $f ]] || continue; read -r -a a <"$f"; ensure "${a[@]}"; done
    load_fences
    # NAT rules, address lists and drops by address list (steps_network.py) come back from their own files too
    if [[ -x /usr/local/sbin/storageforge-netrules ]]; then /usr/local/sbin/storageforge-netrules load; fi
    # and the default deny of the StorageForge network, which the interface comes up into
    if [[ -r $DIR/sfnet.nft ]]; then sfnet_load "$DIR/sfnet.nft"; fi
    if [[ -r $DIR/guard.nft ]]; then tbl_load "$GUARD" "$DIR/guard.nft"; fi
    if [[ -r $DIR/gwguard.nft ]]; then tbl_load "$GWGUARD" "$DIR/gwguard.nft"; fi
    # forwarding as the drop-in says, again after any later sysctl file, and what keeps it to its interfaces
    if [[ -s $OPFWD ]]; then sysctl -q -p "$OPFWD" >/dev/null 2>&1 || true; fi
    if [[ -r $DIR/opfwd.nft ]]; then tbl_load "$OPTBL" "$DIR/opfwd.nft"; fi
    # and the forwards to an edge exit, and the guard of the page of the edge controller
    if [[ -r $DIR/edgednat.nft ]]; then edgednat_load "$DIR/edgednat.nft"; fi
    if [[ -r $DIR/edgeui.nft ]]; then edgeui_load "$DIR/edgeui.nft"; fi
    if [[ -r $DIR/lockdown.nft ]]; then tbl_load "$LOCK" "$DIR/lockdown.nft"; fi
    if [[ -r $DIR/relay.nft ]]; then tbl_load "$RELAY" "$DIR/relay.nft"; fi ;;
  boot-late) undo_pending late ;;   # once the network managers are up: what a network step's lines need
  fence-has) [[ -r $DIR/fences/$1 ]] && [[ $(cat "$DIR/fences/$1") == "$1 $2 $3 $4" ]] && nft list table inet "$SHARES" >/dev/null 2>&1 ;;
  fence-set) mkdir -p "$DIR/fences"; printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >"$DIR/fences/$1"; write_fences ;;
  fence-del) rm -f "$DIR/fences/$1"; drop_fences_if_empty || write_fences ;;
  sfnet-has) sfnet_has ;;
  sfnet-same) sfnet_same "$@" ;;
  sfnet-check) sfnet_load "$1" check ;;
  sfnet-set) sfnet_set "$@" ;;
  sfnet-back) sfnet_back "$@" ;;
  sfnet-del) sfnet_del "$@" ;;
  edgednat-has) edgednat_has ;;
  edgednat-same) edgednat_same "$@" ;;
  edgednat-check) edgednat_load "$1" check ;;
  edgednat-set) edgednat_set "$@" ;;
  edgednat-back) edgednat_back "$@" ;;
  edgednat-del) edgednat_del "$@" ;;
  edgeui-has) edgeui_has ;;
  edgeui-same) edgeui_same "$@" ;;
  edgeui-check) edgeui_load "$1" check ;;
  edgeui-set) edgeui_set "$@" ;;
  edgeui-del) edgeui_del ;;
  guard-set) guard_set "$@" ;;
  guard-del) guard_del ;;
  guard-has) guard_has ;;
  gwguard-set) gwguard_set "$@" ;;
  gwguard-del) gwguard_del ;;
  gwguard-has) gwguard_has ;;
  opfwd-has) [[ -s $OPFWD ]] ;;
  opfwd-ifs) opfwd_ifs ;;
  opfwd-on) opfwd_on "$@" ;;
  opfwd-off) opfwd_off ;;
  lock-check) tbl_load "$LOCK" "$1" check ;;
  lock-set) tbl_set "$LOCK" lockdown.nft "$@" ;;
  lock-back) tbl_back "$LOCK" lockdown.nft "$@" ;;
  lock-off) lock_off ;;
  lock-has) [[ -r $DIR/lockdown.nft ]] || nft list table inet "$LOCK" >/dev/null 2>&1 ;;
  lock-same) [[ -r $DIR/lockdown.nft ]] && cmp -s "$1" "$DIR/lockdown.nft" && nft list table inet "$LOCK" >/dev/null 2>&1 ;;
  lock-del) lock_del "$@" ;;
  relay-has) [[ -r $DIR/relay.nft ]] || nft list table inet "$RELAY" >/dev/null 2>&1 ;;
  relay-same) [[ -r $DIR/relay.nft ]] && cmp -s "$1" "$DIR/relay.nft" && nft list table inet "$RELAY" >/dev/null 2>&1 ;;
  relay-check) tbl_load "$RELAY" "$1" check ;;
  relay-set) tbl_set "$RELAY" relay.nft "$@" ;;
  relay-back) tbl_back "$RELAY" relay.nft "$@" ;;
  relay-del) relay_del "$@" ;;
  arm) arm "$@" ;;
  note) note "$@" ;;
  confirm) confirm "$@" ;;
  revert) revert "$@" ;;
  confirm-check) confirm_check "$@" ;;
  pending) pending ;;
  state) state ;;
  *) echo "usage: storageforge-fwrules version|backend|has|ensure|remove|boot|boot-late|fence-has|fence-set|fence-del|sfnet-has|sfnet-same|sfnet-check|sfnet-set|sfnet-back|sfnet-del|guard-set|guard-del|guard-has|gwguard-set|gwguard-del|gwguard-has|opfwd-has|opfwd-ifs|opfwd-on|opfwd-off|edgednat-has|edgednat-same|edgednat-check|edgednat-set|edgednat-back|edgednat-del|edgeui-has|edgeui-same|edgeui-check|edgeui-set|edgeui-del|lock-check|lock-set|lock-back|lock-off|lock-has|lock-same|lock-del|relay-has|relay-same|relay-check|relay-set|relay-back|relay-del|arm|note|confirm|revert|confirm-check|pending|state" >&2; exit 2 ;;
esac
"""

FWRULES_UNIT = """[Unit]
Description=StorageForge firewall rules asked for by change plans
After=network-pre.target nftables.service iptables.service ufw.service firewalld.service docker.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/storageforge-fwrules boot

[Install]
WantedBy=multi-user.target
"""

# A network step's undo lines need NetworkManager, networkd or ifupdown running: boot leaves a journal with them to this one.
FWRULES_LATE_UNIT = """[Unit]
Description=StorageForge network changes not confirmed before a reboot, undone once the network is up
After=storageforge-fwrules.service network-online.target NetworkManager.service systemd-networkd.service networking.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/storageforge-fwrules boot-late

[Install]
WantedBy=multi-user.target
"""

CONFIRM_SCRIPT = '#!/usr/bin/env bash\n# Written by StorageForge. Reaching the host to run this is the proof the change did not cut it off.\nset -u\n/usr/local/sbin/storageforge-fwrules confirm\n'

# What the PostUp line of an interface StorageForge made calls (wg_psk_hook). The loop lives in a program of its own because
# wg-quick cuts every line of its configuration at the first '#', and wg-quick save writes the cut line back. No line of it is a
# lone '}', so changes.bash_fn can carry the function that writes it into a playbook whole.
WG_PSK_PROGRAM = r"""#!/usr/bin/env bash
# Written by StorageForge (the wg-peer and wg-interface steps of a change plan). wg-quick runs it as a PostUp hook:
#   storageforge-wg-psk IFACE [DIR]
# It hands wg the preshared key kept for each peer that is on IFACE, from DIR/IFACE.psk/ (DIR is /etc/wireguard unless named),
# one file per peer, named by its public key with / as _ and + as -. It adds no peer. A key it cannot set is said on stderr and
# leaves the interface up without it, rather than making wg-quick take the interface down.
set -u
iface=${1:-} dir=${2:-/etc/wireguard}
[[ $iface =~ ^[A-Za-z0-9_=+.-]{1,15}$ ]] || { echo "storageforge-wg-psk: usage: storageforge-wg-psk IFACE [DIR]" >&2; exit 0; }
[[ -d $dir/$iface.psk ]] || exit 0
peers=$(wg show "$iface" peers) || { echo "storageforge-wg-psk: wg cannot read $iface" >&2; exit 0; }
for f in "$dir/$iface.psk"/*; do
  [[ -f $f && ! -L $f ]] || continue
  k=${f##*/}; k=${k//_//}; k=${k//-/+}
  grep -qxF -- "$k" <<<"$peers" || continue
  wg set "$iface" peer "$k" preshared-key "$f" || echo "storageforge-wg-psk: could not set the preshared key of peer $k on $iface" >&2
done
exit 0
"""

BASH = PKG_ADD + r"""
# ── firewall, network, hardening and workload steps ─────────────────
fw_tool() { # the program that writes rules. A report uses a throwaway copy, so it changes nothing here
  [[ -n ${FW:-} ]] && return 0
  local to
  if ((APPLY)); then to=/usr/local/sbin/storageforge-fwrules; else to=$(mktemp); fi
  cat >"$to.new" <<'SF_FWRULES'
@FWRULES@SF_FWRULES
  chmod 0755 "$to.new"; mv -f "$to.new" "$to"
  FW=$to
  if ((APPLY)) && [[ -d /run/systemd/system ]]; then
    cat >/etc/systemd/system/storageforge-fwrules.service <<'SF_FWUNIT'
@FWUNIT@SF_FWUNIT
    cat >/etc/systemd/system/storageforge-fwrules-late.service <<'SF_FWLATE'
@FWLATE@SF_FWLATE
    reload_systemd >/dev/null 2>&1 || true
    systemctl enable -q storageforge-fwrules.service storageforge-fwrules-late.service 2>/dev/null || true
  fi
}
fw_id() { printf '%s' "$*" | sha256sum | cut -c1-12; }
fw_need_nft() { # a host with no firewall tool at all gets nftables, as a share fence and a deny both need one
  command -v nft >/dev/null && return 0
  if ((!APPLY)); then missing "nftables is not installed: --apply installs it"; return 1; fi
  doing "install nftables"
  local m; for m in apt-get dnf yum zypper pacman; do command -v "$m" >/dev/null && break; done
  pkg_add "$m" nftables >/dev/null 2>&1
  command -v nft >/dev/null || { conflict "nftables did not install"; return 1; }
}
# arm MINUTES UNDO [UNIT]: journal how to undo this, and start the timer. The plan's next signed run stops the timer.
# UNIT is sf-fw-rollback unless named (sf-lock-rollback: the lockdown's own, undone apart).
fw_arm() { [[ -n $1 ]] || return 0; "$FW" note ${3:+"$3"} "$2"; "$FW" arm "$1" ${3:+"$3"}; }
# note MINUTES UNDO [UNIT]: one more line of the way back, after fw_arm in the same step
fw_note() { [[ -n $1 ]] || return 0; "$FW" note ${3:+"$3"} "$2"; }

t_fw_rule() { local action=$1 proto=$2 port=$3 src=${4:--} iface=${5:--} hook=${6:-input} state=${7:-present} roll=${8:-} id
  fw_tool
  id=$(fw_id "$action" "$proto" "$port" "$src" "$iface" "$hook")
  [[ $("$FW" backend) != none ]] || fw_need_nft || return 0
  info "this host runs $("$FW" backend)"
  if [[ $state == absent ]]; then
    if ! "$FW" has "$id" "$action" "$proto" "$port" "$src" "$iface" "$hook"; then ok "the rule is not there"; return 0; fi
    act "remove the rule" || return 0
    fw_arm "$roll" "$FW ensure $id $action $proto $port $src $iface $hook"
    if "$FW" remove "$id" "$action" "$proto" "$port" "$src" "$iface" "$hook"; then ok "removed"; else conflict "could not remove the rule"; fi
    return 0
  fi
  if "$FW" has "$id" "$action" "$proto" "$port" "$src" "$iface" "$hook"; then ok "the rule is there"; return 0; fi
  act "$action $proto/$port from $([[ $src == - ]] && echo anywhere || echo "$src")" || return 0
  fw_arm "$roll" "$FW remove $id $action $proto $port $src $iface $hook"
  if "$FW" ensure "$id" "$action" "$proto" "$port" "$src" "$iface" "$hook"; then ok "the rule is in place"; else conflict "the firewall refused the rule"; fi
}

t_fw_fence() { local name=$1 service=$2 ports=$3 clients=$4 iface=${5:--} state=${6:-present} roll=${7:-}
  fw_tool
  fw_need_nft || return 0
  case $service in smb) ports=445,139 ;; nfs) ports=2049,111,20048 ;; iscsi) ports=3260 ;; esac
  if [[ $state == absent ]]; then
    [[ -r /etc/storageforge/firewall/fences/$name ]] || { ok "no fence named $name"; return 0; }
    act "take down fence $name" || return 0
    if "$FW" fence-del "$name"; then ok "fence $name is down"; else conflict "could not take down fence $name"; fi
    return 0
  fi
  if "$FW" fence-has "$name" "$ports" "$clients" "$iface"; then ok "ports $ports already take only $clients"; return 0; fi
  act "only $clients may reach ports $ports$([[ $iface == - ]] || echo " and only on $iface")" || return 0
  fw_arm "$roll" "$FW fence-del $name"
  if "$FW" fence-set "$name" "$ports" "$clients" "$iface"; then ok "fence $name is up"; else conflict "nft refused the fence"; fi
}

net_manager() {
  if command -v nmcli >/dev/null && [[ $(nmcli -t -f RUNNING general 2>/dev/null) == running ]]; then echo nm
  elif systemctl is-active -q systemd-networkd 2>/dev/null; then echo networkd
  else echo none; fi
}
# Would touching this interface take the path StorageForge came in on? Its own session says where from.
net_is_ssh_path() { [[ -n ${SSH_CONNECTION:-} ]] || return 1; [[ $(ip -o route get "${SSH_CONNECTION%% *}" 2>/dev/null) == *" dev $1 "* ]]; }
net_guard() { # interface rollback
  [[ -n $1 && -n $2 ]] && return 0
  if [[ -n $1 ]] && net_is_ssh_path "$1"; then conflict "this session comes in through $1: stage a rollback timer, or this could cut the host off for good"; return 1; fi
}

t_net_bridge() { local name=$1 ports=$2 address=$3 roll=$4 mgr first=${2%%,*}
  mgr=$(net_manager)
  if ip link show "$name" >/dev/null 2>&1; then ok "$name exists"; return 0; fi
  net_guard "$first" "$roll" || return 0
  if [[ $mgr == none ]]; then conflict "no NetworkManager or systemd-networkd running: a bridge would not survive a reboot. Set it up by hand"; return 0; fi
  act "create bridge $name with $mgr$([[ -n $ports ]] && echo " over ${ports//,/ }")$([[ -n $address ]] && echo " at $address")" || return 0
  fw_tool
  if [[ $mgr == nm ]]; then
    local undo="nmcli connection delete sf-$name" u
    for u in ${ports//,/ }; do undo+="; nmcli connection delete sf-$name-$u; nmcli device connect $u"; done
    fw_arm "$roll" "$undo"
    try nmcli connection add type bridge ifname "$name" con-name "sf-$name" ipv4.method "$([[ -n $address ]] && echo manual || echo disabled)" ${address:+ipv4.addresses "$address"} ipv6.method disabled || return 0
    local p; for p in ${ports//,/ }; do try nmcli connection add type bridge-slave ifname "$p" master "$name" con-name "sf-$name-$p" || return 0; done
    try nmcli connection up "sf-$name" || return 0
    # a port has to be brought up too, or nothing moves until the next reboot, when it would all happen at once with nobody watching
    for p in ${ports//,/ }; do try nmcli connection up "sf-$name-$p" || return 0; done
  else
    fw_arm "$roll" "rm -f /etc/systemd/network/10-sf-$name.netdev /etc/systemd/network/10-sf-$name.network /etc/systemd/network/10-sf-$name-*.network /etc/systemd/network/05-sf-$name-*.network; networkctl reload; ip link del $name; for q in ${ports//,/ }; do networkctl reconfigure \$q; done"
    printf '[NetDev]\nName=%s\nKind=bridge\n' "$name" >"/etc/systemd/network/10-sf-$name.netdev"
    { printf '[Match]\nName=%s\n[Network]\nDHCP=no\nLinkLocalAddressing=no\n' "$name"; [[ -n $address ]] && printf 'Address=%s\n' "$address"; } >"/etc/systemd/network/10-sf-$name.network"
    # 05-: networkd takes the first file in name order that matches a port, and the one netplan writes is 10-netplan-<port>.network
    local q; for q in ${ports//,/ }; do printf '[Match]\nName=%s\n[Network]\nBridge=%s\n' "$q" "$name" >"/etc/systemd/network/05-sf-$name-$q.network"; done
    durable /etc/systemd/network; networkctl reload || true
    for q in ${ports//,/ }; do networkctl reconfigure "$q" 2>/dev/null || true; done
  fi
  ok "bridge $name"
}

t_net_vlan() { local parent=$1 vid=$2 address=$3 roll=$4 name="$1.$2" mgr
  mgr=$(net_manager)
  if ip link show "$name" >/dev/null 2>&1; then ok "$name exists"; return 0; fi
  ip link show "$parent" >/dev/null 2>&1 || { later "$parent is not on this host"; return 0; }
  if [[ $mgr == none ]]; then conflict "no NetworkManager or systemd-networkd running: a VLAN would not survive a reboot. Set it up by hand"; return 0; fi
  act "create VLAN $vid on $parent with $mgr$([[ -n $address ]] && echo " at $address")" || return 0
  fw_tool
  if [[ $mgr == nm ]]; then
    fw_arm "$roll" "nmcli connection delete sf-$name"
    try nmcli connection add type vlan ifname "$name" dev "$parent" id "$vid" con-name "sf-$name" ipv4.method "$([[ -n $address ]] && echo manual || echo disabled)" ${address:+ipv4.addresses "$address"} ipv6.method disabled || return 0
  else
    # a VLAN is named by its parent's .network, so a drop-in beside whichever file manages the parent (netplan's too) makes it last
    local unit; unit=$(networkctl status "$parent" 2>/dev/null | sed -n 's/^ *Network File: //p' | head -n 1)
    [[ -n $unit ]] || { conflict "systemd-networkd does not manage $parent: set this VLAN up by hand"; return 0; }
    local dropin=/etc/systemd/network/${unit##*/}.d
    fw_arm "$roll" "rm -f /etc/systemd/network/20-sf-$name.netdev /etc/systemd/network/20-sf-$name.network $dropin/sf-$name.conf; networkctl reload; ip link del $name"
    printf '[NetDev]\nName=%s\nKind=vlan\n[VLAN]\nId=%s\n' "$name" "$vid" >"/etc/systemd/network/20-sf-$name.netdev"
    { printf '[Match]\nName=%s\n[Network]\nDHCP=no\nLinkLocalAddressing=no\n' "$name"; [[ -n $address ]] && printf 'Address=%s\n' "$address"; } >"/etc/systemd/network/20-sf-$name.network"
    mkdir -p "$dropin"; printf '[Network]\nVLAN=%s\n' "$name" >"$dropin/sf-$name.conf"
    durable /etc/systemd/network "$dropin"; networkctl reload || true
    networkctl reconfigure "$parent" 2>/dev/null || true
    ip link show "$name" >/dev/null 2>&1 || { sleep 2; ip link show "$name" >/dev/null 2>&1; } || { conflict "$name did not appear"; return 0; }
  fi
  ok "VLAN $name"
}

t_net_mtu() { local iface=$1 mtu=$2 roll=$3 now
  now=$(cat "/sys/class/net/$iface/mtu" 2>/dev/null) || { conflict "$iface is not on this host"; return 0; }
  if [[ $now == "$mtu" ]]; then ok "$iface is already at MTU $mtu"; return 0; fi
  net_guard "$iface" "$roll" || return 0
  act "change $iface from MTU $now to $mtu" || return 0
  fw_tool
  fw_arm "$roll" "ip link set $iface mtu $now"
  try ip link set "$iface" mtu "$mtu" || return 0
  if command -v nmcli >/dev/null && [[ $(net_manager) == nm ]]; then
    local con; con=$(nmcli -g GENERAL.CONNECTION device show "$iface" 2>/dev/null)
    [[ -n $con ]] && nmcli connection modify "$con" 802-3-ethernet.mtu "$mtu" 2>/dev/null
  fi
  ok "$iface at MTU $mtu until the network is next configured$([[ $(net_manager) == nm ]] && echo ', and in its connection')"
}

t_sysctl_set() { local key=$1 value=$2 file=/etc/sysctl.d/90-storageforge-plan.conf have
  have=$(sysctl -n "$key" 2>/dev/null) || { conflict "$key does not exist on this host"; return 0; }
  if [[ $have == "$value" ]] && grep -qsxF "$key = $value" "$file"; then ok "$key = $value, and it stays across a reboot"; return 0; fi
  act "set $key to $value (it is $have)" || return 0
  { [[ -e $file ]] && grep -vE "^${key}[[:space:]]*=" "$file"; printf '%s = %s\n' "$key" "$value"; } >"$file.new"
  mv -f "$file.new" "$file"; chmod 0644 "$file"; durable "$file"
  try sysctl -q -w "$key=$value" && ok "$key = $value"
}

t_sshd_option() { local key=$1 value=$2 roll=$3 dir=/etc/ssh/sshd_config.d file conf=/etc/ssh/sshd_config have err
  file=$dir/90-storageforge.conf
  have=$(sshd -T 2>/dev/null | awk -v k="$(tr 'A-Z' 'a-z' <<<"$key")" 'tolower($1) == k {print $2; exit}')
  if [[ ${have,,} == "${value,,}" ]]; then ok "$key is $value"; return 0; fi
  grep -qiE '^[[:space:]]*Include[[:space:]].*sshd_config\.d' "$conf" 2>/dev/null || { conflict "$conf does not include sshd_config.d: change $key there by hand"; return 0; }
  act "set $key to $value (it is ${have:-unset})" || return 0
  fw_tool
  mkdir -p "$dir"
  local before=$file.storageforge-$STAMP; [[ -e $file ]] && cp -a "$file" "$before"
  fw_arm "$roll" "if [ -e $before ]; then mv -f $before $file; else rm -f $file; fi; systemctl reload sshd 2>/dev/null || systemctl reload ssh"
  { [[ -e $file ]] && grep -viE "^${key}[[:space:]]" "$file"; printf '%s %s\n' "$key" "$value"; } >"$file.new"
  mv -f "$file.new" "$file"; chmod 0644 "$file"
  err=$(mktemp)       # not a fixed name in /tmp, where another account could have made it first (SF-65)
  if ! sshd -t 2>"$err"; then
    if [[ -e $before ]]; then mv -f "$before" "$file"; else rm -f "$file"; fi
    local said; said=$(cat "$err"); rm -f "$err"
    conflict "sshd -t rejected it, so it was put back: $said"; return 0
  fi
  rm -f "$err"
  durable "$file"
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || { conflict "sshd did not reload"; return 0; }
  ok "$key = $value"
}

t_umask_set() { local value=$1 file=/etc/profile.d/storageforge-umask.sh
  if [[ -r $file ]] && grep -qx "umask $value" "$file"; then ok "new logins get umask $value"; return 0; fi
  act "set umask $value for logins" || return 0
  printf 'umask %s\n' "$value" >"$file"; chmod 0644 "$file"; durable "$file"
  ok "new logins get umask $value"
}

t_selinux_boolean() { local name=$1 value=$2 have
  command -v getsebool >/dev/null || { conflict "this host has no SELinux tools"; return 0; }
  have=$(getsebool "$name" 2>/dev/null | awk '{print $NF}')
  [[ -n $have ]] || { conflict "no boolean named $name"; return 0; }
  if [[ $have == "$value" ]]; then ok "$name is $value"; return 0; fi
  act "set $name to $value" || return 0
  try setsebool -P "$name" "$value" && ok "$name = $value, across reboots"
}

t_selinux_relabel() { local path=$1 type=$2 now
  command -v semanage >/dev/null || { conflict "semanage is not installed"; return 0; }
  [[ -e $path ]] || { later "$path does not exist yet"; return 0; }
  now=$(stat -c %C -- "$path" 2>/dev/null)
  if [[ $now == *":$type:"* ]] && grep -qF "$path" < <(semanage fcontext -l -C 2>/dev/null); then ok "$path is $type, and registered"; return 0; fi
  act "label $path as $type" || return 0
  semanage fcontext -a -t "$type" "$path(/.*)?" 2>/dev/null || try semanage fcontext -m -t "$type" "$path(/.*)?" || return 0
  try relabel_tree "$path" && ok "$path is $type"
}

t_apparmor_local() { local profile=$1 rules=$2 file err
  file=/etc/apparmor.d/local/$profile
  command -v apparmor_parser >/dev/null || { conflict "this host has no apparmor_parser"; return 0; }
  [[ -r /etc/apparmor.d/$profile ]] || { conflict "no AppArmor profile named $profile"; return 0; }
  if [[ -r $file ]] && [[ $(cat "$file") == "$rules" ]]; then ok "$file already says this"; return 0; fi
  act "write $file" || return 0
  local before; before=$(mktemp); cp -a "$file" "$before" 2>/dev/null
  mkdir -p /etc/apparmor.d/local
  printf '%s\n' "$rules" >"$file"
  err=$(mktemp)       # as at t_sshd_option (SF-65)
  if ! apparmor_parser -Q -K "/etc/apparmor.d/$profile" >"$err" 2>&1; then
    if [[ -s $before ]]; then cp -a "$before" "$file"; else rm -f "$file"; fi
    local said; said=$(tail -n 3 "$err"); rm -f "$err"
    conflict "apparmor_parser rejected it, so it was put back: $said"; return 0
  fi
  rm -f "$err"
  try apparmor_parser -r "/etc/apparmor.d/$profile" && ok "$profile reloaded with these paths"
}

t_mac_setup() { local framework=$1 state
  . /etc/os-release
  case "$framework:$ID" in
    apparmor:ubuntu|apparmor:debian)
      [[ $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) == Y ]] || { conflict "AppArmor is unavailable in the running kernel. Enable AppArmor in the boot configuration and reboot before applying."; return 0; }
      act "install AppArmor utilities and enable the distribution profiles" || return 0
      try env DEBIAN_FRONTEND=noninteractive apt-get install -y apparmor apparmor-utils || return 0
      try systemctl enable --now apparmor.service && try aa-status --enabled && ok "AppArmor enabled"
      ;;
    enforce:fedora|enforce:rhel|enforce:rocky|enforce:almalinux)
      state=$(getenforce 2>/dev/null)
      [[ $state == Enforcing || $state == Permissive ]] || { conflict "Complete permissive setup and reboot first"; return 0; }
      grep -q "^SELINUX=" /etc/selinux/config || { conflict "Missing SELINUX setting"; return 0; }
      act "enforce SELinux now and at startup" || return 0
      try setenforce 1 && try sed -i "s/^SELINUX=.*/SELINUX=enforcing/" /etc/selinux/config && ok "SELinux enforcing"
      ;;
    selinux:fedora|selinux:rhel|selinux:rocky|selinux:almalinux)
      if grep -Eq "(^| )(lsm=|security=apparmor)" /proc/cmdline; then conflict "A custom security module selection needs boot configuration review"; return 0; fi
      act "install the targeted SELinux policy and management tools; prepare disabled hosts for a permissive relabel on reboot" || return 0
      try dnf install -y selinux-policy-targeted policycoreutils-python-utils libselinux-utils || return 0
      state=$(getenforce) || { conflict "Cannot read SELinux state"; return 0; }
      case $state in
        Enforcing|Permissive) ok "SELinux is $state and management tools are installed" ;;
        Disabled)
          command -v grubby >/dev/null || { conflict "This boot loader requires manual SELinux configuration"; return 0; }
          grep -q "^SELINUX=" /etc/selinux/config || { conflict "Missing SELINUX setting in /etc/selinux/config"; return 0; }
          try sed -i "s/^SELINUX=.*/SELINUX=permissive/" /etc/selinux/config || return 0
          try fixfiles -F onboot || return 0
          try grubby --update-kernel=ALL --remove-args=selinux=0 && ok "Reboot during maintenance for relabeling, then measure the host again"
          ;;
        *) conflict "Unknown SELinux mode" ;;
      esac
      ;;
    *) conflict "Supported setup: AppArmor on Debian or Ubuntu, SELinux on Fedora, RHEL, Rocky or AlmaLinux" ;;
  esac
}

t_apparmor_mode() { local profile=$1 mode=$2
  command -v aa-enforce >/dev/null || { conflict "aa-enforce is not installed (apparmor-utils)"; return 0; }
  if grep -qF "$profile" < <(aa-status 2>/dev/null | awk -v m="$mode" 'index($0, "profiles are in " m) {s = 1; next} /profiles are in/ {s = 0} s'); then ok "$profile is in $mode mode"; return 0; fi
  act "put $profile in $mode mode" || return 0
  case $mode in enforce) try aa-enforce "/etc/apparmor.d/$profile" >/dev/null ;; complain) try aa-complain "/etc/apparmor.d/$profile" >/dev/null ;; esac && ok "$profile is in $mode mode"
}

t_chrony_nts() { local servers=$1 dir file line all
  command -v chronyc >/dev/null || { later "chrony is not installed"; return 0; }
  if [[ -d /etc/chrony/conf.d ]]; then dir=/etc/chrony/conf.d; else dir=/etc/chrony.d; fi
  file=$dir/storageforge-nts.conf
  all=$(for line in ${servers//,/ }; do printf 'server %s iburst nts\n' "$line"; done)
  if [[ -r $file ]] && [[ $(cat "$file") == "$all" ]]; then ok "NTS sources are set"; return 0; fi
  act "use NTS time sources: ${servers//,/ }" || return 0
  mkdir -p "$dir"
  local conf=/etc/chrony/chrony.conf; [[ -r $conf ]] || conf=/etc/chrony.conf
  grep -qsE "^[[:space:]]*(confdir|include)[[:space:]]+$dir" "$conf" || printf '\nconfdir %s\n' "$dir" >>"$conf"
  printf '%s\n' "$all" >"$file"; chmod 0644 "$file"; durable "$file"
  if systemctl restart chronyd 2>/dev/null || systemctl restart chrony 2>/dev/null; then ok "chrony restarted with NTS sources"; else conflict "chrony did not restart"; fi
}

# wg_psk_hook IFACE DIR: an interface StorageForge made that keeps preshared keys has one line in its configuration that hands them to
# wg when it comes up, `PostUp = storageforge-wg-psk %i DIR`, and that program as this release writes it. The line holds no '#':
# wg-quick cuts every line at the first one. An earlier release wrote the loop into the line itself, with a '#' in it, so wg-quick
# ran half of it and took the interface down again; wg-quick save then wrote the cut line back. Any such line is replaced.
wg_psk_hook() { local iface=$1 dir=$2 prog=${SF_WG_PSK_PROGRAM:-/usr/local/sbin/storageforge-wg-psk} conf line ours exact
  conf=$dir/$iface.conf; line="PostUp = $prog %i $dir"
  [[ -e $dir/$iface.storageforge && -d $dir/$iface.psk && -e $conf ]] || return 0
  ours=$(grep -cE '^[[:space:]]*PostUp[[:space:]]*=.*(%i\.psk/|storageforge-wg-psk)' "$conf" || true)
  exact=$(grep -cxF -- "$line" "$conf" || true)
  if [[ $ours == 1 && $exact == 1 && -x $prog ]] && cmp -s "$prog" <(wg_psk_program); then return 0; fi
  act "hand wg the kept preshared keys of $iface through $prog when it comes up" || return 0
  if ! { wg_psk_program >"$prog.new" && chmod 0755 "$prog.new" && mv -f "$prog.new" "$prog"; }; then
    rm -f -- "$prog.new"; conflict "could not write $prog: $iface comes up without its preshared keys"; return 0
  fi
  (umask 077; awk -v line="$line" '/^[[:space:]]*PostUp[[:space:]]*=/ && /%i\.psk\/|storageforge-wg-psk/ { next } { print } /^\[Interface\]/ && !done { print line; done = 1 }' "$conf" >"$conf.sf-part") \
    && cat "$conf.sf-part" >"$conf"
  rm -f -- "$conf.sf-part"
  durable "$prog" "$conf"
}
wg_psk_program() { cat <<'SF_WGPSK'
@WGPSK@SF_WGPSK
}

# A route on the interface that no peer on it carries any longer goes: a management subnet taken away, or moved off this peer by a
# failover to a gateway this host does not reach it through, or an operator device revoked, is not left routed into the tunnel until a
# reboot. Only on an interface StorageForge made, never its own network (proto kernel), and only an apply changes anything.
wg_route_sweep() { local iface=$1 dir=${SF_WG_DIR:-/etc/wireguard} carried dst rest
  ((${APPLY:-0})) && [[ -e $dir/$iface.storageforge ]] && command -v ip >/dev/null || return 0
  carried=" $(wg show "$iface" allowed-ips 2>/dev/null | cut -f2- | tr "\t\n" "  ") "
  while read -r dst rest; do
    [[ $dst =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || continue
    [[ $dst == */* ]] || dst=$dst/32
    [[ $carried == *" $dst "* ]] && continue
    if ip -4 route del "$dst" dev "$iface" 2>/dev/null; then info "no peer on $iface carries $dst any longer: its route there is gone"; fi
  done < <(ip -4 route show dev "$iface" 2>/dev/null | grep -v " proto kernel ")
  return 0
}

# psk: the vault secret holding the pair's preshared key, which the apply of a plan run from StorageForge wrote to
# /run/storageforge/secrets. wg reads it from a file in a private folder of its own, removed straight after, so the key is on no
# command line. On an interface StorageForge made, the key is kept for restarts as the private key is: in a file of its own
# ($iface.psk/, one per peer, named by its public key), which a PostUp line of the configuration hands to wg (wg_psk_hook),
# and never in the configuration itself.
t_wg_peer() { local iface=$1 key=$2 allowed=$3 state=${4:-present} endpoint=${5:-} keepalive=${6:-} psk=${7:-}
  command -v wg >/dev/null || { conflict "this host has no wg command"; return 0; }
  wg show "$iface" public-key >/dev/null 2>&1 || { conflict "no WireGuard interface named $iface"; return 0; }
  local have now dir=${SF_WG_DIR:-/etc/wireguard} kept; have=$(wg show "$iface" peers | grep -cxF "$key" || true)
  now=$(wg show "$iface" allowed-ips | awk -v k="$key" '$1 == k {$1 = ""; sub(/^ /, ""); print}' | tr ' ' ',')
  [[ $now == "(none)" ]] && now=
  kept=${key//\//_}; kept=$dir/$iface.psk/${kept//+/-}
  if [[ $state == absent ]]; then
    if ((have == 0)); then ok "that peer is not on $iface"; if ((${APPLY:-0})); then rm -f -- "$kept"; wg_route_sweep "$iface"; fi; return 0; fi
    act "revoke the peer on $iface" || return 0
    try wg set "$iface" peer "$key" remove
    rm -f -- "$kept"
    wg_route_sweep "$iface"
  else
    local want_psk="" have_psk="" sd=/run/storageforge/secrets tmpd="" rc=0
    if [[ -n $psk ]]; then
      ((EUID != 0)) && sd=${SF_SECRET_DIR:-$sd}
      have_psk=$(wg show "$iface" preshared-keys | awk -v k="$key" '$1 == k && $2 != "(none)" {print $2}')
      if ((${APPLY:-0})); then
        [[ -f $sd/$psk && ! -L $sd/$psk ]] || { conflict "the preshared key $psk was not delivered here: run the plan from StorageForge, which sends it"; return 0; }
        IFS= read -r want_psk <"$sd/$psk" || :
        [[ $want_psk =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]] || { want_psk=; conflict "the preshared key $psk is not a WireGuard key: nothing is set"; return 0; }
      fi
    fi
    # A peer that is there with the right addresses (and its preshared key) is left as it is: its endpoint moves as it roams, and is
    # not put back. A report cannot read the key it would set, so a peer that has one already is taken as settled there
    if ((have)) && [[ $now == "$allowed" ]] && { [[ -z $psk ]] || { [[ -n $have_psk ]] && { ((!${APPLY:-0})) || [[ $have_psk == "$want_psk" ]]; }; }; }; then
      # an apply that finds the key in place has proved this host holds it, as a set does below (sfnetwork.record_installs)
      if [[ -n $psk && -n $want_psk && $have_psk == "$want_psk" ]]; then echo "storageforge-psk-set $psk"; fi
      have_psk=; want_psk=
      ok "that peer is on $iface with ${allowed:-no addresses}${psk:+ and its preshared key}"
      if [[ -d $dir/$iface.psk ]]; then wg_psk_hook "$iface" "$dir"; fi
      wg_route_sweep "$iface"
      return 0
    fi
    have_psk=
    act "peer on $iface allowed ${allowed:-no addresses}${endpoint:+, called at $endpoint}${psk:+, with the preshared key $psk}" || return 0
    # with no addresses it is known and carries nothing: the first half of a key rotation
    local -a more=(allowed-ips "$allowed")
    [[ -n $endpoint ]] && more+=(endpoint "$endpoint")
    [[ -n $keepalive && $keepalive != 0 ]] && more+=(persistent-keepalive "$keepalive")
    if [[ -n $psk ]]; then
      tmpd=$(mktemp -d) || { want_psk=; conflict "could not make a private folder for the preshared key"; return 0; }
      (umask 077; printf '%s\n' "$want_psk" >"$tmpd/psk") && more+=(preshared-key "$tmpd/psk")
    fi
    try wg set "$iface" peer "$key" "${more[@]}" || rc=1
    if ((rc == 0)) && [[ -n $allowed ]] && command -v ip >/dev/null; then
      local _c _cs=(); IFS=, read -ra _cs <<<"$allowed"
      # a /32 beside the peer's own (an operator device's, a brick's) is routed here; a wider range (a management subnet a gateway
      # carries, mgmtgw.py) only where this host has no route to it at all, so a LAN it is on keeps its own route
      for _c in "${_cs[@]}"; do
        if [[ $_c == */32 ]]; then ip route replace "$_c" dev "$iface" 2>/dev/null || true
        elif [[ $_c =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ && -z $(ip -4 route show exact "$_c" 2>/dev/null) ]]; then ip route add "$_c" dev "$iface" 2>/dev/null || true; fi
      done
    fi
    ((rc == 0)) && wg_route_sweep "$iface"
    [[ -n $tmpd ]] && rm -rf -- "$tmpd"
    # the proof the controller takes that this end holds the pair's key: a release alone is not, as this step can fail after it
    if ((rc == 0)) && [[ -n $psk ]]; then echo "storageforge-psk-set $psk"; fi
    if ((rc == 0)) && [[ -n $psk && -e $dir/$iface.storageforge ]]; then
      (umask 077; mkdir -p "$dir/$iface.psk" && printf '%s\n' "$want_psk" >"$kept") || info "could not keep the preshared key for restarts: it lasts until $iface next restarts"
      durable "$kept"
    fi
    want_psk=
    ((rc == 0)) || return 0
  fi
  if command -v wg-quick >/dev/null && [[ -e $dir/$iface.conf ]]; then
    wg-quick save "$iface" >/dev/null 2>&1 || info "could not save $dir/$iface.conf: this lasts until the interface next restarts"
    # wg-quick save writes the private key and the preshared keys into the file. An interface StorageForge made keeps each in a
    # file of its own, which a rotation replaces, so no second copy is left here to outlive it. The PostUp line (wg_psk_hook) gives
    # wg the kept preshared keys of the peers that are there when the interface comes up, and adds no peer
    if [[ -e $dir/$iface.storageforge ]]; then
      sed -i -e "/^PrivateKey[[:space:]]*=/d" -e "/^PresharedKey[[:space:]]*=/d" "$dir/$iface.conf"
      if [[ -d $dir/$iface.psk ]]; then wg_psk_hook "$iface" "$dir"; fi
    fi
  fi
  ok "done: $iface"
}

# The interface and its key pair. The key is made here, by this host, and is never printed, copied or sent: the next reading
# takes the public half. An interface StorageForge did not make is never changed or removed, whatever it is called.
t_wg_interface() { local iface=$1 address=$2 port=$3 state=${4:-present} dir=${SF_WG_DIR:-/etc/wireguard}
  local conf=$dir/$iface.conf key=$dir/$iface.key mark=$dir/$iface.storageforge up=0
  if [[ $state != absent ]] && ((${APPLY:-0})) && { ! command -v wg >/dev/null || ! command -v wg-quick >/dev/null; }; then
    local _pm=""; for _pm in apt-get dnf yum zypper pacman; do command -v "$_pm" >/dev/null && break || _pm=""; done
    if [[ -n $_pm ]] && declare -F pkg_add >/dev/null 2>&1; then
      doing "install wireguard-tools"
      pkg_add "$_pm" wireguard-tools >/dev/null 2>&1 || true
      command -v wg >/dev/null && command -v wg-quick >/dev/null && ok "wireguard-tools installed"
    fi
  fi
  command -v wg >/dev/null || { conflict "this host has no wg command (package wireguard-tools)"; return 0; }
  wg show "$iface" public-key >/dev/null 2>&1 && up=1
  if [[ ! -e $mark ]] && { ((up)) || [[ -e $conf ]]; }; then conflict "$iface is on this host and StorageForge did not make it: it is left as it is"; return 0; fi
  # the bridge of the StorageForge containers has this name on the machine that runs them, unless STORAGEFORGE_BRIDGE gives it another
  if ((!up)) && ip link show dev "$iface" >/dev/null 2>&1; then conflict "$iface is on this host and is not a WireGuard interface: it is left as it is"; return 0; fi
  if [[ $state == absent ]]; then
    if ((!up)) && [[ ! -e $mark ]]; then ok "there is no $iface"; return 0; fi
    act "take $iface down and remove its key" || return 0
    systemctl disable --now "wg-quick@$iface" >/dev/null 2>&1 || wg-quick down "$iface" >/dev/null 2>&1 || :
    if [[ -z ${SF_WG_DIR:-} ]]; then
      if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd -q --permanent --zone=trusted --remove-interface="$iface" 2>/dev/null || true
        firewall-cmd -q --reload 2>/dev/null || true
      elif command -v ufw >/dev/null && grep -q '^Status: active' < <(ufw status 2>/dev/null); then
        ufw delete allow in on "$iface" >/dev/null 2>&1 || true
      fi
    fi
    rm -f "$conf" "$key" "$mark"; rm -rf -- "$dir/$iface.psk"
    if wg show "$iface" public-key >/dev/null 2>&1; then conflict "$iface is still up"; else ok "$iface is gone, and its key with it"; fi
    return 0
  fi
  command -v wg-quick >/dev/null || { conflict "this host has no wg-quick, which brings $iface back after a restart (package wireguard-tools)"; return 0; }
  if ((up)); then
    local now_addr now_port; now_addr=$(ip -o -4 addr show dev "$iface" | awk '{print $4; exit}'); now_port=$(wg show "$iface" listen-port)
    if [[ $now_addr == "$address" && $now_port == "$port" ]]; then
      if ((${APPLY:-0})) && [[ -z ${SF_WG_DIR:-} ]]; then
        if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
          local _fwc=0
          firewall-cmd -q --query-port="$port/udp" 2>/dev/null || { firewall-cmd -q --permanent --add-port="$port/udp" 2>/dev/null && _fwc=1; }
          firewall-cmd -q --zone=trusted --query-interface="$iface" 2>/dev/null || { firewall-cmd -q --permanent --zone=trusted --add-interface="$iface" 2>/dev/null && _fwc=1; }
          ((_fwc)) && firewall-cmd -q --reload 2>/dev/null || true
        elif command -v ufw >/dev/null && grep -q '^Status: active' < <(ufw status 2>/dev/null); then
          ufw allow "$port/udp" >/dev/null 2>&1 || true
          ufw allow in on "$iface" >/dev/null 2>&1 || true
        fi
      fi
      ok "$iface is up at $address on port $port, public key $(wg show "$iface" public-key)"
      if [[ -d $dir/$iface.psk ]]; then wg_psk_hook "$iface" "$dir"; fi
      return 0
    fi
    act "move $iface from ${now_addr:-no address} port $now_port to $address port $port" || return 0
    systemctl stop "wg-quick@$iface" >/dev/null 2>&1 || wg-quick down "$iface" >/dev/null 2>&1 || :
  else
    act "make $iface at $address on port $port, with a key pair made on this host" || return 0
  fi
  install -d -m 0700 "$dir"
  if [[ ! -s $key ]]; then (umask 077; wg genkey >"$key") || { conflict "could not make a key"; rm -f "$key"; return 0; }; fi
  # the peers a rewritten file would lose are put back by the peer steps of the plan, from what the index holds; the line that hands
  # wg the kept preshared keys is written again as this release writes it (wg_psk_hook), never copied from the old file
  (umask 077; printf '[Interface]\nAddress = %s\nListenPort = %s\nPostUp = wg set %%i private-key %s\n' "$address" "$port" "$key" >"$conf"; : >"$mark")
  durable "$conf" "$key" "$mark"
  if [[ -d $dir/$iface.psk ]]; then wg_psk_hook "$iface" "$dir"; fi
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null; then try systemctl enable --now "wg-quick@$iface" >/dev/null || return 0
  else try wg-quick up "$iface" >/dev/null || return 0; info "no systemd here: start $iface at boot with wg-quick up $iface"; fi
  if [[ -z ${SF_WG_DIR:-} ]]; then
    if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
      firewall-cmd -q --permanent --add-port="$port/udp" 2>/dev/null || true
      firewall-cmd -q --permanent --zone=trusted --add-interface="$iface" 2>/dev/null || true
      firewall-cmd -q --reload 2>/dev/null || true
    elif command -v ufw >/dev/null && grep -q '^Status: active' < <(ufw status 2>/dev/null); then
      ufw allow "$port/udp" >/dev/null 2>&1 || true
      ufw allow in on "$iface" >/dev/null 2>&1 || true
    fi
  fi
  if wg show "$iface" public-key >/dev/null 2>&1; then ok "$iface is up at $address on port $port, public key $(wg show "$iface" public-key)"; else conflict "$iface did not come up"; fi
}

# A key rotation in two halves. prepare: a second key pair is made beside the first, and the next reading takes its public half.
# switch: the interface starts using it, and only when it is the key its peers were given. No half prints, copies or sends a private key.
t_wg_rotate() { local iface=$1 phase=$2 pubkey=${3:-} dir=${SF_WG_DIR:-/etc/wireguard}
  local key=$dir/$iface.key next=$dir/$iface.key.next mark=$dir/$iface.storageforge now waiting
  command -v wg >/dev/null || { conflict "this host has no wg command (package wireguard-tools)"; return 0; }
  [[ -e $mark ]] || { conflict "$iface is not an interface StorageForge made: its key is left as it is"; return 0; }
  now=$(wg show "$iface" public-key 2>/dev/null) || { conflict "$iface is not up"; return 0; }
  case $phase in
    prepare)
      if [[ -s $next ]]; then ok "a next key is waiting on $iface, public key $(wg pubkey <"$next")"; return 0; fi
      act "make the next key pair of $iface on this host" || return 0
      (umask 077; wg genkey >"$next") || { conflict "could not make a key"; rm -f "$next"; return 0; }
      durable "$next"
      ok "the next key of $iface is made, public key $(wg pubkey <"$next"): the next reading takes it" ;;
    switch)
      if [[ $now == "$pubkey" ]]; then ok "$iface uses that key"; return 0; fi
      [[ -s $next ]] || { conflict "no next key is waiting on $iface: nothing is switched"; return 0; }
      waiting=$(wg pubkey <"$next") || { conflict "the next key of $iface cannot be read"; return 0; }
      [[ $waiting == "$pubkey" ]] || { conflict "the next key on this host is not the one its peers were given: nothing is switched"; return 0; }
      act "switch $iface to its next key" || return 0
      try wg set "$iface" private-key "$next" || return 0
      mv -f "$next" "$key"; durable "$key"
      # a copy of the old key that wg-quick save once wrote into the configuration goes too: the file names the key file
      if [[ -e $dir/$iface.conf ]]; then sed -i "/^PrivateKey[[:space:]]*=/d" "$dir/$iface.conf"; fi
      if [[ $(wg show "$iface" public-key) == "$pubkey" ]]; then ok "$iface uses its new key, and the old one is gone from this host"; else conflict "$iface did not take the new key"; fi ;;
    cancel)
      if [[ ! -e $next ]]; then ok "no next key is waiting on $iface"; return 0; fi
      act "remove the next key of $iface, which was never used" || return 0
      rm -f "$next"; ok "the next key of $iface is removed" ;;
    *) conflict "a rotation is prepare, switch or cancel" ;;
  esac
}

t_wg_forward() { local iface=$1 cidr=$2 state=${3:-present}
  local sysfile=${SF_SYSCTL_DIR:-/etc/sysctl.d}/90-storageforge-$iface.conf key=net.ipv4.ip_forward tool
  [[ $cidr == *:* ]] && key=net.ipv6.conf.all.forwarding
  if [[ $state == absent ]]; then
    if [[ ! -e $sysfile ]]; then ok "hub forwarding for $iface is already absent"; return 0; fi
    act "remove hub forwarding for $iface" || return 0
    # the value the host had before this step first set it, which the drop-in records; an older drop-in records none,
    # and then the running value stays as it is, because forwarding may be wanted by something else
    local before; before=$(sed -n 's/^# before: \([01]\)$/\1/p;T;q' "$sysfile" 2>/dev/null || :)
    rm -f -- "$sysfile"
    if [[ -n $before ]] && command -v sysctl >/dev/null; then try sysctl -w "$key=$before" >/dev/null; fi
    ok "removed hub forwarding for $iface"
    return 0
  fi
  local cur=0; command -v sysctl >/dev/null && cur=$(sysctl -n "$key" 2>/dev/null || echo 0)
  if [[ $cur == 1 && -s $sysfile ]]; then ok "hub forwarding on $iface ($key=1) is already set"; return 0; fi
  act "enable $key=1 in $sysfile for hub $iface" || return 0
  install -d -m 0755 "${sysfile%/*}"
  # the value before this step first changed it goes into the drop-in as a comment, for removal to restore; a drop-in
  # that already has one keeps it, and one without (older) stays without
  local before=
  if [[ -e $sysfile ]]; then before=$(sed -n 's/^# before: \([01]\)$/\1/p;T;q' "$sysfile" 2>/dev/null || :)
  elif command -v sysctl >/dev/null && [[ $cur == [01] ]]; then before=$cur; fi
  (umask 022; { [[ -n $before ]] && printf "# before: %s\n" "$before"; printf "%s = 1\n" "$key"; } >"$sysfile.new" && mv -f "$sysfile.new" "$sysfile")
  durable "$sysfile"
  if command -v sysctl >/dev/null; then try sysctl -w "$key=1" >/dev/null || return 0; fi
  fw_tool
  tool=$("$FW" backend)
  if [[ $tool == nftables ]] && command -v nft >/dev/null; then
    nft list table inet storageforge_hub >/dev/null 2>&1 || nft add table inet storageforge_hub >/dev/null 2>&1 || :
    nft list chain inet storageforge_hub forward >/dev/null 2>&1 || nft add chain inet storageforge_hub forward "{ type filter hook forward priority -5; policy accept; }" >/dev/null 2>&1 || :
    grep -qF "iifname \"$iface\" oifname \"$iface\" accept" < <(nft list chain inet storageforge_hub forward 2>/dev/null) || nft add rule inet storageforge_hub forward iifname "$iface" oifname "$iface" accept >/dev/null 2>&1 || :
  elif [[ $tool == iptables ]] && command -v iptables >/dev/null; then
    iptables -C FORWARD -i "$iface" -o "$iface" -j ACCEPT >/dev/null 2>&1 || iptables -I FORWARD 1 -i "$iface" -o "$iface" -j ACCEPT >/dev/null 2>&1 || :
  fi
  ok "hub forwarding enabled on $iface ($key=1)"
}

@NOT_ON_PVE@

t_workload_action() { local runtime=$1 name=$2 action=$3 state
  [[ $runtime == lxc ]] && { not_on_pve || return 0; }
  command -v "${runtime/libvirt/virsh}" >/dev/null || [[ $runtime == lxc ]] || { conflict "$runtime is not on this host"; return 0; }
  case $runtime in
    docker|podman)
      state=$("$runtime" inspect -f '{{.State.Status}}' "$name" 2>/dev/null) || { conflict "no container named $name"; return 0; }
      case $action in
        start) [[ $state == running ]] && { ok "$name is running"; return 0; } ;;
        stop) [[ $state != running ]] && { ok "$name is stopped"; return 0; } ;;
        snapshot) conflict "containers have no snapshot here: snapshot the dataset their volumes are on"; return 0 ;;
        force-off) [[ $state != running ]] && { ok "$name is stopped"; return 0; } ;;
      esac
      act "$action $name$([[ $action == force-off ]] && echo " (killed, with no time to stop cleanly)")" || return 0
      try "$runtime" "${action/#force-off/kill}" "$name" >/dev/null && ok "$action: $name" ;;
    libvirt)
      if ! virsh -c qemu:///system version >/dev/null 2>&1; then
        if ((APPLY)); then conflict "cannot reach libvirt (qemu:///system)"; else missing "cannot read libvirt as $(id -un): --apply, as root, looks"; fi; return 0
      fi
      # not through head: under pipefail, virsh writing its last line after head is gone would read as no VM
      state=$(virsh -c qemu:///system domstate "$name" 2>/dev/null) || { conflict "no VM named $name"; return 0; }
      state=${state%%$'\n'*}
      case $action in
        start) [[ $state == running ]] && { ok "$name is running"; return 0; }; act "start $name" || return 0; try virsh -c qemu:///system start "$name" >/dev/null ;;
        stop) [[ $state != running ]] && { ok "$name is stopped"; return 0; }; act "shut down $name" || return 0; try virsh -c qemu:///system shutdown "$name" >/dev/null ;;
        restart) act "reboot $name" || return 0; try virsh -c qemu:///system reboot "$name" >/dev/null ;;
        force-off) [[ $state != running && $state != paused ]] && { ok "$name is off"; return 0; }; act "force off $name: as pulling its power" || return 0; try virsh -c qemu:///system destroy "$name" >/dev/null ;;
        snapshot) # disk-only, with the filesystems frozen when the guest agent answers: works on UEFI VMs, and Snapshots on the VM lists it
          local q=; [[ $state == running ]] && virsh -c qemu:///system qemu-agent-command "$name" "{\"execute\":\"guest-ping\"}" --timeout 5 >/dev/null 2>&1 && q=--quiesce
          act "snapshot $name, disk-only${q:+, its filesystems frozen by the guest agent}" || return 0
          try virsh -c qemu:///system snapshot-create-as "$name" "sf-$STAMP" --disk-only --atomic $q >/dev/null ;;
      esac && ok "$action: $name" ;;
    lxc)
      command -v lxc-info >/dev/null || { conflict "LXC is not on this host"; return 0; }
      state=$(lxc-info -n "$name" -s 2>/dev/null) || { conflict "no LXC container named $name"; return 0; }
      state=${state##*:}; state=${state//[[:space:]]/}
      [[ -n $state ]] || { conflict "no LXC container named $name"; return 0; }
      case $action in
        start) [[ $state == RUNNING ]] && { ok "$name is running"; return 0; } ;;
        stop|force-off) [[ $state != RUNNING ]] && { ok "$name is stopped"; return 0; } ;;
      esac
      act "$action $name$([[ $action == force-off ]] && echo " (killed, with no time to stop cleanly)")" || return 0
      case $action in
        start) try lxc-start -n "$name" ;;
        stop) try lxc-stop -n "$name" ;;
        restart) try lxc-stop -r -n "$name" ;;
        force-off) try lxc-stop -k -n "$name" ;;
        snapshot) try lxc-snapshot -n "$name" ;;
      esac && ok "$action: $name" ;;
    incus)
      state=$(incus list -f csv -c s "$name" 2>/dev/null) || { conflict "no instance named $name"; return 0; }
      state=${state%%$'\n'*}
      [[ -n $state ]] || { conflict "no instance named $name"; return 0; }
      case $action in
        start) [[ $state == RUNNING ]] && { ok "$name is running"; return 0; } ;;
        stop|force-off) [[ $state != RUNNING ]] && { ok "$name is stopped"; return 0; } ;;
      esac
      act "$action $name" || return 0
      if [[ $action == snapshot ]]; then try incus snapshot create "$name" "sf-$STAMP"
      elif [[ $action == force-off ]]; then try incus stop --force "$name"
      else try incus "$action" "$name"; fi && ok "$action: $name" ;;
  esac
}

t_workload_remove() { local runtime=$1 name=$2 snaps=
  command -v "${runtime/libvirt/virsh}" >/dev/null || { conflict "$runtime is not on this host"; return 0; }
  case $runtime in
    docker|podman)
      "$runtime" inspect "$name" >/dev/null 2>&1 || { ok "no container named $name"; return 0; }
      act "remove container $name, keeping its volumes" || return 0
      try "$runtime" rm -f "$name" >/dev/null && ok "removed: its volumes are still there" ;;
    libvirt)
      if ! virsh -c qemu:///system version >/dev/null 2>&1; then
        if ((APPLY)); then conflict "cannot reach libvirt (qemu:///system)"; else missing "cannot read libvirt as $(id -un): --apply, as root, looks"; fi; return 0
      fi
      virsh -c qemu:///system dominfo "$name" >/dev/null 2>&1 || { ok "no VM named $name"; return 0; }
      snaps=$(virsh -c qemu:///system snapshot-list "$name" --name 2>/dev/null | grep -c . || true); [[ $snaps == 0 ]] && snaps=
      act "stop and undefine $name, keeping its disks${snaps:+ and the files of its $snaps snapshot(s)}" || return 0
      virsh -c qemu:///system destroy "$name" >/dev/null 2>&1 || true
      # its snapshots go from libvirt with it: their overlay files and data stay, as the disks do
      if virsh -c qemu:///system undefine "$name" --nvram --snapshots-metadata --checkpoints-metadata >/dev/null 2>&1 || virsh -c qemu:///system undefine "$name" --snapshots-metadata >/dev/null 2>&1 \
         || try virsh -c qemu:///system undefine "$name" >/dev/null; then ok "undefined: its disks are still there"; fi ;;
    incus)
      incus info "$name" >/dev/null 2>&1 || { ok "no instance named $name"; return 0; }
      act "delete instance $name" || return 0
      try incus delete -f "$name" && ok "deleted $name" ;;
  esac
}

t_container() { local runtime=$1 name=$2 image=$3 publish=$4 binds=$5 restart=${6:-unless-stopped} network=$7 have args p
  command -v "$runtime" >/dev/null || { later "$runtime is not installed"; return 0; }
  if have=$("$runtime" inspect -f '{{.Config.Image}}' "$name" 2>/dev/null); then
    if [[ $have == "$image" ]]; then ok "$name exists, from $image"; else conflict "$name exists, from $have and not $image: remove it first, this step will not replace a container"; fi
    return 0
  fi
  args=(run -d --name "$name" --restart "$restart" --label storageforge.managed=true)
  for p in ${publish//,/ }; do args+=(-p "$p"); done
  for p in ${binds//,/ }; do args+=(-v "$p"); done
  [[ -n $network ]] && args+=(--network "$network")
  info "$runtime ${args[*]} $image"
  act "start $name from $image" || return 0
  try "$runtime" "${args[@]}" "$image" >/dev/null && ok "$name is started"
}

t_container_replace() { local runtime=$1 name=$2 image=$3 publish=$4 binds=$5 restart=${6:-unless-stopped} network=$7 have args p
  command -v "$runtime" >/dev/null || { later "$runtime is not installed"; return 0; }
  if have=$("$runtime" inspect -f '{{.Config.Image}}' "$name" 2>/dev/null); then
    if [[ $have == "$image" ]]; then ok "$name exists, from $image"; return 0; fi
    act "stop and remove $name ($have) to replace with $image" || return 0
    try "$runtime" stop "$name" >/dev/null 2>&1 || true
    try "$runtime" rm -f "$name" >/dev/null || return 0
  fi
  args=(run -d --name "$name" --restart "$restart" --label storageforge.managed=true)
  for p in ${publish//,/ }; do args+=(-p "$p"); done
  for p in ${binds//,/ }; do args+=(-v "$p"); done
  [[ -n $network ]] && args+=(--network "$network")
  info "$runtime ${args[*]} $image"
  act "start $name from $image" || return 0
  try "$runtime" "${args[@]}" "$image" >/dev/null && ok "$name is replaced with $image"
}

t_vm() { local name=$1 disk=$2 vcpus=${3:-2} ram=${4:-2048} network=${5:-default} variant=${6:-generic} bridge=$7
  not_on_pve || return 0
  command -v virt-install >/dev/null || { later "virt-install is not installed"; return 0; }
  if virsh -c qemu:///system dominfo "$name" >/dev/null 2>&1; then ok "$name is defined"; return 0; fi
  [[ -r $disk ]] || { later "$disk is not there"; return 0; }
  local net="network=$network"; [[ -n $bridge ]] && net="bridge=$bridge"
  info "virt-install --import --name $name --disk $disk --vcpus $vcpus --memory $ram --network $net --osinfo $variant --graphics spice,listen=127.0.0.1 --noautoconsole"
  act "define and start VM $name from $disk" || return 0
  try virt-install --connect qemu:///system --import --name "$name" --disk "$disk,bus=virtio" --vcpus "$vcpus" --memory "$ram" --network "$net,model=virtio" --osinfo "$variant" --graphics spice,listen=127.0.0.1 --noautoconsole >/dev/null \
    && ok "$name is running, and its console only listens on this machine"
}

t_zfs_rollback() { local dataset=$1 snapshot=$2
  command -v zfs >/dev/null || { conflict "this host has no zfs command"; return 0; }
  zfs list -H -t snapshot "$dataset@$snapshot" >/dev/null 2>&1 || { conflict "no snapshot $dataset@$snapshot"; return 0; }
  local behind; behind=$(zfs list -H -t snapshot -S creation -o name "$dataset" | sed "/@$snapshot\$/q" | grep -cv "@$snapshot\$" || true)
  info "$behind newer snapshot(s) would go with it: zfs rollback -r destroys them"
  act "roll $dataset back to @$snapshot" || return 0
  # no snapshot of the current state is taken here: rollback -r destroys every snapshot newer than the target, that one too.
  # Keep a copy first (zfs send to another dataset) if what was written since may still be wanted
  try zfs rollback -r "$dataset@$snapshot" && ok "$dataset is back at @$snapshot"
}
""".replace('@FWRULES@', FWRULES).replace('@FWUNIT@', FWRULES_UNIT).replace('@FWLATE@', FWRULES_LATE_UNIT).replace('@WGPSK@', WG_PSK_PROGRAM).replace('@NOT_ON_PVE@', pvenode.NOT_ON_PVE_BASH)


# ── checks against the index ────────────────────────────────────────
def _nets(text: str):
    out, bad = [], []
    for part in filter(None, (text or '').split(',')):
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            bad.append(part)
    return out, bad


def _ports_ok(text: str) -> list[str]:
    bad = []
    for part in (text or '').split(','):
        ends = re.split('[:-]', part)
        if not all(e.isdigit() and 0 < int(e) < 65536 for e in ends) or (len(ends) == 2 and int(ends[0]) > int(ends[1])):
            bad.append(part)
    return bad


def _infra(conn, h):
    from . import inframeasure
    return inframeasure.reading(conn, h['name'])


def _net(conn, h):
    from . import netfacts
    return netfacts.reading(conn, h['name'])


def _controller_ips(conn, h) -> list[str]:
    from . import security
    return security.controller_ips(conn, h['name'])


def _ssh_port(h) -> int:
    return int(h.get('ssh_port') or 22)


def _covers(port_text: str, port: int) -> bool:
    for part in port_text.split(','):
        ends = re.split('[:-]', part)
        if ends[0].isdigit() and (int(ends[0]) == port or (len(ends) == 2 and ends[1].isdigit() and int(ends[0]) <= port <= int(ends[1]))):
            return True
    return False


def _check_fw_rule(conn, c, h, p, say):
    _, bad = _nets(p['source'])
    if bad:
        say('crit', f'not an address or network: {bad[0]}')
    if _ports_ok(p['port']):
        say('crit', f'not a port or range: {p["port"]}')
    m = _infra(conn, h)
    if not m:
        say('note', f'the firewall on {h["name"]} has not been read, so this is not compared with its rules. The script looks when it runs')
    elif not (m.get('firewall') or {}).get('readable'):
        say('note', f'the firewall on {h["name"]} could not be read: the script looks when it runs')
    else:
        say('ok', f'{h["name"]} runs {", ".join(m["firewall"]["backends"]) or "no firewall"}, last read from a measurement')
    if p['action'] == 'deny' and p['state'] != 'absent' and p['proto'] == 'tcp' and _covers(p['port'], _ssh_port(h)) and p['hook'] != 'forward':
        ctrl = _controller_ips(conn, h)
        nets, _ = _nets(p['source'])
        hit = not nets or not ctrl or any(ipaddress.ip_address(a) in n for a in ctrl for n in nets if ipaddress.ip_address(a).version == n.version)
        if hit:
            say('crit' if not p['rollback'] else 'warn', f'this blocks SSH from where the controller comes in ({", ".join(ctrl) or "address not known"})' + ('' if p['rollback'] else ': stage a rollback timer, or this cuts the host off'))
    if p['action'] == 'allow' and not p['source'] and p['hook'] != 'forward':
        say('warn', f'opens {p["proto"]}/{p["port"]} to every address on every interface')
    if p['hook'] == 'forward':
        say('note', 'for published container ports: goes in DOCKER-USER where the host has it, matched on the published port')


def _check_fw_fence(conn, c, h, p, say):
    from . import security
    nets, bad = _nets(p['clients'])
    if bad:
        say('crit', f'not an address or network: {bad[0]}')
    if not p['ports'] and p['service'] == 'custom':
        say('crit', 'a custom fence needs its ports')
    if p['ports'] and _ports_ok(p['ports']):
        say('crit', f'not a list of ports: {p["ports"]}')
    if not nets and p['state'] != 'absent':
        say('crit', 'a fence needs at least one client network')
    m = _infra(conn, h)
    ports = SERVICE_PORTS.get(p['service']) or p['ports'] or ''
    if m and p['state'] != 'absent':
        connected = {x['client'] for x in m.get('storage_clients') or [] if _covers(ports, x['port'])}
        cut = sorted(a for a in connected if not any(_in(a, n) for n in nets))
        if cut:
            say('warn', f'{len(cut)} client(s) connected now would be cut off: {", ".join(cut[:6])}')
        elif connected:
            say('ok', f'all {len(connected)} connected client(s) are inside the fence')
    elif not m:
        say('note', 'who is connected has not been read: nothing can say who this would cut off')
    for vip in security.vip_list(conn):
        vnet = ipaddress.ip_network(vip, strict=False)
        if nets and not any(n.version == vnet.version and n.overlaps(vnet) for n in nets):
            say('warn', f'{vip} is on the exempt list and is outside this fence')
    say('note', 'its own nftables table, ahead of any other firewall: it only ever takes away, so a client inside still needs the host firewall to let it in')


def _in(addr, net) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.version == net.version and ip in net


def _check_iface(conn, h, name, say, what='interface', roll=''):
    net = _net(conn, h)
    if not net:
        say('note', f'the network of {h["name"]} has not been read: the script looks when it runs')
        return None
    names = {i['name']: i for i in net.get('interfaces') or []}
    if name not in names:
        say('crit', f'{name} is not an {what} on {h["name"]} at the last scan')
        return None
    return names[name]


def _check_ssh_path(conn, h, iface: dict | None, roll: str, say):
    if not iface:
        return
    addr = h.get('ssh_host')
    if addr and any(a.get('ip') == addr for a in iface.get('addresses') or []):
        if roll:
            say('warn', f'{iface["name"]} carries the address the controller reaches this host on: the rollback timer undoes it if the path is lost')
        else:
            say('crit', f'{iface["name"]} carries the address the controller reaches this host on: stage a rollback timer')


def _check_net_bridge(conn, c, h, p, say):
    net = _net(conn, h)
    names = {i['name'] for i in (net or {}).get('interfaces') or []}
    if p['name'] in names:
        say('ok', f'{p["name"]} already exists')
    elif net:
        say('ok', f'creates bridge {p["name"]}')
    if p['address']:
        _, bad = _nets(p['address'])
        if bad:
            say('crit', f'not an address: {bad[0]}')
        _address_clash(conn, h, p['address'], say)
    for port in filter(None, (p['ports'] or '').split(',')):
        _check_ssh_path(conn, h, _check_iface(conn, h, port, say), p['rollback'], say)


def _address_clash(conn, h, address, say):
    """Duplicate addresses against everything scanned."""
    from . import infragraph
    ip = address.split('/')[0]
    owner = infragraph._peers(conn).get(ip)
    if owner:
        say('crit', f'{ip} is already held by {owner}')


def _check_net_vlan(conn, c, h, p, say):
    _check_iface(conn, h, p['parent'], say, 'interface')
    if not 1 <= int(p['vlan_id']) <= 4094:
        say('crit', 'a VLAN id is 1 to 4094')
    if p['address']:
        _, bad = _nets(p['address'])
        if bad:
            say('crit', f'not an address: {bad[0]}')
        _address_clash(conn, h, p['address'], say)


def _check_net_mtu(conn, c, h, p, say):
    iface = _check_iface(conn, h, p['iface'], say)
    if not 576 <= int(p['mtu']) <= 9216:
        say('crit', 'an MTU is 576 to 9216')
    _check_ssh_path(conn, h, iface, p['rollback'], say)
    if iface and iface.get('mtu') == int(p['mtu']):
        say('ok', f'{p["iface"]} is already at {p["mtu"]}')


def _check_sshd(conn, c, h, p, say):
    if p['key'] == 'PermitRootLogin' and p['value'].lower() == 'no' and (h.get('ssh_user') or '') == 'root':
        say('crit', 'The controller scans this host as root: this cuts the scan off')
    if p['key'] in ('PasswordAuthentication', 'PermitRootLogin', 'AllowTcpForwarding') and not p['rollback']:
        say('warn', 'this changes how people get in. A rollback timer undoes it if the controller cannot get back in')
    say('note', 'sshd -t checks the result, and a rejected change is put back')


def _check_sysctl(conn, c, h, p, say):
    say('note', f'in /etc/sysctl.d/90-storageforge-plan.conf, and applied now')


def _check_nothing(conn, c, h, p, say):
    say('note', 'the script looks when it runs')


def _check_selinux_boolean(conn, c, h, p, say):
    from . import security
    m = security.measurement(conn, h['name'])
    if m and not m.get('selinux'):
        say('crit', f'{h["name"]} does not run SELinux')
    if p['name'] in ('nfs_export_all_rw', 'nfs_export_all_ro') and p['value'] == 'off':
        say('warn', 'on by default on the RHEL family, and turning it off can stop exports')


def _check_relabel(conn, c, h, p, say):
    from . import security
    m = security.measurement(conn, h['name'])
    if m and not m.get('selinux'):
        say('crit', f'{h["name"]} does not run SELinux')
    if not p['type'].endswith('_t'):
        say('crit', f'{p["type"]} is not an SELinux type')


LATERAL = ('/etc/shadow', '/root/.ssh', '/etc/ssl/private', '/root/')


def _check_apparmor_local(conn, c, h, p, say):
    from . import security
    m = security.measurement(conn, h['name'])
    if m and not (m.get('apparmor') or {}).get('enabled'):
        say('crit', f'{h["name"]} does not run AppArmor')
    if re.search(r'^\s*(?!deny\b).*(/etc/\*\*|/root/\*\*|/\*\*)', p['rules'], re.M):
        say('warn', 'a rule here opens a path a confined storage daemon should not reach: /etc, /root or everything')
    say('note', 'apparmor_parser checks it first, and a rejected change is put back')


def _check_wg(conn, c, h, p, say):
    nets, bad = _nets(p['allowed'])
    if bad:
        say('crit', f'not a network: {bad[0]}')
    if any(n.prefixlen == 0 for n in nets):
        say('warn', 'this peer may route everything through this host')
    if p.get('keepalive') and not 1 <= int(p['keepalive']) <= 65535:
        say('crit', 'a keepalive is between 1 and 65535 seconds')
    if p.get('state') != 'absent' and not p.get('allowed'):
        say('note', 'with no allowed addresses this peer is known and carries no traffic')
    if p.get('psk') and p.get('state') != 'absent':
        from . import secretstore
        if secretstore.secret_ok(p, say, 'psk'):
            if conn is not None and not secretstore.meta(conn, p['psk']):
                say('crit', f'the vault holds no secret named {p["psk"]}: there is no preshared key to send')
            else:
                say('note', 'the preshared key is sent from the vault when the plan runs from the controller; a downloaded script has none to set')
    elif p.get('state') != 'absent':
        # allowed, as the other end may have no way to take one, but never in silence: the crypto inventory lists such a peer too
        say('warn', 'no preshared key: this peer\'s handshake is X25519 alone, which a recording can be opened with once X25519 is broken. '
                    'Add it again with one (Toolbox → WireGuard → Add a peer, or WinBox → New WireGuard Peer: preshared key generate)')
    m = _infra(conn, h)
    if m and p['iface'] not in {w['name'] for w in (m.get('access') or {}).get('wireguard') or []} and (m.get('access') or {}).get('wireguard') is not None:
        say('warn', f'{p["iface"]} was not seen at the last reading')


def _check_wg_rotate(conn, c, h, p, say):
    if p['phase'] == 'switch':
        if not p.get('pubkey'):
            say('crit', 'to switch, give the public key its peers were given: the host switches only to that one')
        say('warn', f'connections over {p["iface"]} stop until each peer has moved this host\'s address to the new key, which the same plan does')
    elif p['phase'] == 'prepare':
        say('note', 'the new key pair is made on the host and its private half stays there: the next reading takes the public half')
    m = _infra(conn, h)
    if m and p['iface'] not in {w['name'] for w in (m.get('access') or {}).get('wireguard') or []} and (m.get('access') or {}).get('wireguard') is not None:
        say('warn', f'{p["iface"]} was not seen at the last reading')


def _check_wg_forward(conn, c, h, p, say):
    try:
        ipaddress.ip_network(p['range'], strict=False)
    except ValueError:
        say('crit', f'not a network range: {p["range"]}')
    if p.get('state') == 'absent':
        say('note', f'disables forwarding for {p["iface"]} in /etc/sysctl.d')
    else:
        say('note', f'enables IP forwarding on {h["name"]} so hub {p["iface"]} routes spokes across {p["range"]}')


def _check_wg_interface(conn, c, h, p, say):
    try:
        mine = ipaddress.ip_interface(p['address'])
    except ValueError:
        say('crit', f'not an address: {p["address"]}')
        return
    if mine.version != 4 or '/' not in p['address'] or mine.network.prefixlen >= 31 or mine.ip in (mine.network.network_address, mine.network.broadcast_address):
        say('crit', 'give the host\'s own IPv4 address with its range, as in 10.203.0.2/20')
    elif not mine.is_private or mine.network.overlaps(ipaddress.ip_network('100.64.0.0/10')):
        say('crit', 'the range must be a private one, and never 100.64.0.0/10 (Tailscale\'s and NetBird\'s)')
    if not p['port'].isdigit() or not 1 <= int(p['port']) <= 65535:
        say('crit', 'one port between 1 and 65535')
    if p.get('state') == 'absent':
        say('warn', f'{p["iface"]} and its key are removed: this host leaves the network until it is made again, with a new key')
        return
    net = _net(conn, h)
    for i in (net or {}).get('interfaces') or []:
        for a in i.get('addresses') or []:
            try:
                other = ipaddress.ip_interface(f'{a.get("ip")}/{a.get("prefix", a.get("prefixlen", 32))}')
            except ValueError:
                continue
            if i.get('name') != p['iface'] and other.version == 4 and other.network.prefixlen > 0 and other.network.overlaps(mine.network):
                say('crit', f'{i.get("name")} already has {other}: the range would take its traffic')
    m = _infra(conn, h)
    seen = {w['name'] for w in (m.get('access') or {}).get('wireguard') or []} if m else set()
    if m and (m.get('access') or {}).get('wireguard') is not None and p['iface'] not in seen and any(i.get('name') == p['iface'] for i in (net or {}).get('interfaces') or []):
        say('crit', f'{p["iface"]} is on this host and is not a WireGuard interface. On the machine that runs the controller\'s containers their bridge has this name: '
                    'give the bridge another with STORAGEFORGE_BRIDGE before this host joins')
    say('note', f'{p["iface"]} was seen at the last reading: the script changes it only if the controller made it' if p['iface'] in seen
        else 'the key pair is made on the host and the private key stays there; the next reading takes the public key')
    say('note', f'UDP port {p["port"]} must be open on this host\'s firewall for peers that call it')


def _workload(conn, h, runtime, name):
    from . import workloads
    return next((w for w in workloads.listing(conn, h['name'])['workloads'] if w['runtime'] == runtime and w['name'] == name), None)


def _check_workload_action(conn, c, h, p, say):
    if p['runtime'] == 'lxc' and pvenode.refuse_on_node(conn, h, say):
        return
    w = _workload(conn, h, p['runtime'], p['name'])
    if not w:
        say('note', f'{p["name"]} was not in the last reading: the script looks when it runs')
    elif p['action'] in ('stop', 'force-off') and w.get('state') != 'running':
        say('ok', f'{p["name"]} is already stopped')


def _check_workload_remove(conn, c, h, p, say):
    from . import security
    w = _workload(conn, h, p['runtime'], p['name'])
    say('note', 'the volumes or disks stay: nothing but the definition goes')
    if w:
        points = {(m.get('on') or {}).get('mount') for m in w.get('mounts') or []} - {None}
        held = [r for r in security.hold_rows(conn, h['name']) if r['status'] != 'released']
        if points and held:
            say('warn', f'it uses {", ".join(sorted(points))}, and {h["name"]} has retention holds: check they still cover what you keep')


def _check_container(conn, c, h, p, say):
    from . import security
    from .steps_workloads import parse_publish      # here, not at the top: steps_workloads loads after this module
    net = _net(conn, h)
    busy = {x['port'] for x in (net or {}).get('listeners') or []}
    ports, bad = parse_publish(p['publish'])
    if bad:
        say('warn', f'a published port is [address:][host-port:]container-port[/tcp|udp] ({", ".join(bad[:3])} is not), so it is not checked')
    for q in ports:
        port = int(q['published']) if q['published'] else None
        if port is not None and port in busy:
            say('crit', f'something already listens on {port} on {h["name"]}')
        if q['bind'] not in ('127.0.0.1', '::1'):
            what = port if port is not None else f'container port {q["target"]} on a host port the runtime picks'
            say('warn', f'publishes {what} to every network on {h["name"]}. ufw and firewalld do not stop this: add a firewall rule with hook "forward", or bind it to 127.0.0.1')
    held = {(r.get('snapshot') or '').split('@')[0] for r in security.hold_rows(conn, h['name']) if r['status'] != 'released'}
    for bind in filter(None, (p['binds'] or '').split(',')):
        src = bind.split(':')[0]
        where, fs = c.mount_at(src)
        if fs in ('nfs', 'nfs4', 'cifs', 'smb3'):
            say('warn', f'{src} is on a network filesystem ({where}): databases and locks on it often fail')
        if not any(d and (src == '/' + d or src.startswith('/' + d + '/') or src.startswith(d)) for d in held):
            say('note', f'nothing holds a snapshot of {src}: it has no retention hold')


def _check_vm(conn, c, h, p, say):
    if pvenode.refuse_on_node(conn, h, say):
        return
    where, _ = c.mount_at(p['disk'])
    if where:
        say('ok', f'its disk sits on {where}')
    say('note', 'its console listens on 127.0.0.1 only. Reach it through an SSH tunnel')
    if p['bridge']:
        say('warn', 'bridged: the host firewall does not see this guest\'s traffic')


def _check_zfs_rollback(conn, c, h, p, say):
    say('warn', 'destroys what was written since that snapshot, and every newer snapshot. Nothing of the current state is kept: '
                'zfs rollback -r would destroy a snapshot taken now as well, so copy it elsewhere first (zfs send) if it may be wanted')


# ── Ansible ─────────────────────────────────────────────────────────
def _helper_tasks() -> list[dict]:
    return [{'name': 'storageforge-fwrules', 'ansible.builtin.copy': {'dest': '/usr/local/sbin/storageforge-fwrules', 'mode': '0755', 'content': FWRULES}}]


def _rule_id(p: dict) -> str:
    import hashlib
    return hashlib.sha256(f'{p["action"]} {p["proto"]} {p["port"]} {p["source"] or "-"} {p["iface"] or "-"} {p["hook"] or "input"}'.encode()).hexdigest()[:12]


def _ansible_fw_rule(t):
    p = t['params']
    if p.get('rollback'):
        return changes.shell_task(t, 'echo "conflict: a rollback timer is not available from an Ansible export: leave the rollback empty" >&2; exit 1')
    args = ' '.join(shlex.quote(x) for x in (_rule_id(p), p['action'], p['proto'], p['port'], p['source'] or '-', p['iface'] or '-', p['hook'] or 'input'))
    if p['state'] == 'absent':
        body = f'if storageforge-fwrules has {args}; then storageforge-fwrules remove {args} && echo changed; fi'
    else:
        body = f'if ! storageforge-fwrules has {args}; then storageforge-fwrules ensure {args} && echo changed; fi'
    return _helper_tasks() + [changes.shell_task(t, 'export PATH=$PATH:/usr/local/sbin; ' + body)]


def _ansible_fw_fence(t):
    p = t['params']
    if p.get('rollback'):
        return changes.shell_task(t, 'echo "conflict: a rollback timer is not available from an Ansible export: leave the rollback empty" >&2; exit 1')
    ports = SERVICE_PORTS.get(p['service']) or p['ports']
    q = shlex.quote
    if p['state'] == 'absent':
        body = (f'if [ -r /etc/storageforge/firewall/fences/{q(p["name"])} ]; then storageforge-fwrules fence-del {q(p["name"])} && echo changed; fi')
    else:
        args = ' '.join(q(x) for x in (p['name'], ports, p['clients'], p['iface'] or '-'))
        body = f'if ! storageforge-fwrules fence-has {args}; then storageforge-fwrules fence-set {args} && echo changed; fi'
    return _helper_tasks() + [changes.shell_task(t, 'export PATH=$PATH:/usr/local/sbin; ' + body)]


def _ansible_bash(fn: str, args: tuple):
    """What has no good module: the same function the script runs, with the same report-first look at the host."""
    def render(t):
        q = shlex.quote
        p = t['params']
        call = ' '.join(q(w) for w in changes.words_of(p, args))
        body = changes.bash_fn(BASH, fn)
        # the network steps lean on these helpers, and a missing one would only look like "command not found, return 0"
        helpers = changes.bash_fn(BASH, 'net_manager', 'net_is_ssh_path', 'net_guard')
        if fn in ('t_wg_peer', 't_wg_interface'):     # the PostUp line that hands wg the kept preshared keys, and its program
            helpers += changes.bash_fn(BASH, 'wg_psk_hook', 'wg_psk_program', 'wg_route_sweep')
        # A rollback timer needs the storageforge-fwrules program: a playbook run refuses one instead of dropping it.
        fw = 'fw_arm() { [[ -n $1 ]] || return 0; conflict "a rollback timer is not available from an Ansible export: leave the rollback empty"; }; fw_tool() { :; }'
        fwprog = '/usr/local/sbin/storageforge-fwrules' if fn == 't_wg_forward' else '/bin/true'
        task = changes.shell_task(t, (pvenode.NOT_ON_PVE_BASH + '\n' + 'APPLY=1; STAMP=$(date +%Y%m%d-%H%M%S); ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { :; }\n'
                                         'act() { echo "changed: $*"; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }; later() { conflict "$*"; }; durable() { sync; }; FW=' + fwprog + '\n'
                                         + helpers + fw + '\n' + body + f'{fn} {call}\n'))
        return _helper_tasks() + [task] if fn == 't_wg_forward' else task
    return render


def _ansible_sysctl(t):
    p = t['params']
    return {'name': changes.title(t), 'ansible.posix.sysctl': {'name': p['key'], 'value': p['value'], 'sysctl_file': '/etc/sysctl.d/90-storageforge-plan.conf', 'state': 'present', 'reload': True}}


def _ansible_umask(t):
    return {'name': changes.title(t), 'ansible.builtin.copy': {'dest': '/etc/profile.d/storageforge-umask.sh', 'mode': '0644', 'content': f'umask {t["params"]["value"]}\n'}}


def _ansible_boolean(t):
    p = t['params']
    return {'name': changes.title(t), 'ansible.posix.seboolean': {'name': p['name'], 'state': p['value'] == 'on', 'persistent': True}}


def _ansible_relabel(t):
    p = t['params']
    return [{'name': changes.title(t), 'community.general.sefcontext': {'target': f'{p["path"]}(/.*)?', 'setype': p['type'], 'state': 'present'}},
            {'name': f'restorecon {p["path"]}', 'ansible.builtin.command': {'argv': ['restorecon', '-R', '--', p['path']]}}]


def _ansible_container(t):
    p = t['params']
    module = 'community.docker.docker_container' if p['runtime'] == 'docker' else 'containers.podman.podman_container'
    spec = {'name': p['name'], 'image': p['image'], 'state': 'started', 'restart_policy': p['restart'] or 'unless-stopped', 'labels': {'storageforge.managed': 'true'}}
    if p['publish']:
        spec['published_ports' if p['runtime'] == 'docker' else 'publish'] = p['publish'].split(',')
    if p['binds']:
        spec['volumes' if p['runtime'] == 'docker' else 'volume'] = p['binds'].split(',')
    if p['network']:
        spec['networks' if p['runtime'] == 'docker' else 'network'] = [{'name': p['network']}] if p['runtime'] == 'docker' else p['network']
    return {'name': changes.title(t), module: spec}


def _ansible_vm(t):
    p = t['params']
    net = f'bridge={p["bridge"]}' if p['bridge'] else f'network={p["network"] or "default"}'
    argv = ['virt-install', '--import', '--name', p['name'], '--disk', f'{p["disk"]},bus=virtio', '--vcpus', p['vcpus'] or '2', '--memory', p['ram_mb'] or '2048', '--network', f'{net},model=virtio',
            '--osinfo', p['os_variant'] or 'generic', '--graphics', 'spice,listen=127.0.0.1', '--noautoconsole']
    # a shell task, not a command one, so a Proxmox VE node can be refused before virt-install makes something Proxmox does not know of
    cmd = (pvenode.NOT_ON_PVE_BASH + '\nconflict() { echo "conflict: $*" >&2; exit 1; }\nnot_on_pve || exit 1\n' + shlex.join(argv) + '\n')
    return {'name': changes.title(t), 'ansible.builtin.shell': {'cmd': cmd, 'executable': '/bin/bash', 'creates': f'/etc/libvirt/qemu/{p["name"]}.xml'}}


# ── the registrations ───────────────────────────────────────────────
def _when(state, text):
    return f'Remove: {text}' if state == 'absent' else text


changes.register('fw-rule', {'group': 'Firewall', 'label': 'Firewall rule', 'fields': [
    ACTION, PROTO, F('port', 'port', 'Port or range', required=True, placeholder='445 or 8000-8100'), F('source', 'cidr', 'From (anywhere if empty)', placeholder='10.0.20.0/24'),
    F('iface', 'iface', 'Only on interface'), F('hook', 'choice', 'Traffic', options=['input', 'forward'], default='input'), F('state', 'choice', 'Add or remove', options=['present', 'absent'], default='present'), ROLLBACK],
    'help': 'Written in whichever firewall the host runs, so that firewall still lists it. Use forward for a port a container publishes: only that stops it.'},
    ('action', 'proto', 'port', 'source', 'iface', 'hook', 'state', 'rollback'),
    lambda p: _when(p['state'], f'{p["action"].capitalize()} {p["proto"]}/{p["port"]}' + (f' from {p["source"]}' if p['source'] else '') + (f' on {p["iface"]}' if p['iface'] else '') + (' for published ports' if p['hook'] == 'forward' else '')),
    _check_fw_rule, _ansible_fw_rule)

changes.register('fw-fence', {'group': 'Firewall', 'label': 'Fence a share to its clients', 'fields': [
    F('name', 'label', 'Fence name', required=True, placeholder='finance'), F('service', 'choice', 'What', options=['smb', 'nfs', 'iscsi', 'custom'], required=True),
    F('ports', 'ports', 'Ports, for custom', placeholder='445,139'), F('clients', 'cidrs', 'Clients allowed', placeholder='10.0.20.0/24,10.0.99.10/32'), F('iface', 'iface', 'Only on interface'),
    F('state', 'choice', 'Add or remove', options=['present', 'absent'], default='present'), ROLLBACK],
    'help': 'Everyone else is dropped on these ports, ahead of any other firewall, so a wrong firewall rule elsewhere cannot widen it. Loopback is never fenced.'},
    ('name', 'service', 'ports', 'clients', 'iface', 'state', 'rollback'),
    lambda p: _when(p['state'], f'Fence {p["service"]} ({p["name"]}) to {p["clients"] or "nobody"}' + (f' on {p["iface"]}' if p['iface'] else '')),
    _check_fw_fence, _ansible_fw_fence)

changes.register('net-bridge', {'group': 'Network', 'label': 'Create a bridge', 'fields': [
    F('name', 'iface', 'Bridge', required=True, placeholder='br0'), F('ports', 'word', 'Interfaces to put in it', placeholder='eth1'), F('address', 'cidr', 'Address', placeholder='10.0.5.1/24'), ROLLBACK],
    'help': 'With NetworkManager or systemd-networkd. Moving the interface the controller comes in on needs a rollback timer.'},
    ('name', 'ports', 'address', 'rollback'), lambda p: f'Create bridge {p["name"]}' + (f' over {p["ports"]}' if p['ports'] else ''), _check_net_bridge, _ansible_bash('t_net_bridge', ('name', 'ports', 'address', 'rollback')))

changes.register('net-vlan', {'group': 'Network', 'label': 'Create a VLAN', 'fields': [
    F('parent', 'iface', 'On interface', required=True), F('vlan_id', 'number', 'VLAN id', required=True), F('address', 'cidr', 'Address'), ROLLBACK]},
    ('parent', 'vlan_id', 'address', 'rollback'), lambda p: f'Create VLAN {p["vlan_id"]} on {p["parent"]}', _check_net_vlan, _ansible_bash('t_net_vlan', ('parent', 'vlan_id', 'address', 'rollback')))

changes.register('net-mtu', {'group': 'Network', 'label': 'Change MTU', 'fields': [F('iface', 'iface', 'Interface', required=True), F('mtu', 'number', 'MTU', required=True, placeholder='9000'), ROLLBACK]},
    ('iface', 'mtu', 'rollback'), lambda p: f'MTU {p["mtu"]} on {p["iface"]}', _check_net_mtu, _ansible_bash('t_net_mtu', ('iface', 'mtu', 'rollback')))

changes.register('sysctl-set', {'group': 'Hardening', 'label': 'Kernel setting', 'fields': [F('key', 'sysctl', 'Setting', required=True, placeholder='fs.protected_hardlinks'), F('value', 'word', 'Value', required=True, placeholder='1')]},
    ('key', 'value'), lambda p: f'Set {p["key"]} to {p["value"]}', _check_sysctl, _ansible_sysctl)

changes.register('sshd-option', {'group': 'Hardening', 'label': 'SSH server setting', 'fields': [F('key', 'choice', 'Setting', options=SSHD_KEYS, required=True), F('value', 'word', 'Value', required=True), ROLLBACK],
    'help': 'In sshd_config.d. sshd -t checks it, and a rejected change is put back.'},
    ('key', 'value', 'rollback'), lambda p: f'SSH: {p["key"]} {p["value"]}', _check_sshd, _ansible_bash('t_sshd_option', ('key', 'value', 'rollback')))

changes.register('umask-set', {'group': 'Hardening', 'label': 'Default umask', 'fields': [F('value', 'mode', 'Umask', required=True, placeholder='027')]},
    ('value',), lambda p: f'Default umask {p["value"]}', _check_nothing, _ansible_umask)

changes.register('selinux-boolean', {'group': 'Hardening', 'label': 'SELinux boolean', 'fields': [F('name', 'name', 'Boolean', required=True), F('value', 'choice', 'Value', options=['on', 'off'], required=True)]},
    ('name', 'value'), lambda p: f'SELinux {p["name"]} {p["value"]}', _check_selinux_boolean, _ansible_boolean)

changes.register('selinux-relabel', {'group': 'Hardening', 'label': 'SELinux label', 'fields': [F('path', 'path', 'Path', required=True), F('type', 'name', 'Type', required=True, placeholder='samba_share_t')],
    'help': 'Registers the type with semanage, so it survives a relabel, then runs restorecon.'},
    ('path', 'type'), lambda p: f'Label {p["path"]} {p["type"]}', _check_relabel, _ansible_relabel)

changes.register('apparmor-local', {'group': 'Hardening', 'label': 'AppArmor local rules', 'fields': [F('profile', 'name', 'Profile', required=True, placeholder='usr.sbin.smbd'), F('rules', 'lines', 'Rules', required=True, placeholder='/srv/pool/dataset/** rwk,')],
    'help': 'In /etc/apparmor.d/local, so a package update keeps them. Checked with apparmor_parser first.'},
    ('profile', 'rules'), lambda p: f'AppArmor rules for {p["profile"]}', _check_apparmor_local, _ansible_bash('t_apparmor_local', ('profile', 'rules')))

changes.register('mac-setup', {'group': 'Hardening', 'label': 'Set up host access control',
    'fields': [F('framework', 'choice', 'Framework', options=['apparmor', 'selinux', 'enforce'], required=True)]},
    ('framework',), lambda p: f'Set up {p["framework"]}', _check_nothing, _ansible_bash('t_mac_setup', ('framework',)))

changes.register('apparmor-mode', {'group': 'Hardening', 'label': 'AppArmor mode', 'fields': [F('profile', 'name', 'Profile', required=True), F('mode', 'choice', 'Mode', options=['enforce', 'complain'], required=True)]},
    ('profile', 'mode'), lambda p: f'AppArmor {p["profile"]} {p["mode"]}', _check_nothing, _ansible_bash('t_apparmor_mode', ('profile', 'mode')))

changes.register('chrony-nts', {'group': 'Hardening', 'label': 'NTS time sources', 'fields': [F('servers', 'word', 'Servers', required=True, placeholder='time.cloudflare.com,nts.netnod.se')],
    'help': 'What the clock guard asks for: time that cannot be forged in transit.'},
    ('servers',), lambda p: f'NTS time from {p["servers"]}', _check_nothing, _ansible_bash('t_chrony_nts', ('servers',)))

changes.register('wg-peer', {'group': 'Network', 'label': 'WireGuard peer', 'fields': [
    F('iface', 'iface', 'Interface', required=True, placeholder='wg0'), F('pubkey', 'wgkey', 'Public key', required=True), F('allowed', 'cidrs', 'Allowed addresses', placeholder='10.8.0.2/32'),
    F('state', 'choice', 'Add or revoke', options=['present', 'absent'], default='present'),
    F('endpoint', 'endpoint', 'Where to call it (if it can be called)', placeholder='10.0.0.5:51820'), F('keepalive', 'number', 'Keepalive, seconds (if it cannot call back)', placeholder='25'),
    F('psk', 'secret', 'Preshared key (a vault secret, sent with the plan)', placeholder='sfnet-psk-…', added=True)],
    'help': 'With no allowed addresses the peer is known and carries nothing. A peer already there with the right addresses is left alone, so an endpoint that has moved is not put back. '
            'A preshared key is mixed into the handshake against later decryption by a quantum computer: the plan sends it from the vault when it runs, and it is in no plan or script.'},
    ('iface', 'pubkey', 'allowed', 'state', 'endpoint', 'keepalive'), lambda p: _when(p['state'], f'WireGuard peer on {p["iface"]}: {p["pubkey"][:8]}…'), _check_wg,
    lambda t, conn=None: _ansible_bash('t_wg_peer', ('iface', 'pubkey', 'allowed', 'state', 'endpoint', 'keepalive', 'psk'))(t),
    # the preshared key's name is a seventh word only when there is one, so a plan saved before the field keeps its words and hash
    args_of=lambda conn, t: [str(t['params']['psk'])] if (t.get('params') or {}).get('psk') else [])


def _psk_heard(db, host, tasks, output):
    """After an apply on host: the SFNet pair keys its wg-peer steps said wg took (storageforge-psk-set NAME), kept as proof. Only
    those: nothing reads the proof of another peer's key (a Toolbox or WinBox wg-psk-*), so none is kept."""
    from . import sfnetwork
    names = {str(t['params'].get('psk')) for t in tasks if (t.get('params') or {}).get('psk') and t['params'].get('state') != 'absent'
             and str(t['params']['psk']).startswith('sfnet-psk-')}
    if names:
        sfnetwork.record_installs(db, host, names, output)


changes.EXTRA['wg-peer']['on_output'] = _psk_heard

changes.register('wg-interface', {'group': 'Network', 'label': 'WireGuard interface', 'fields': [
    F('iface', 'iface', 'Interface', required=True, placeholder='sf0'), F('address', 'cidr', 'This host\'s address and range', required=True, placeholder='10.203.0.2/20'),
    F('port', 'port', 'UDP port', required=True, placeholder='51903'), F('state', 'choice', 'Make or remove', options=['present', 'absent'], default='present')],
    'help': 'Makes the interface and its key pair on the host. The private key never leaves the host. An interface the controller did not make is left alone.'},
    ('iface', 'address', 'port', 'state'), lambda p: _when(p['state'], f'WireGuard interface {p["iface"]} at {p["address"]}'), _check_wg_interface,
    _ansible_bash('t_wg_interface', ('iface', 'address', 'port', 'state')))

changes.register('wg-rotate', {'group': 'Network', 'label': 'WireGuard key rotation', 'fields': [
    F('iface', 'iface', 'Interface', required=True, placeholder='sf0'), F('phase', 'choice', 'Half', options=['prepare', 'switch', 'cancel'], required=True),
    F('pubkey', 'wgkey', 'The new public key (to switch)')],
    'help': 'Prepare makes a second key pair on the host, beside the one in use. Switch starts using it, once every peer knows it. The private keys never leave the host.'},
    ('iface', 'phase', 'pubkey'), lambda p: {'prepare': f'Make the next key of {p["iface"]}', 'switch': f'Switch {p["iface"]} to its next key', 'cancel': f'Remove the next key of {p["iface"]}'}.get(p['phase'], f'Rotate the key of {p["iface"]}'),
    _check_wg_rotate, _ansible_bash('t_wg_rotate', ('iface', 'phase', 'pubkey')))

changes.register('wg-forward', {'group': 'Network', 'label': 'WireGuard hub forwarding', 'fields': [
    F('iface', 'iface', 'Interface', required=True, placeholder='sf0'),
    F('range', 'cidr', 'Network range', required=True, placeholder='10.203.0.0/20'),
    F('state', 'choice', 'Enable or remove', options=['present', 'absent'], default='present')]},
    ('iface', 'range', 'state'), lambda p: f'WireGuard hub forwarding on {p["iface"]}' if p.get('state') != 'absent' else f'Remove hub forwarding on {p["iface"]}',
    _check_wg_forward, _ansible_bash('t_wg_forward', ('iface', 'range', 'state')))

changes.register('workload-action', {'group': 'Workloads', 'label': 'Start, stop or snapshot', 'fields': [
    F('runtime', 'choice', 'Runtime', options=ACTION_RUNTIMES, required=True), F('name', 'name', 'Name', required=True), F('action', 'choice', 'Action', options=['start', 'stop', 'restart', 'force-off', 'snapshot'], required=True)]},
    ('runtime', 'name', 'action'), lambda p: f'{p["action"].capitalize()} {p["runtime"]} {p["name"]}', _check_workload_action, _ansible_bash('t_workload_action', ('runtime', 'name', 'action')))

changes.register('workload-remove', {'group': 'Workloads', 'label': 'Remove a workload', 'destructive': True, 'confirm_of': 'name', 'confirm_on_save': True, 'fields': [
    F('runtime', 'choice', 'Runtime', options=REMOVE_RUNTIMES, required=True), F('name', 'name', 'Name', required=True),
    F('confirm', 'confirm', 'Type its name again to confirm', added=True)],
    'help': 'Takes away the container or VM definition. Volumes and disks stay.'},
    ('runtime', 'name'), lambda p: f'Remove {p["runtime"]} {p["name"]}', _check_workload_remove, _ansible_bash('t_workload_remove', ('runtime', 'name')))

changes.register('container', {'group': 'Workloads', 'label': 'Run a container', 'fields': [
    F('runtime', 'choice', 'Runtime', options=['docker', 'podman'], required=True), F('name', 'name', 'Name', required=True), F('image', 'image', 'Image', required=True, placeholder='docker.io/library/nginx:1.27'),
    F('publish', 'publish', 'Ports to publish', placeholder='127.0.0.1:8080:80/tcp'), F('binds', 'binds', 'Folders to mount', placeholder='/tank/app:/data:Z'), F('restart', 'choice', 'Restart', options=['', 'no', 'always', 'unless-stopped', 'on-failure'], default=''),
    F('network', 'name', 'Network')]},
    ('runtime', 'name', 'image', 'publish', 'binds', 'restart', 'network'), lambda p: f'Run {p["image"]} as {p["name"]} on {p["runtime"]}', _check_container, _ansible_container)

changes.register('container-replace', {'group': 'Workloads', 'label': 'Replace a container', 'destructive': True, 'confirm_of': 'name', 'fields': [
    F('runtime', 'choice', 'Runtime', options=['docker', 'podman'], required=True), F('name', 'name', 'Name', required=True), F('image', 'image', 'Image', required=True, placeholder='docker.io/library/nginx:1.27'),
    F('publish', 'publish', 'Ports to publish', placeholder='127.0.0.1:8080:80/tcp'), F('binds', 'binds', 'Folders to mount', placeholder='/tank/app:/data:Z'), F('restart', 'choice', 'Restart', options=['', 'no', 'always', 'unless-stopped', 'on-failure'], default=''),
    F('network', 'name', 'Network'), F('confirm', 'confirm', 'Type its name again to confirm')],
    'help': 'Stops and removes an existing container whose image differs, then starts the designed image in its place. Volumes and bind mounts stay.'},
    ('runtime', 'name', 'image', 'publish', 'binds', 'restart', 'network'), lambda p: f'Replace {p["name"]} with {p["image"]} on {p["runtime"]}', _check_container,
    _ansible_bash('t_container_replace', ('runtime', 'name', 'image', 'publish', 'binds', 'restart', 'network')))

changes.register('vm', {'group': 'Workloads', 'label': 'Define a VM from a disk', 'fields': [
    F('name', 'name', 'Name', required=True), F('disk', 'path', 'Disk image', required=True), F('vcpus', 'number', 'vCPUs', placeholder='2'), F('ram_mb', 'number', 'Memory, MiB', placeholder='2048'),
    F('network', 'name', 'libvirt network', placeholder='default'), F('os_variant', 'name', 'OS variant', placeholder='debian13'), F('bridge', 'iface', 'Or a bridge')],
    'help': 'virt-install --import, with the console on loopback. For a new VM from a cloud image, use Create a VM from a cloud image.'},
    ('name', 'disk', 'vcpus', 'ram_mb', 'network', 'os_variant', 'bridge'), lambda p: f'VM {p["name"]} from {p["disk"]}', _check_vm, _ansible_vm)

changes.register('zfs-rollback', {'group': 'ZFS', 'label': 'Roll back to a snapshot', 'destructive': True, 'confirm_of': 'snapshot', 'confirm_on_save': True, 'fields': [
    F('dataset', 'dataset', 'Dataset', required=True), F('snapshot', 'name', 'Snapshot', required=True), F('confirm', 'confirm', 'Type the snapshot again to confirm', added=True)]},
    ('dataset', 'snapshot'), lambda p: f'Roll {p["dataset"]} back to @{p["snapshot"]}', _check_zfs_rollback, _ansible_bash('t_zfs_rollback', ('dataset', 'snapshot')))

# ── sfnet-directory: the signed SFNet directory, copied to a member ──
# A roaming peer pulls the signed directory with the script GET /api/sfnet/directory?script=1 gives (sfnet.mirror_pull_script). This
# step gives each member a copy at /var/lib/storageforge-sfnet/directory.json, in the form the controller publishes it: the peer's
# own script falls back on it, and a member that serves the file over HTTP is a mirror. The record comes from the controller when the
# script is written (args_of), so a plan saved last week writes today's directory. It is checked against the signing key before it is
# written where ssh-keygen is there, and against the signing key's ML-DSA-87 twin where it was signed with one and this openssl can
# (3.5 or later; else the step says it was not checked, as storageforge-run does with pq_signatures=preferred). That is sticky: after
# its first ML-DSA check a member keeps a marker ($d/pq_required) and from then on refuses a directory it cannot check, and a member
# the controller knows can check (its deploy runner reported an openssl that verifies ML-DSA-87) is sent "required" from the start.
# An older directory never replaces a newer one. With relay paths in the directory, the step also writes the path probe's steer file
# (ringpath.STEER_FILE) the controller derived from them for this member (sfnetwork.steer_file_of), and only once the ML-DSA-87
# signature of the payload it was derived from verified here: a member at a fixed endpoint has no pull timer to write it.
# It holds no apostrophe, as no change-plan text may.
SFNET_DIR_BASH = pqsign.BASH_VERIFY + (r"""
t_sfnet_directory() { local state=${1:-present} rec=${2:-} payload=${3:-} sig=${4:-} signer=${5:-} seq=${6:-} pq=${7:-} req=${8:-} steer=${9:-} d=${SFNET_STATE:-/var/lib/storageforge-sfnet} sf=${SFNET_STEER:-@STEER@} w have why checked= same=
  if [[ $state == absent ]]; then
    [[ -e $d/directory.json ]] || { ok "there is no copy of the signed directory here"; return 0; }
    act "remove $d/directory.json" && try rm -f -- "$d/directory.json" && ok "removed the copy of the signed directory"
    return 0
  fi
  if [[ -z $rec || -z $payload || -z $sig || ! $seq =~ ^[0-9]+$ ]]; then conflict "there is no signed SFNet directory yet: sign it on the storage network page"; return 0; fi
  have=$(cat -- "$d/seq" 2>/dev/null || true); [[ $have =~ ^[0-9]+$ ]] || have=0
  if ((have > seq)); then ok "holds a newer signed directory (seq $have) than this plan brings (seq $seq): left as it is"; return 0; fi
  # the steer file is as it should be when there is none to write, or it is there with these bytes
  same=1; [[ -n $steer ]] && { printf "%s" "$steer" | base64 -d 2>/dev/null | cmp -s - "$sf" || same=0; }
  if ((have == seq && same)) && [[ -f $d/directory.json ]]; then ok "holds the signed directory, seq $seq"; return 0; fi
  [[ -e $d/pq_required ]] && req=required
  if [[ $req == required && -z $pq ]]; then
    conflict "this member requires the post-quantum (ML-DSA-87) signature, and the directory this plan brings has none: sign the directory again"; return 0
  fi
  if ((have == seq)) && [[ -f $d/directory.json ]]; then act "write the steer file of the path probe from the signed directory, seq $seq, to $sf" || return 0
  else act "write the signed directory, seq $seq, to $d/directory.json${steer:+, and the steer file of the path probe to $sf}" || return 0; fi
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! { printf "%s" "$rec" | base64 -d >"$w/rec" && printf "%s" "$payload" | base64 -d >"$w/payload" && printf "%s" "$sig" | base64 -d >"$w/sig"; }; then
    rm -rf -- "$w"; conflict "the signed directory did not decode: nothing is written"; return 0
  fi
  if ! why=$(sf_sig_split "$w/sig" "$w"); then
    rm -rf -- "$w"; conflict "the signature text of the directory $why: nothing is written"; return 0
  fi
  if command -v ssh-keygen >/dev/null; then
    printf "sfnet %s\n" "$signer" >"$w/allowed"
    if ! ssh-keygen -Y verify -f "$w/allowed" -I sfnet -n storageforge-sfnet-directory -s "$w/sig.ssh" <"$w/payload" >/dev/null 2>&1; then
      rm -rf -- "$w"; conflict "the directory does not verify with the controller signing key: nothing is written"; return 0
    fi
  else info "ssh-keygen is not here, so the copy is not checked on this host: a roaming peer checks it when it reads it"; fi
  if [[ -n $pq ]]; then
    printf "%s\n" "$pq" >"$w/pq.pub"
    why=$(sf_mldsa_verify "$w/sig" "$w/payload" "$w/pq.pub" storageforge-sfnet-directory "$w")
    case $? in
      0) checked=yes ;;
      2) if [[ $req == required ]]; then
           rm -rf -- "$w"; conflict "openssl here cannot verify ML-DSA-87 (OpenSSL 3.5 or later can), and this member requires the post-quantum signature (it checked one before, or the controller knows its openssl could): nothing is written"; return 0
         fi
         info "openssl here cannot verify ML-DSA-87 (OpenSSL 3.5 or later can), so the post-quantum signature is not checked on this host" ;;
      *) rm -rf -- "$w"; conflict "the post-quantum (ML-DSA-87) signature of the directory ${why:-does not verify}: nothing is written"; return 0 ;;
    esac
  fi
  if mkdir -p -- "$d" && cp -- "$w/rec" "$d/.directory.json.part" && chmod 0644 -- "$d/.directory.json.part" && mv -f -- "$d/.directory.json.part" "$d/directory.json" \
     && printf "%s\n" "$seq" >"$d/seq"; then ok "$d/directory.json holds the signed directory, seq $seq"
    if [[ -n $checked && ! -e $d/pq_required ]]; then
      printf "%s\n" "this member checked an ML-DSA-87 signature: from now on it takes no directory it cannot check" >"$d/pq_required" || info "could not write $d/pq_required"
    fi
    if [[ -n $steer && -z $checked ]]; then
      conflict "the relay paths are not taken: their post-quantum (ML-DSA-87) signature was not checked here, so no steer file is written"
    elif [[ -n $steer ]]; then
      printf "%s" "$steer" | base64 -d >"$w/steer" 2>/dev/null
      if ! grep -qx "seq $seq" "$w/steer"; then conflict "the steer file is not of this directory: it is not written"
      elif mkdir -p -- "$(dirname -- "$sf")" && cp -- "$w/steer" "$sf.part" && chmod 0644 -- "$sf.part" && mv -f -- "$sf.part" "$sf"; then
        ok "$sf steers $(grep -c "^path " "$w/steer") pair(s) by the signed paths, seq $seq"
      else rm -f -- "$sf.part"; conflict "could not write $sf"; fi
    fi
  else rm -f -- "$d/.directory.json.part"; conflict "could not write $d/directory.json"; fi
  rm -rf -- "$w"
}
""").replace("@STEER@", ringpath.STEER_FILE)


def _sfnet_directory_args(conn, t) -> list[str]:
    """The published record, the signed text and its signature (each base64, as one word each), the signer key, the seq, the
    signer's ML-DSA-87 twin (base64 of its raw key, empty for a directory signed before it), and "required" where the host's deploy
    runner last said its openssl verifies ML-DSA-87: all public, read from the controller when the script is written."""
    import base64
    import json
    from . import sfnetwork
    rec = sfnetwork.cached_directory(conn) if conn is not None else None
    if not rec or not rec.get('directory_json') or not rec.get('signature'):
        return ['', '', '', '', '', '', '', '']
    b64 = lambda text: base64.b64encode(text.encode()).decode()
    public = {'directory_json': rec['directory_json'], 'signature': rec['signature'], 'namespace': rec.get('namespace')}
    from .deploy import canonical
    row = pqsign.pinned(conn, 'deploy', canonical(conn, str(t.get('host') or ''))) if rec.get('signer_mldsa87') and t.get('host') else None
    required = 'required' if row and row.get('mldsa_capable') else ''      # its runner's openssl verifies ML-DSA-87 (deploy.record_run_pq)
    doc = sfnetwork.signed_paths(conn)
    steer = b64(sfnetwork.steer_file_of(doc, str(t['host']))) if doc is not None and t.get('host') and rec.get('signer_mldsa87') else ''
    return [b64(json.dumps(public)), b64(rec['directory_json']), b64(rec['signature']), ' '.join(str(rec.get('signer_public') or '').split()[:2]),
            str(int(rec['directory']['seq'])), pqsign.public_b64(rec['signer_mldsa87']) if rec.get('signer_mldsa87') else '', required, steer]


def _check_sfnet_directory(conn, c, h, p, say):
    from . import sfnetwork
    if p.get('state') == 'absent':
        say('note', 'removes the copy of the signed directory')
        return
    rec = sfnetwork.cached_directory(conn)
    if not rec:
        say('crit', 'there is no signed SFNet directory yet: sign it on the storage network page')
        return
    say('note', f'writes the signed directory as it is when the plan runs (now seq {rec["directory"]["seq"]}) to /var/lib/storageforge-sfnet/directory.json, '
                'checked against the signing key where ssh-keygen is there, and against its ML-DSA-87 twin where openssl can (3.5 or later). '
                'A member that checked the ML-DSA-87 signature once, or whose openssl the controller knows can, refuses a copy it cannot check. '
                'A newer copy on the host is left as it is. With relay paths in it, the path probe\'s steer file for the pairs this host calls '
                f'is written to {ringpath.STEER_FILE}, only where the ML-DSA-87 signature was checked')


def _ansible_sfnet_directory(t, conn=None):
    head = ('APPLY=1; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { echo "info: $*"; }; act() { echo "changed: $*"; }; '
            'try() { "$@" || { conflict "failed: $*"; return 1; }; }\n')
    words = changes.words_of(t['params'], ('state',)) + _sfnet_directory_args(conn, t)
    return changes.shell_task(t, head + SFNET_DIR_BASH + '\nt_sfnet_directory ' + ' '.join(shlex.quote(w) for w in words) + '\n')


changes.register('sfnet-directory', {'group': 'Network', 'label': 'SFNet signed directory', 'fields': [
    F('state', 'choice', 'Write or remove', options=['present', 'absent'], default='present')],
    'help': 'Copies the signed directory of the storage network to the host, where a roaming peer falls back on it and a member can serve it as a mirror.'},
    ('state',), lambda p: _when(p['state'], 'SFNet signed directory'), _check_sfnet_directory, _ansible_sfnet_directory, args_of=_sfnet_directory_args)

# ── sfnet-roam: pull script and systemd timer for roaming members (reachable=False, no endpoint) ──
# Installs /usr/local/sbin/storageforge-sfnet-pull and storageforge-sfnet-pull.{service,timer}, preserving the sticky
# /var/lib/storageforge-sfnet/pq_required marker. Contains no apostrophes, as no change-plan text may.
SFNET_ROAM_BASH = r"""
t_sfnet_roam() { local state=${1:-present} interval=${2:-5min} scriptb64=${3:-} bin=${SFNET_PULL_BIN:-/usr/local/sbin/storageforge-sfnet-pull} udir=${SF_UNIT_DIR:-/etc/systemd/system} svc=storageforge-sfnet-pull.service tmr=storageforge-sfnet-pull.timer w
  if [[ $state == absent ]]; then
    if [[ ! -e $bin && ! -e $udir/$svc && ! -e $udir/$tmr ]]; then ok "no SFNet roaming pull timer is installed here"; return 0; fi
    act "stop $tmr and remove $bin and its systemd units (sticky pq_required marker stays)" || return 0
    if command -v systemctl >/dev/null; then
      systemctl disable --now "$tmr" >/dev/null 2>&1 || true
    fi
    rm -f -- "$bin" "$udir/$svc" "$udir/$tmr"
    if command -v systemctl >/dev/null; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    ok "removed SFNet roaming pull script and timer"
    return 0
  fi
  if [[ -z $scriptb64 ]]; then conflict "there is no signed SFNet directory or mirror URL: sign the directory and set report_url or pass url"; return 0; fi
  if [[ ! $interval =~ ^[1-9][0-9]{0,3}(s|min|h)$ ]]; then conflict "interval must be like 60s, 5min or 1h"; return 0; fi
  command -v systemctl >/dev/null || { conflict "systemctl is not installed here: this step installs a systemd timer"; return 0; }
  act "install $bin and enable $tmr (every $interval)" || return 0
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! printf "%s" "$scriptb64" | base64 -d >"$w/pull.sh"; then
    rm -rf -- "$w"; conflict "the pull script did not decode"; return 0
  fi
  if ! bash -n "$w/pull.sh" >/dev/null 2>&1; then
    rm -rf -- "$w"; conflict "the pull script failed bash syntax check"; return 0
  fi
  mkdir -p -- "$(dirname "$bin")" "$udir" || { rm -rf -- "$w"; conflict "could not create target directories"; return 0; }
  if ! { cp -- "$w/pull.sh" "$bin.part" && chmod 0755 -- "$bin.part" && mv -f -- "$bin.part" "$bin"; }; then
    rm -rf -- "$w" "$bin.part"; conflict "could not write $bin"; return 0
  fi
  rm -rf -- "$w"
  cat >"$udir/$svc.part" <<EOF
[Unit]
Description=Pull signed StorageForge SFNet directory
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$bin
EOF
  cat >"$udir/$tmr.part" <<EOF
[Unit]
Description=Periodically pull signed StorageForge SFNet directory

[Timer]
OnBootSec=1min
OnUnitActiveSec=$interval
Persistent=true

[Install]
WantedBy=timers.target
EOF
  mv -f -- "$udir/$svc.part" "$udir/$svc" && mv -f -- "$udir/$tmr.part" "$udir/$tmr" || { conflict "could not write systemd units in $udir"; return 0; }
  systemctl daemon-reload >/dev/null 2>&1 || true
  if ! systemctl enable --now "$tmr" >/dev/null 2>&1; then
    conflict "could not enable $tmr"; return 0
  fi
  ok "installed $bin and enabled $tmr (every $interval)"
}
"""

_ROAM_INTERVAL = re.compile(r'[1-9][0-9]{0,3}(s|min|h)')


def _sfnet_roam_args(conn, t) -> list[str]:
    """The pull script (base64) pinned with both signing halves and require_pq when the host's deploy runner verified ML-DSA-87."""
    import base64
    from . import alerts, sfnet, sfnetwork
    p = t['params']
    if p.get('state') == 'absent' or conn is None:
        return ['']
    rec = sfnetwork.cached_directory(conn)
    if not rec or not rec.get('signer_public'):
        return ['']
    from .deploy import canonical
    row = pqsign.pinned(conn, 'deploy', canonical(conn, str(t.get('host') or ''))) if rec.get('signer_mldsa87') and t.get('host') else None
    require_pq = bool(row and row.get('mldsa_capable'))
    try:
        script = sfnet.directory_pull_script(
            rec,
            url=(p.get('url') or '').strip() or None,
            base_url=alerts.settings(conn).get('report_url'),
            require_pq=require_pq,
        )
    except (sfnet.NetworkError, ValueError):
        return ['']
    return [base64.b64encode(script.encode()).decode()]


def _check_sfnet_roam(conn, c, h, p, say):
    from . import alerts, sfnet, sfnetwork
    if p.get('state') == 'absent':
        say('note', 'stops storageforge-sfnet-pull.timer and removes /usr/local/sbin/storageforge-sfnet-pull and its systemd units (the sticky pq_required marker stays)')
        return
    interval = (p.get('interval') or '5min').strip()
    if not _ROAM_INTERVAL.fullmatch(interval):
        say('crit', 'interval must be like 60s, 5min or 1h')
    url = (p.get('url') or '').strip()
    if url and not sfnet.MIRROR_URL.fullmatch(url):
        say('crit', 'a mirror is an http:// or https:// URL')
    if not url and not (alerts.settings(conn).get('report_url') or '').strip():
        say('crit', 'give a directory URL or set report_url in Settings')
    rec = sfnetwork.cached_directory(conn)
    if not rec:
        say('crit', 'there is no signed SFNet directory yet: sign it on the storage network page or with sfnet directory sign')
        return
    net = sfnetwork.load(conn)
    if net:
        mem = next((m for m in net.get('members') or [] if m.get('host') == h['name']), None)
        if mem and mem.get('endpoint'):
            say('warn', f'{h["name"]} has a fixed endpoint ({mem["endpoint"]}): sfnet-roam is meant for roaming members with no endpoint (reachable=False)')
    say('note', f'installs /usr/local/sbin/storageforge-sfnet-pull and enables storageforge-sfnet-pull.timer (every {interval}), pinning the controller signing key and its ML-DSA-87 twin')


def _ansible_sfnet_roam(t, conn=None):
    head = ('APPLY=1; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { echo "info: $*"; }; act() { echo "changed: $*"; }; '
            'try() { "$@" || { conflict "failed: $*"; return 1; }; }\n')
    words = changes.words_of(t['params'], ('state', 'interval')) + _sfnet_roam_args(conn, t)
    return changes.shell_task(t, head + SFNET_ROAM_BASH + '\nt_sfnet_roam ' + ' '.join(shlex.quote(w) for w in words) + '\n')


changes.register('sfnet-roam', {'group': 'Network', 'label': 'SFNet roaming pull timer', 'fields': [
    F('state', 'choice', 'Install or remove', options=['present', 'absent'], default='present'),
    F('interval', 'text', 'Pull interval', default='5min', placeholder='5min'),
    F('url', 'text', 'Directory URL (optional, defaults to report_url/sfnet/directory.json)', placeholder='https://controller.example/sfnet/directory.json')],
    'help': 'Installs /usr/local/sbin/storageforge-sfnet-pull and a systemd timer on roaming SFNet members (members with no endpoint / reachable=False).'},
    ('state', 'interval'), lambda p: _when(p['state'], 'SFNet roaming pull timer'), _check_sfnet_roam, _ansible_sfnet_roam, args_of=_sfnet_roam_args)

changes.EXTRA_BASH[:] = [BASH, SFNET_DIR_BASH, SFNET_ROAM_BASH]
