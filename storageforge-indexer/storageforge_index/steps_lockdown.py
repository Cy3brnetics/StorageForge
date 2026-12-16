"""The mgmt-lockdown step: SSH and the administration panels answer only over the storage network (lockdown.py).

    observe  loads table inet storageforge_lockdown: on any interface but the network's, and from no exempted source or interface, a
             new connection to a locked port is logged (prefix "sf-lockdown ", at most 10 a minute) and counted per port, and let
             through. Nothing is dropped. The reading turns the counters and the log into "would have been cut" per source and port.
    enforce  the same table, and the drop: in its input chain, and in a forward chain for a Docker-published panel (a connection
             DNATed from a locked port, ct original proto-dst). With the lifeline on (the default) the table holds its one rule,
             ahead of the drop, and the host gets storageforge-lifeline and its timer, which open that rule when the controller has
             been gone for the configured minutes (lockdown.py). The confirm is not the plain one: changes.py runs
             lockdown.confirm_sequence over the storage network alone, with the negative test from the controller's LAN address.
    absent   takes the table away.

The table is written by the controller from the step's own fields when the script is written (args_of), and travels as base64 with
its SHA-256; the host checks both and has nft read it (`lock-check`) before anything is armed. It goes in through storageforge-fwrules
(`lock-set`, undone by `lock-back`) under the lockdown's own rollback unit, sf-lock-rollback, so a lockdown and a change of the storage
network rules in one window undo apart; boot undoes an unconfirmed one and loads lockdown.nft again after it. sshd is not touched.

A step without its rollback timer is refused three times, as sfnet-rules is: when the plan is saved (VALIDATE), by the plan check
(crit), and by the script on the host. The preconditions (lockdown.preflight) are crits of the plan check and refusals of
lockdown.plan, and so are the order rules of an enforce (the canary first and alone, batches of at most 3, hypervisors after their
guests); the host script refuses what the host can tell itself: no timer, an interface name out of shape, a table that does not
decode, an observe table with a drop or an enforce table without one, a lifeline rule that opens more than SSH from single
addresses, the storage network rules not loaded, and its lockdown unit still armed. No Ansible: a playbook has no rollback timer.
"""
from __future__ import annotations

import base64
import hashlib
import re
import time

from . import changes, lockdown
from .changes import F
from .steps_infra import ROLLBACK
from .steps_sfnetrules import RIGHT_ROLLBACK

# the exemptions field: lines of 'CIDR|iface:NAME PORTS|* WHY'. This only bounds it (linear, no line structure: a regex of the whole
# grammar backtracks without end on a hostile value); _validate parses each line whole with lockdown.parse_exempt_lines
changes.CHECKS['exemptlines'] = re.compile(r'[^\0]{0,8000}')
changes.CHECKS['lifelinefrom'] = re.compile(r'[0-9A-Fa-f.:, ]{0,2000}')

# what confirms the lockdown's unit of an observe on the second signed run. An enforce takes lockdown.confirm_sequence instead.
LOCK_CONFIRM_SCRIPT = ('#!/usr/bin/env bash\n# Written by StorageForge. Reaching the host to run this is the proof the lockdown did not cut it off.\n'
                       'set -u\n/usr/local/sbin/storageforge-fwrules confirm sf-lock-rollback\n')

# the host-local lifeline (lockdown.py): one check a minute, by its timer. No apostrophes: it travels in the change script.
LIFELINE_PROGRAM = r"""#!/usr/bin/env bash
# storageforge-lifeline: written by StorageForge. Run every minute by its timer on a host under lockdown (lockdown.py).
# When the controller has had no handshake on this host for the minutes its configuration says (under its key or its next one: a
# path through a relay still handshakes with the controller key), or the private network interface has been gone that long, it
# opens the lockdown table lifeline rule: SSH from the controller
# LAN addresses and the break-glass addresses written into the table, and nothing else. It only ever adds "tcp" to the table set
# "lifeline", which that one rule matches on, so it cannot open a panel, another port or another source. It writes
# /var/lib/storageforge/lockdown-lifeline.json and logs; the controller reads it as a finding. It closes 10 minutes after a
# controller key handshakes again, keeping the last one beside it. A host with no lifeline set in its table (observe, absent, lifeline off)
# is left as it is.
#   storageforge-lifeline [run]   one check (the timer)
#   storageforge-lifeline status  the open file, if any
set -u
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CONF=${SF_LIFELINE_CONF:-/etc/storageforge/lifeline.conf}
MARK=${SF_LIFELINE_FILE:-/var/lib/storageforge/lockdown-lifeline.json}
LAST=${MARK%.json}.last.json
WATCH=${MARK%.json}.watch
GONE=${MARK%.json}.gone
TABLE=storageforge_lockdown
SET=lifeline
KEY_RE="^[A-Za-z0-9+/]{43}=$"

say() { logger -t storageforge-lifeline "$*" 2>/dev/null || true; printf "storageforge-lifeline: %s\n" "$*" >&2; }
field() { sed -n "s/.*\"$1\":\([0-9][0-9]*\).*/\1/p" "$2" 2>/dev/null | head -n 1; }
word() { sed -n "s/.*\"$1\":\"\([a-z-]*\)\".*/\1/p" "$2" 2>/dev/null | head -n 1; }
write() { # file opened_at reason fresh_since closed_at
  mkdir -p -- "${1%/*}"
  printf "{\"format\":1,\"opened_at\":%s,\"reason\":\"%s\",\"fresh_since\":%s,\"closed_at\":%s}\n" "$2" "$3" "${4:-null}" "${5:-null}" >"$1.part" \
    && chmod 0644 -- "$1.part" && mv -f -- "$1.part" "$1"
}
shut() { # reason: the rule closed, the file kept beside it as the last one
  local o r; o=$(field opened_at "$MARK"); r=$(word reason "$MARK")
  nft flush set inet "$TABLE" "$SET" 2>/dev/null || true
  write "$LAST" "${o:-0}" "${r:-unknown}" "" "$NOW"
  rm -f -- "$MARK"
  say "lifeline closed ($1)"; echo "LIFELINE closed"
}

run() {
  local iface= ckey= caddr= nkey= minutes=30 close=10 fresh=180 k a b hs ctl=0 since since_c gone lost=0 reason= present=1 f
  NOW=${SF_LIFELINE_NOW:-$(date +%s)}
  [[ -r $CONF ]] || return 0
  while read -r k a b; do
    case $k in
      iface) [[ $a =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ ]] && iface=$a ;;
      controller) [[ $a =~ $KEY_RE && $b =~ ^[0-9a-fA-F.:]{2,45}$ ]] && { ckey=$a; caddr=$b; } ;;
      next) [[ $a =~ $KEY_RE ]] && nkey=$a ;;
      minutes) [[ $a =~ ^[1-9][0-9]{0,3}$ ]] && minutes=$a ;;
      close) [[ $a =~ ^[1-9][0-9]{0,3}$ ]] && close=$a ;;
      fresh) [[ $a =~ ^[1-9][0-9]{0,4}$ ]] && fresh=$a ;;
    esac
  done <"$CONF"
  [[ -n $iface && -n $ckey ]] || { say "the configuration needs iface and controller"; return 1; }
  if ! nft list set inet "$TABLE" "$SET" >/dev/null 2>&1; then
    # no lifeline in the table loaded now: nothing to open, and an open one is over
    [[ -e $MARK ]] && shut "the lockdown table has no lifeline now"
    rm -f -- "$WATCH" "$GONE"
    return 0
  fi
  # watched since: a handshake that never happened counts from the first check, not from 1970
  [[ -r $WATCH ]] || { mkdir -p -- "${WATCH%/*}" && printf "%s\n" "$NOW" >"$WATCH"; }
  since=$(head -n 1 "$WATCH" 2>/dev/null); [[ $since =~ ^[0-9]+$ ]] || since=$NOW
  if ip link show dev "$iface" >/dev/null 2>&1; then
    # a ping over the tunnel makes WireGuard shake hands when the pair works, so an idle pair is not taken for a dead one
    ping -n -c 1 -W 2 "$caddr" >/dev/null 2>&1 || true
    rm -f -- "$GONE"
    while read -r k hs; do
      [[ $hs =~ ^[0-9]+$ ]] || continue
      if [[ $k == "$ckey" || ( -n $nkey && $k == "$nkey" ) ]]; then (( hs > ctl )) && ctl=$hs; fi
    done < <("${SF_WG:-wg}" show "$iface" latest-handshakes 2>/dev/null)
    (( ctl > since )) && since_c=$ctl || since_c=$since
    if (( NOW - since_c >= minutes * 60 )); then
      lost=1 reason=no-handshake
    fi
  else
    # gone: the same wait, counted from when it was first seen gone (a restart of the interface is no outage)
    present=0
    [[ -r $GONE ]] || printf "%s\n" "$NOW" >"$GONE"
    gone=$(head -n 1 "$GONE" 2>/dev/null); [[ $gone =~ ^[0-9]+$ ]] || gone=$NOW
    if (( NOW - gone >= minutes * 60 )); then lost=1 reason=no-interface; fi
  fi
  if [[ ! -e $MARK ]]; then
    if (( lost )); then
      nft add element inet "$TABLE" "$SET" "{ tcp }" || { say "could not open the lifeline"; return 1; }
      write "$MARK" "$NOW" "$reason" "" ""
      say "lifeline open ($reason): SSH answers the controller LAN addresses and the break-glass addresses"
      echo "LIFELINE open $reason"
    fi
    return 0
  fi
  # open: keep the rule open (a boot or a rollback loads the table again with the set empty), and close it once the handshakes
  # have been back for the close minutes
  nft add element inet "$TABLE" "$SET" "{ tcp }" 2>/dev/null || true
  if (( present )) && (( ctl > 0 && NOW - ctl < fresh )); then
    f=$(field fresh_since "$MARK"); [[ -n $f ]] || f=$NOW
    if (( NOW - f >= close * 60 )); then shut "the controller has had handshakes for $close minutes"; return 0; fi
    write "$MARK" "$(field opened_at "$MARK")" "$(word reason "$MARK")" "$f" ""
  else
    write "$MARK" "$(field opened_at "$MARK")" "$(word reason "$MARK")" "" ""
  fi
  echo "LIFELINE still open"
}

case ${1:-run} in
  run) run ;;
  status) cat -- "$MARK" 2>/dev/null || echo "LIFELINE closed" ;;
  *) echo "usage: storageforge-lifeline [run|status]" >&2; exit 2 ;;
esac
"""
LIFELINE_UNIT = ('[Unit]\nDescription=Lockdown lifeline check (written by the controller)\nAfter=network-online.target\n\n'
                 '[Service]\nType=oneshot\nExecStart=/usr/local/sbin/storageforge-lifeline run\n')
LIFELINE_TIMER = ('[Unit]\nDescription=Lockdown lifeline, every minute (written by the controller)\n\n'
                  '[Timer]\nOnBootSec=60\nOnUnitActiveSec=60\nAccuracySec=10\n\n[Install]\nWantedBy=timers.target\n')

# Uses act, ok, conflict, fw_tool and fw_need_nft of the change script. No apostrophes: the script text is checked for them.
BASH = r"""
lock_lifeline_same() { # program-b64 conf-b64 unit-b64 timer-b64: whether the lifeline in place is this one (empty: whether there is none)
  local sb=${SF_SBIN:-/usr/local/sbin} etc=${SF_ETC:-/etc/storageforge} ud=${SF_UNIT_DIR:-/etc/systemd/system}
  if [[ -z $1 ]]; then [[ ! -e $ud/storageforge-lifeline.timer || -e $etc/lifeline.paused ]]; return; fi
  [[ ! -e $etc/lifeline.paused ]] || return 1
  [[ $(printf "%s" "$1" | base64 -d 2>/dev/null) == "$(cat -- "$sb/storageforge-lifeline" 2>/dev/null)" ]] \
    && [[ $(printf "%s" "$2" | base64 -d 2>/dev/null) == "$(cat -- "$etc/lifeline.conf" 2>/dev/null)" ]] \
    && [[ $(printf "%s" "$3" | base64 -d 2>/dev/null) == "$(cat -- "$ud/storageforge-lifeline.service" 2>/dev/null)" ]] \
    && [[ $(printf "%s" "$4" | base64 -d 2>/dev/null) == "$(cat -- "$ud/storageforge-lifeline.timer" 2>/dev/null)" ]]
}

lock_lifeline() { # on|off|pause program-b64 conf-b64 unit-b64 timer-b64: the host-local lifeline and its timer, or none; pause stops
  # the timer and keeps the files, noting its start again under the lockdown unit, so the off of a lockdown undone by its timer
  # comes back with its lifeline
  local sb=${SF_SBIN:-/usr/local/sbin} etc=${SF_ETC:-/etc/storageforge} ud=${SF_UNIT_DIR:-/etc/systemd/system}
  if [[ $1 == pause ]]; then
    if [[ -e $ud/storageforge-lifeline.timer && ! -e $etc/lifeline.paused ]]; then
      "$FW" note sf-lock-rollback "rm -f -- $etc/lifeline.paused; systemctl enable --now storageforge-lifeline.timer"
      : >"$etc/lifeline.paused"
      systemctl disable --now storageforge-lifeline.timer >/dev/null 2>&1 || true
      ok "the lifeline timer is stopped: there is no lockdown table for it here"
    fi
    return 0
  fi
  if [[ $1 != on ]]; then
    if [[ -e $ud/storageforge-lifeline.timer ]]; then
      systemctl disable --now storageforge-lifeline.timer >/dev/null 2>&1 || true
      rm -f -- "$ud/storageforge-lifeline.timer" "$ud/storageforge-lifeline.service" "$etc/lifeline.conf" "$etc/lifeline.paused"
      systemctl daemon-reload >/dev/null 2>&1 || true
      ok "the lifeline is off on this host"
    fi
    return 0
  fi
  mkdir -p -- "$sb" "$etc" "$ud" || return 1
  printf "%s" "$2" | base64 -d >"$sb/storageforge-lifeline.new" && chmod 0755 -- "$sb/storageforge-lifeline.new" && mv -f -- "$sb/storageforge-lifeline.new" "$sb/storageforge-lifeline" || return 1
  printf "%s" "$3" | base64 -d >"$etc/lifeline.conf.new" && chmod 0644 -- "$etc/lifeline.conf.new" && mv -f -- "$etc/lifeline.conf.new" "$etc/lifeline.conf" || return 1
  printf "%s" "$4" | base64 -d >"$ud/storageforge-lifeline.service" || return 1
  printf "%s" "$5" | base64 -d >"$ud/storageforge-lifeline.timer" || return 1
  rm -f -- "$etc/lifeline.paused"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now storageforge-lifeline.timer >/dev/null 2>&1 || return 1
  ok "the lifeline checks every minute: it opens SSH to the controller LAN addresses alone when the private network is gone"
}

t_mgmt_lockdown() { local mode=${1:-} roll=${2:-} iface=${3:-} table=${4:-} sum=${5:-} ports=${6:-} sshp=${7:-} lprog=${8:-} lconf=${9:-} lunit=${10:-} ltimer=${11:-} w stamp out x t bad
  if [[ ! $roll =~ ^[1-9][0-9]{0,3}$ ]]; then
    conflict "a lockdown needs a rollback timer: a wrong table can cut the controller off"; return 0
  fi
  case $mode in
    observe|enforce|absent) ;;
    *) conflict "a lockdown is observe, enforce or absent"; return 0 ;;
  esac
  if [[ ! $iface =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ ]]; then conflict "the storage network interface is not one the controller writes"; return 0; fi
  fw_tool
  fw_need_nft || return 0
  if grep -q "^sf-lock-rollback " < <("$FW" pending); then
    conflict "a lockdown change is waiting for its confirmation (sf-lock-rollback is armed): let it confirm or revert first"; return 0
  fi
  stamp=${STAMP:-$(date +%Y%m%d-%H%M%S)}-$$
  if [[ $mode == absent ]]; then
    if ! "$FW" lock-has; then
      ok "there is no lockdown here"
      # stopped or not, a lifeline timer with no table is left over (a confirmed off, or a console lock-off): its files go
      if [[ -e ${SF_UNIT_DIR:-/etc/systemd/system}/storageforge-lifeline.timer ]] && act "take the lifeline timer away: there is no lockdown table for it"; then lock_lifeline off; fi
      echo "LOCKDOWN-MODE absent"; return 0
    fi
    act "take the lockdown table off: the administration ports answer on every interface again, undone in $roll minutes unless confirmed" || return 0
    "$FW" note sf-lock-rollback "$FW lock-back $stamp"
    out=$("$FW" arm "$roll" sf-lock-rollback) || { conflict "could not arm the rollback timer: nothing changed"; return 0; }
    echo "${out/FW-ROLLBACK/LOCK-ROLLBACK}"
    lock_lifeline pause
    "$FW" lock-del "$stamp"
    ok "the lockdown table is off"; echo "LOCKDOWN-MODE absent"
    return 0
  fi
  if ! "$FW" sfnet-has; then
    conflict "the storage network rules are not loaded here: without their default deny, moving administration onto $iface widens what reaches it"; return 0
  fi
  # the controller and the operator devices reach the locked ports over the storage network: the plan loads that rule first
  if ! grep -q "comment \"sfnet-self-admin\"" < <(nft list table inet storageforge_sfnet 2>/dev/null); then
    conflict "the storage network rules here do not let the controller and the operator devices in on the locked ports (sfnet-self-admin): the lockdown plan loads them first"; return 0
  fi
  if [[ -z $table || ! $sum =~ ^[0-9a-f]{64}$ ]]; then conflict "this plan brings no lockdown table for this host"; return 0; fi
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! printf "%s" "$table" | base64 -d >"$w/lockdown.nft" 2>/dev/null || [[ $(sha256sum "$w/lockdown.nft" | cut -c1-64) != "$sum" ]]; then
    rm -rf -- "$w"; conflict "the lockdown table did not decode to what the controller wrote: nothing changed"; return 0
  fi
  if [[ $mode == observe ]] && grep -qE "(^|[[:space:]])drop([[:space:]]|$)" "$w/lockdown.nft"; then
    rm -rf -- "$w"; conflict "an observe table holds a drop: nothing changed"; return 0
  fi
  if [[ $mode == enforce ]] && ! grep -qE "counter drop comment \"mgmt-lockdown\"$" "$w/lockdown.nft"; then
    rm -rf -- "$w"; conflict "an enforce table without its drop: nothing changed"; return 0
  fi
  # the lifeline rule opens SSH (this port) from single addresses and nothing else, and only in an enforce table
  bad=$(grep -E "@lifeline|set lifeline" "$w/lockdown.nft" | grep -vE "^    ip6? saddr \{ [0-9a-fA-F.:, ]+ \} tcp dport $sshp meta l4proto @lifeline accept comment \"lock-lifeline\"$" | grep -vE "^  set lifeline \{ type inet_proto; size 1; \}$")
  if [[ -n $bad || ( $mode != enforce && -n $(grep -E "@lifeline" "$w/lockdown.nft") ) || ( -n $(grep -E "@lifeline" "$w/lockdown.nft") && ! $sshp =~ ^[1-9][0-9]{0,4}$ ) ]]; then
    rm -rf -- "$w"; conflict "the lifeline rule of this table opens more than SSH from single addresses: nothing changed"; return 0
  fi
  if [[ -n $(grep -E "@lifeline" "$w/lockdown.nft") && -z $lprog ]]; then
    rm -rf -- "$w"; conflict "the table has a lifeline rule and the plan brought no lifeline program (its configuration could not be written): nothing changed"; return 0
  fi
  if [[ $mode == enforce && -n $lprog && ! -d /run/systemd/system && -z ${SF_UNIT_DIR:-} ]]; then
    rm -rf -- "$w"; conflict "the lifeline runs as a systemd timer, and this host does not run systemd: turn the lifeline off for it, or enforce no lockdown here"; return 0
  fi
  # an interface is exempted only when it is a tunnel here (link/none: WireGuard, tun, a tailnet) and carries no default route
  for x in $(grep -oE "iifname \"[A-Za-z0-9_.-]+\" [a-z0-9{}, ]+ comment \"lock-exempt-[0-9]+\"" "$w/lockdown.nft" | cut -d\" -f2 | sort -u); do
    t=$(ip -o link show dev "$x" 2>/dev/null | grep -oE "link/[a-z0-9_]+" | head -n 1)
    if [[ $t != link/none ]]; then
      rm -rf -- "$w"; conflict "the exempted interface $x is no tunnel interface here (${t:-not there}): only a tailnet, WireGuard or tun interface is exempted by name"; return 0
    fi
    if grep -qE "(^|[[:space:]])dev $x([[:space:]]|$)" < <({ ip -4 route show default; ip -6 route show default; } 2>/dev/null); then
      rm -rf -- "$w"; conflict "the exempted interface $x carries the default route here: exempting it would let every source past the lockdown"; return 0
    fi
  done
  if [[ $mode != enforce ]]; then lprog= lconf= lunit= ltimer=; fi
  if "$FW" lock-same "$w/lockdown.nft"; then
    rm -rf -- "$w"
    if ! lock_lifeline_same "$lprog" "$lconf" "$lunit" "$ltimer"; then
      if [[ -n $lprog ]]; then
        act "put the lifeline in place: SSH from the listed addresses after the private network is gone for a while" && { lock_lifeline on "$lprog" "$lconf" "$lunit" "$ltimer" || conflict "could not put the lifeline in place"; }
      else
        act "stop the lifeline timer: this table has no lifeline rule" && lock_lifeline off
      fi
    fi
    if [[ $mode == enforce ]]; then ok "the lockdown holds ports $ports: dropped off $iface"; else ok "the lockdown observes ports $ports: logged and counted off $iface, nothing dropped"; fi
    echo "LOCKDOWN-MODE $mode"; return 0
  fi
  if ! "$FW" lock-check "$w/lockdown.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses the lockdown table: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 0
  fi
  if [[ $mode == enforce ]]; then
    act "enforce ports $ports: drop who reaches them other than over $iface or from an exemption; undone in $roll minutes unless the controller confirms it over $iface" || { rm -rf -- "$w"; return 0; }
  elif ! act "observe ports $ports: log and count who reaches them other than over $iface, drop nothing; undone in $roll minutes unless confirmed"; then
    rm -rf -- "$w"; return 0
  fi
  if ! lock_lifeline_same "$lprog" "$lconf" "$lunit" "$ltimer"; then
    if [[ -n $lprog ]]; then lock_lifeline on "$lprog" "$lconf" "$lunit" "$ltimer" || { rm -rf -- "$w"; conflict "could not put the lifeline in place: nothing changed"; return 0; }
    elif [[ $mode == enforce ]]; then lock_lifeline off; fi
  fi
  "$FW" note sf-lock-rollback "$FW lock-back $stamp"
  out=$("$FW" arm "$roll" sf-lock-rollback) || { rm -rf -- "$w"; conflict "could not arm the rollback timer: nothing changed"; return 0; }
  echo "${out/FW-ROLLBACK/LOCK-ROLLBACK}"
  [[ $mode == enforce ]] || lock_lifeline pause
  if ! "$FW" lock-set "$w/lockdown.nft" "$stamp"; then rm -rf -- "$w"; conflict "nft refused the lockdown table: nothing changed"; return 0; fi
  rm -rf -- "$w"
  if [[ $mode == enforce ]]; then ok "the lockdown holds ports $ports: dropped off $iface, until the controller confirms it over $iface"
  else ok "the lockdown observes ports $ports: logged and counted off $iface, nothing dropped"; fi
  echo "LOCKDOWN-MODE $mode"
}
"""


def _ports(p: dict) -> list[int]:
    return lockdown._ports(p.get('ports') or '')


def _validate(p: dict, where: str):
    if not RIGHT_ROLLBACK.fullmatch(str(p.get('rollback') or '')):
        raise ValueError(f'{where}: a lockdown needs a rollback timer of 1 to 9999 minutes: a wrong table can cut the controller off')
    if not lockdown.IFACE.fullmatch(str(p.get('iface') or '')):
        raise ValueError(f'{where}: the interface is the storage network\'s, a whole name')
    if p.get('mode') == 'absent':
        return
    try:
        ports = _ports(p)
        if not ports:
            raise lockdown.LockdownError('name the ports it fences')
        lockdown.parse_exempt_lines(p.get('exempt') or '', ports)
        if p.get('mode') == 'enforce':
            ssh = str(p.get('sshport') or '')
            if not re.fullmatch(r'[1-9]\d{0,4}', ssh) or int(ssh) not in ports:
                raise lockdown.LockdownError('an enforce names its SSH port, one of the ports it fences')
            lockdown.lifeline_sources(p.get('lifeline_from') or '')
    except lockdown.LockdownError as exc:
        raise ValueError(f'{where}: {exc}') from None


def table_of(p: dict) -> str:
    mode = p.get('mode')
    # the lifeline is on unless the step says off (the plan writes no lifeline_from for a host that opted out)
    life = p.get('lifeline_from') if mode == 'enforce' and p.get('lifeline') not in (False, '', '0', 'false') else None
    return lockdown.nft_text(p['iface'], _ports(p), lockdown.parse_exempt_lines(p.get('exempt') or '', _ports(p)), mode,
                             ssh_port=int(p['sshport']) if mode == 'enforce' else None, lifeline_from=life or None)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _args(conn, t) -> list[str]:
    """The table (base64), its SHA-256, the ports and the SSH port, from the step's own fields; for an enforce with its lifeline, the
    lifeline's program, its configuration (lockdown.lifeline_conf, from the network now: its keys) and its two units. Nothing for
    absent or a step out of shape."""
    p = t.get('params') or {}
    none = ['', '', '', '', '', '', '', '']
    if p.get('mode') not in ('observe', 'enforce'):
        return none
    try:
        raw = table_of(p).encode()
    except (lockdown.LockdownError, KeyError, ValueError):
        return none
    out = [base64.b64encode(raw).decode(), hashlib.sha256(raw).hexdigest(), ','.join(str(x) for x in _ports(p)), str(p.get('sshport') or '')]
    if p.get('mode') == 'enforce' and b'@' + lockdown.LIFELINE_SET.encode() in raw and conn is not None:
        try:
            conf = lockdown.lifeline_conf(conn, t['host'])
        except lockdown.LockdownError:
            return out + ['', '', '', '']
        return out + [_b64(LIFELINE_PROGRAM), _b64(conf), _b64(LIFELINE_UNIT), _b64(LIFELINE_TIMER)]
    return out + ['', '', '', '']


_PROBED: dict = {}          # (address, port, tls) -> (when, error or None): the plan check probes at most once a minute


def _cached_probe(address, port, tls):
    at = (address, port, tls)
    when, err = _PROBED.get(at, (0, None))
    if time.time() - when > 60:
        try:
            lockdown._answers(address, port, tls)
            err = None
        except OSError as exc:
            err = exc
        _PROBED[at] = (time.time(), err)
    if err:
        raise err


def _check(conn, c, h, p, say):
    from . import sfnet, sfnetwork
    if not p.get('rollback'):
        say('crit', 'a lockdown needs a rollback timer: a wrong table can cut the controller off')
    network = sfnetwork.load(conn)
    if not network:
        say('crit', 'there is no storage network yet')
        return
    iface = sfnet.iface_of(network)
    if p.get('iface') != iface:
        say('crit', f'the step names interface {p.get("iface")}, and the storage network\'s is {iface}')
    if p.get('mode') == 'absent':
        say('warn', f'takes the lockdown table off {h["name"]}: its administration ports answer on every interface again')
        if conn.scalar('SELECT max(require_sfnet) FROM hosts WHERE lower(hostname) = lower(:h)', {'h': h['name']}):
            say('note', f'{h["name"]} takes administration over the private network only: this runs and is confirmed over it, and only then '
                        'may the controller use its LAN address again')
        return
    try:
        ports = _ports(p)
        exempt = lockdown.parse_exempt_lines(p.get('exempt') or '', ports)
    except lockdown.LockdownError as exc:
        say('crit', str(exc))
        return
    mode = 'enforce' if p.get('mode') == 'enforce' else 'observe'
    pf = lockdown.preflight(conn, h['name'], exempt=exempt, ports=ports, probe=_cached_probe, network=network, mode=mode)
    for r in pf['refusals']:
        say('crit', r['text'])
    for w in pf['warnings']:
        say('warn', w['text'])
    for d in [d for d in pf['dependents'] if not d['resolved']][:10]:
        say('note', d['text'])
    if mode == 'enforce':
        life = lockdown.lifeline_sources(p.get('lifeline_from') or '') if p.get('lifeline') not in (False, '', '0', 'false') else []
        if life:
            try:
                lockdown.lifeline_conf(conn, h['name'], network)
            except lockdown.LockdownError as exc:
                say('crit', f'the lifeline\'s configuration cannot be written: {exc}')
        say('warn', f'loads table inet {lockdown.TABLE} on {h["name"]} enforced: a new connection to {", ".join(str(x) for x in ports)} that does not come '
                    f'over {iface}{" or from the " + str(len(exempt)) + " exemption(s)" if exempt else ""} is dropped, and so is one to a Docker-published '
                    'panel on those ports. The controller confirms it over the private network alone, after a new connection to every locked port there '
                    'and a refused one from its LAN address; anything else and the timer takes it back')
        say('note', f'the lifeline: after {lockdown.settings(conn).get("lifeline_minutes", 30)} minutes without the private network the host lets SSH '
                    f'({p.get("sshport")}) in from {", ".join(life)} and nothing else' if life else 'no lifeline on this host: only its break-glass method gets in when the private network is down')
    else:
        say('note', f'loads table inet {lockdown.TABLE} on {h["name"]} in observe mode: a new connection to {", ".join(str(x) for x in ports)} that does not come '
                    f'over {iface}{" or from the " + str(len(exempt)) + " exemption(s)" if exempt else ""} is logged (at most {lockdown.LOG_RATE}) and counted, '
                    'and let through. Nothing is dropped')
    if p.get('rollback'):
        say('note', f'undone by itself in {p["rollback"]} minutes unless ' + ('the controller confirms it over the private network' if mode == 'enforce'
                                                                              else 'the next signed run from the controller confirms it'))


def _plan_check(conn, plan) -> list[tuple[int, str, str]]:
    """The batch's order rules, as crits on its first lockdown step; for an enforce, the canary's too."""
    out = []
    for mode in ('observe', 'enforce'):
        tasks = [(i, t) for i, t in enumerate(plan.get('tasks') or [], 1) if t.get('type') == 'mgmt-lockdown' and (t.get('params') or {}).get('mode') == mode]
        if not tasks or (mode == 'observe' and len(tasks) < 2):
            continue
        from . import sfnetwork
        names = []
        for _, t in tasks:
            n = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': t['host']}) or t['host']
            if n not in names:
                names.append(n)
        refusals = lockdown.batch_refusals(conn, names, sfnetwork.load(conn)) if len(names) > 1 else []
        if mode == 'enforce':
            refusals += lockdown.canary_refusals(conn, names)
            cm = lockdown.controller_machine(conn)
            if cm and any(n.lower() == cm.lower() for n in names):
                refusals.append({'code': 'controller-machine', 'text': f'{cm} runs the controller: it is never enforced with this plan'})
        out += [(tasks[0][0], 'crit', r['text']) for r in refusals]
    return out


def _ansible(t, conn=None):
    return changes.shell_task(t, 'echo "conflict: a lockdown needs a rollback timer, which an Ansible export does not have: deploy the plan from the controller" >&2; exit 1')


def _confirmed(db, host, tasks, output):
    """After the run on host ended clean and its lockdown unit was confirmed (an enforce, or the absent of a locked host, by the
    sequence over the storage network): the mode it is in since now; for enforce, require_sfnet; for absent, cleared."""
    said = [line.split(' ', 1)[1].strip() for line in (output or '').splitlines() if line.startswith('LOCKDOWN-MODE ')]
    if not said or said[-1] not in lockdown.MODES:
        return
    conn = db.connect()
    try:
        lockdown.confirmed(conn, host, said[-1])
    finally:
        conn.close()


changes.register('mgmt-lockdown', {'group': 'Firewall', 'label': 'Administration only over the private network', 'fields': [
    F('mode', 'choice', 'Mode', options=['observe', 'enforce', 'absent'], default='observe', required=True),
    F('iface', 'iface', 'The private network\'s interface', required=True, placeholder='sf0'),
    F('ports', 'ports', 'Ports it fences', placeholder='22,8006'),
    F('exempt', 'exemptlines', 'Exemptions, one a line: CIDR or iface:NAME, ports or *, why', placeholder='192.168.1.11/32 22,8006 cluster peer pve2'),
    ROLLBACK,
    F('sshport', 'port', 'SSH port (enforce: the only port the lifeline opens)', placeholder='22'),
    F('lifeline', 'bool', 'Lifeline (enforce): SSH opens from the controller\'s LAN addresses after 30 minutes without the private network', default=True),
    F('over', 'choice', 'Over (off only): lan after a console unlock with the private network down', options=['', 'sfnet', 'lan']),
    F('lifeline_from', 'lifelinefrom', 'Addresses the lifeline opens SSH to: the controller\'s LAN addresses and the break-glass addresses', placeholder='192.168.1.5')],
    'help': 'Observe logs and counts who reaches SSH and the administration panels other than over the private network, and drops '
            'nothing. Enforce drops them, confirmed over the private network alone. Needs a rollback timer.'},
    ('mode', 'rollback', 'iface'), lambda p: f'Administration only over the private network: {p.get("mode") or "observe"}', _check, _ansible, args_of=_args)
changes.VALIDATE['mgmt-lockdown'] = _validate


def _deploy_check(conn, plan, mode):
    """At deploy time, on the server: an enforce plan is refused while the canary order or a host's enforce preconditions fail now
    (other plans may have been saved or deployed since it was, and the preflight it was saved with may be stale)."""
    if mode != 'apply':
        return
    bad = lockdown.deploy_refusals(conn, plan, probe=_cached_probe)
    if bad:
        raise ValueError('this lockdown plan cannot be deployed now: ' + '; '.join(dict.fromkeys(r['text'] for r in bad)))


changes.DEPLOY_CHECKS.append(_deploy_check)


def _relay_deploy_check(conn, plan, mode):
    """At deploy time: a plan that stops a relay a host under lockdown rests on for its second path is refused (lockdown.relay_refusals)."""
    if mode != 'apply':
        return
    bad = lockdown.relay_refusals(conn, plan)
    if bad:
        raise ValueError('this plan cannot be deployed now: ' + '; '.join(bad))


changes.DEPLOY_CHECKS.append(_relay_deploy_check)
_FROM_LOCKDOWN = ('a lockdown step is planned from the Lockdown tab of the storage network, where its preconditions, a fresh second factor '
                  'and the audit log apply: it cannot be saved here')
changes.ORIGIN_ONLY['mgmt-lockdown'] = (lockdown.ORIGIN, _FROM_LOCKDOWN)
changes.ORIGIN_FIELDS[('sfnet-rules', 'lockports')] = (lockdown.ORIGIN, 'the ports a lockdown opens on the storage network come only with a lockdown '
                                                                        'plan, from the Lockdown tab of the storage network')
changes.EXTRA['mgmt-lockdown']['on_confirmed'] = _confirmed
changes.PLAN_CHECKS.append(_plan_check)
changes.EXTRA_BASH.append(BASH)
