"""The mgmt-lockdown step: SSH and the administration panels answer only over the storage network (lockdown.py). This version plans
observe and absent; enforce is refused here, in the plan check and on the host, as coming with a later version.

    observe  loads table inet storageforge_lockdown: on any interface but the network's, and from no exempted source or interface, a
             new connection to a locked port is logged (prefix "sf-lockdown ", at most 10 a minute) and counted per port, and let
             through. Nothing is dropped. The reading turns the counters and the log into "would have been cut" per source and port.
    absent   takes the table away.

The table is written by the controller from the step's own fields when the script is written (args_of), and travels as base64 with
its SHA-256; the host checks both and has nft read it (`lock-check`) before anything is armed. It goes in through storageforge-fwrules
(`lock-set`, undone by `lock-back`) under the lockdown's own rollback unit, sf-lock-rollback, so a lockdown and a change of the storage
network rules in one window undo apart; boot undoes an unconfirmed one and loads lockdown.nft again after it. The second signed run
of the plan confirms that unit (changes.py, LOCK_CONFIRM_SCRIPT); the confirm sequence over the storage network of an enforce comes with
enforce. sshd is not touched.

A step without its rollback timer is refused three times, as sfnet-rules is: when the plan is saved (VALIDATE), by the plan check
(crit), and by the script on the host. The preconditions (lockdown.preflight) are crits of the plan check and refusals of
lockdown.plan; the host script refuses what the host can tell itself: no timer, enforce, an interface name out of shape, a table that
does not decode, the storage network rules not loaded, and its lockdown unit still armed. No Ansible: a playbook has no rollback timer.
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

# what confirms the lockdown's unit on the second signed run. Enforce replaces this with its sequence over the storage network.
LOCK_CONFIRM_SCRIPT = ('#!/usr/bin/env bash\n# Written by StorageForge. Reaching the host to run this is the proof the lockdown did not cut it off.\n'
                       'set -u\n/usr/local/sbin/storageforge-fwrules confirm sf-lock-rollback\n')

# Uses act, ok, conflict, fw_tool and fw_need_nft of the change script. No apostrophes: the script text is checked for them.
BASH = r"""
t_mgmt_lockdown() { local mode=${1:-} roll=${2:-} iface=${3:-} table=${4:-} sum=${5:-} ports=${6:-} w stamp out x t
  if [[ ! $roll =~ ^[1-9][0-9]{0,3}$ ]]; then
    conflict "a lockdown needs a rollback timer: a wrong table can cut the controller off"; return 0
  fi
  case $mode in
    observe|absent) ;;
    enforce) conflict "enforce comes with a later version: this version loads observe and absent only"; return 0 ;;
    *) conflict "a lockdown is observe or absent"; return 0 ;;
  esac
  if [[ ! $iface =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ ]]; then conflict "the storage network interface is not one the controller writes"; return 0; fi
  fw_tool
  fw_need_nft || return 0
  if "$FW" pending | grep -q "^sf-lock-rollback "; then
    conflict "a lockdown change is waiting for its confirmation (sf-lock-rollback is armed): let it confirm or revert first"; return 0
  fi
  stamp=${STAMP:-$(date +%Y%m%d-%H%M%S)}-$$
  if [[ $mode == absent ]]; then
    if ! "$FW" lock-has; then ok "there is no lockdown here"; return 0; fi
    act "take the lockdown table off: the administration ports answer on every interface again, undone in $roll minutes unless confirmed" || return 0
    "$FW" note sf-lock-rollback "$FW lock-back $stamp"
    out=$("$FW" arm "$roll" sf-lock-rollback) || { conflict "could not arm the rollback timer: nothing changed"; return 0; }
    echo "${out/FW-ROLLBACK/LOCK-ROLLBACK}"
    "$FW" lock-del "$stamp"
    ok "the lockdown table is off"; echo "LOCKDOWN-MODE absent"
    return 0
  fi
  if ! "$FW" sfnet-has; then
    conflict "the storage network rules are not loaded here: without their default deny, moving administration onto $iface widens what reaches it"; return 0
  fi
  # the controller and the operator devices reach the locked ports over the storage network: the plan loads that rule first
  if ! nft list table inet storageforge_sfnet 2>/dev/null | grep -q "comment \"sfnet-self-admin\""; then
    conflict "the storage network rules here do not let the controller and the operator devices in on the locked ports (sfnet-self-admin): the lockdown plan loads them first"; return 0
  fi
  if [[ -z $table || ! $sum =~ ^[0-9a-f]{64}$ ]]; then conflict "this plan brings no lockdown table for this host"; return 0; fi
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! printf "%s" "$table" | base64 -d >"$w/lockdown.nft" 2>/dev/null || [[ $(sha256sum "$w/lockdown.nft" | cut -c1-64) != "$sum" ]]; then
    rm -rf -- "$w"; conflict "the lockdown table did not decode to what the controller wrote: nothing changed"; return 0
  fi
  if grep -qE "(^|[[:space:]])drop([[:space:]]|$)" "$w/lockdown.nft"; then
    rm -rf -- "$w"; conflict "an observe table holds a drop: nothing changed"; return 0
  fi
  # an interface is exempted only when it is a tunnel here (link/none: WireGuard, tun, a tailnet) and carries no default route
  for x in $(grep -oE "iifname \"[A-Za-z0-9_.-]+\" [a-z0-9{}, ]+ comment \"lock-exempt-[0-9]+\"" "$w/lockdown.nft" | cut -d\" -f2); do
    t=$(ip -o link show dev "$x" 2>/dev/null | grep -oE "link/[a-z0-9_]+" | head -n 1)
    if [[ $t != link/none ]]; then
      rm -rf -- "$w"; conflict "the exempted interface $x is no tunnel interface here (${t:-not there}): only a tailnet, WireGuard or tun interface is exempted by name"; return 0
    fi
    if { ip -4 route show default; ip -6 route show default; } 2>/dev/null | grep -qE "(^|[[:space:]])dev $x([[:space:]]|$)"; then
      rm -rf -- "$w"; conflict "the exempted interface $x carries the default route here: exempting it would let every source past the lockdown"; return 0
    fi
  done
  if "$FW" lock-same "$w/lockdown.nft"; then
    rm -rf -- "$w"; ok "the lockdown observes ports $ports: logged and counted off $iface, nothing dropped"; echo "LOCKDOWN-MODE observe"; return 0
  fi
  if ! "$FW" lock-check "$w/lockdown.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses the lockdown table: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 0
  fi
  if ! act "observe ports $ports: log and count who reaches them other than over $iface, drop nothing; undone in $roll minutes unless confirmed"; then
    rm -rf -- "$w"; return 0
  fi
  "$FW" note sf-lock-rollback "$FW lock-back $stamp"
  out=$("$FW" arm "$roll" sf-lock-rollback) || { rm -rf -- "$w"; conflict "could not arm the rollback timer: nothing changed"; return 0; }
  echo "${out/FW-ROLLBACK/LOCK-ROLLBACK}"
  if ! "$FW" lock-set "$w/lockdown.nft" "$stamp"; then rm -rf -- "$w"; conflict "nft refused the lockdown table: nothing changed"; return 0; fi
  rm -rf -- "$w"
  ok "the lockdown observes ports $ports: logged and counted off $iface, nothing dropped"; echo "LOCKDOWN-MODE observe"
}
"""


def _ports(p: dict) -> list[int]:
    return lockdown._ports(p.get('ports') or '')


def _validate(p: dict, where: str):
    if p.get('mode') == 'enforce':
        raise ValueError(f'{where}: {lockdown.ENFORCE_LATER}')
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
    except lockdown.LockdownError as exc:
        raise ValueError(f'{where}: {exc}') from None


def table_of(p: dict) -> str:
    return lockdown.nft_text(p['iface'], _ports(p), lockdown.parse_exempt_lines(p.get('exempt') or '', _ports(p)), 'observe')


def _args(conn, t) -> list[str]:
    """The table (base64), its SHA-256 and the ports, from the step's own fields; nothing for absent or a step out of shape."""
    p = t.get('params') or {}
    if p.get('mode') != 'observe':
        return ['', '', '']
    try:
        raw = table_of(p).encode()
    except lockdown.LockdownError:
        return ['', '', '']
    return [base64.b64encode(raw).decode(), hashlib.sha256(raw).hexdigest(), ','.join(str(x) for x in _ports(p))]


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
    if p.get('mode') == 'enforce':
        say('crit', lockdown.ENFORCE_LATER)
        return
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
        return
    try:
        ports = _ports(p)
        exempt = lockdown.parse_exempt_lines(p.get('exempt') or '', ports)
    except lockdown.LockdownError as exc:
        say('crit', str(exc))
        return
    pf = lockdown.preflight(conn, h['name'], exempt=exempt, ports=ports, probe=_cached_probe, network=network)
    for r in pf['refusals']:
        say('crit', r['text'])
    for w in pf['warnings']:
        say('warn', w['text'])
    for d in [d for d in pf['dependents'] if not d['resolved']][:10]:
        say('note', d['text'])
    say('note', f'loads table inet {lockdown.TABLE} on {h["name"]} in observe mode: a new connection to {", ".join(str(x) for x in ports)} that does not come '
                f'over {iface}{" or from the " + str(len(exempt)) + " exemption(s)" if exempt else ""} is logged (at most {lockdown.LOG_RATE}) and counted, '
                'and let through. Nothing is dropped')
    if p.get('rollback'):
        say('note', f'undone by itself in {p["rollback"]} minutes unless the next signed run from the controller confirms it')


def _plan_check(conn, plan) -> list[tuple[int, str, str]]:
    """The batch's order rules, as crits on its first lockdown step."""
    tasks = [(i, t) for i, t in enumerate(plan.get('tasks') or [], 1) if t.get('type') == 'mgmt-lockdown' and (t.get('params') or {}).get('mode') == 'observe']
    if len(tasks) < 2:
        return []
    from . import sfnetwork
    names = []
    for _, t in tasks:
        n = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': t['host']}) or t['host']
        if n not in names:
            names.append(n)
    return [(tasks[0][0], 'crit', r['text']) for r in lockdown.batch_refusals(conn, names, sfnetwork.load(conn))]


def _ansible(t, conn=None):
    return changes.shell_task(t, 'echo "conflict: a lockdown needs a rollback timer, which an Ansible export does not have: deploy the plan from the controller" >&2; exit 1')


def _confirmed(db, host, tasks, output):
    """After the run on host ended clean and its lockdown unit was confirmed: the mode it is in since now (and the first observe)."""
    said = [line.split(' ', 1)[1].strip() for line in (output or '').splitlines() if line.startswith('LOCKDOWN-MODE ')]
    if not said or said[-1] not in ('observe', 'absent'):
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
    F('lifeline', 'bool', 'Lifeline, for enforce (a later version): SSH opens from the controller\'s LAN address after 30 minutes without the private network', default=True)],
    'help': 'Observe logs and counts who reaches SSH and the administration panels other than over the private network, and drops '
            'nothing. Enforce comes with a later version. Needs a rollback timer.'},
    ('mode', 'rollback', 'iface'), lambda p: f'Administration only over the private network: {p.get("mode") or "observe"}', _check, _ansible, args_of=_args)
changes.VALIDATE['mgmt-lockdown'] = _validate
_FROM_LOCKDOWN = ('a lockdown step is planned from the Lockdown tab of the storage network, where its preconditions, a fresh second factor '
                  'and the audit log apply: it cannot be saved here')
changes.ORIGIN_ONLY['mgmt-lockdown'] = (lockdown.ORIGIN, _FROM_LOCKDOWN)
changes.ORIGIN_FIELDS[('sfnet-rules', 'lockports')] = (lockdown.ORIGIN, 'the ports a lockdown opens on the storage network come only with a lockdown '
                                                                        'plan, from the Lockdown tab of the storage network')
changes.EXTRA['mgmt-lockdown']['on_confirmed'] = _confirmed
changes.PLAN_CHECKS.append(_plan_check)
changes.EXTRA_BASH.append(BASH)
