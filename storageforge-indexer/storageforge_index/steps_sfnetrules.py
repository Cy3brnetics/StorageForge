"""The sfnet-rules step: the default deny of the storage network on a member's interface (accessrules.py), loaded by
storageforge-fwrules (steps_infra.py) as one nftables table, always with a rollback timer.

The table comes from the controller when the script is written (args_of), so a plan saved last week loads today's rules: the rules
StorageForge needs for itself first, then the stored rules for this member in order, then a rate-limited log and the drop. It travels
as base64 with its SHA-256, and the host checks both and has nft read it (`nft -c`) before anything is armed or loaded.

A wrong rule on this interface can cut the controller off, so the step is refused three times without a rollback timer: when the plan
is saved (VALIDATE), by the plan check (crit), and by the script on the host, since a plan from the API is not stopped by a crit. The
timer puts back the table that was there before (or takes the new one away when there was none), unless the plan's next signed run,
which can only come while the path still works, stops it. No Ansible: a playbook has no rollback timer, so it refuses the step.
"""
from __future__ import annotations

import base64
import hashlib
import re

from . import changes
from .changes import F
from .steps_infra import ROLLBACK, _when

RIGHT_ROLLBACK = re.compile(r'[1-9]\d{0,3}')

# Uses act, ok, conflict, fw_tool, fw_need_nft and fw_arm of the change script. No apostrophes: the script text is checked for them.
BASH = r"""
t_sfnet_rules() { local state=${1:-present} roll=${2:-} rules=${3:-} sum=${4:-} n=${5:-0} w stamp
  if [[ ! $roll =~ ^[1-9][0-9]{0,3}$ ]]; then
    conflict "a change to the storage network rules needs a rollback timer: a wrong rule on its interface can cut the controller off"; return 0
  fi
  fw_tool
  fw_need_nft || return 0
  stamp=${STAMP:-$(date +%Y%m%d-%H%M%S)}-$$
  if [[ $state == absent ]]; then
    if ! "$FW" sfnet-has; then ok "there are no storage network rules here"; return 0; fi
    act "take the default deny off the storage network interface: everything on it is let in again" || return 0
    fw_arm "$roll" "$FW sfnet-back $stamp"
    if "$FW" sfnet-del "$stamp"; then ok "the storage network rules are off"; else conflict "could not take the storage network rules off"; fi
    return 0
  fi
  if [[ -z $rules || ! $sum =~ ^[0-9a-f]{64}$ ]]; then conflict "this plan brings no rules for this host: it is not a member of the storage network"; return 0; fi
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! printf "%s" "$rules" | base64 -d >"$w/sfnet.nft" 2>/dev/null || [[ $(sha256sum "$w/sfnet.nft" | cut -c1-64) != "$sum" ]]; then
    rm -rf -- "$w"; conflict "the rules did not decode to what the controller wrote: nothing changed"; return 0
  fi
  if "$FW" sfnet-same "$w/sfnet.nft"; then rm -rf -- "$w"; ok "the storage network rules are in place: $n rules, then deny"; return 0; fi
  if ! "$FW" sfnet-check "$w/sfnet.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses these rules: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 0
  fi
  if ! act "load the storage network rules: what the network needs, $n rules, then log and deny, undone in $roll minutes unless confirmed"; then
    rm -rf -- "$w"; return 0
  fi
  fw_arm "$roll" "$FW sfnet-back $stamp"
  if "$FW" sfnet-set "$w/sfnet.nft" "$stamp"; then ok "the storage network rules are in place: $n rules, then deny"; else conflict "nft refused the rules: nothing changed"; fi
  rm -rf -- "$w"
}
"""


def _validate(p: dict, where: str):
    roll = str(p.get('rollback') or '')
    if not RIGHT_ROLLBACK.fullmatch(roll):
        raise ValueError(f'{where}: a change to the storage network rules needs a rollback timer of 1 to 9999 minutes: a wrong rule can cut the controller off')


def _args(conn, t) -> list[str]:
    """The table for this member (base64), its SHA-256, and how many stored rules it holds: from the controller when the script is
    written. Empty when the host is no member or the rules do not build; the check says why, and the script refuses."""
    from . import accessrules
    if conn is None or (t.get('params') or {}).get('state') == 'absent':
        return ['', '', '0']
    try:
        text, n = accessrules.member_ruleset(conn, str(t.get('host') or ''))
    except (accessrules.AccessError, LookupError):
        return ['', '', '0']
    raw = text.encode()
    return [base64.b64encode(raw).decode(), hashlib.sha256(raw).hexdigest(), str(n)]


def _check(conn, c, h, p, say):
    from . import accessrules, sfnet, sfnetwork
    if not p.get('rollback'):
        say('crit', 'a change to the storage network rules needs a rollback timer: a wrong rule on its interface can cut the controller off')
    network = sfnetwork.load(conn)
    if not network:
        say('crit', 'there is no storage network yet')
        return
    iface = sfnet.iface_of(network)
    if p.get('state') == 'absent':
        say('warn', f'takes the default deny off {iface} on {h["name"]}: every member can reach every port of it there again')
        return
    try:
        text, n = accessrules.member_ruleset(conn, h['name'])
    except accessrules.AccessError as exc:
        say('crit', str(exc))
        return
    own = sum(1 for line in text.splitlines() if line.strip().startswith('# the network needs this itself'))
    say('note', f'loads table inet {accessrules.TABLE} on {h["name"]}: on {iface}, the {own} rules the network needs for itself, then {n} rule{"" if n == 1 else "s"} '
                f'in order, then a log of at most {accessrules.LOG_RATE} and a drop of the rest. The table is written when the script is')
    for f in accessrules.findings('sfnet', accessrules.rules_for(accessrules.rules_of(conn, 'sfnet'), h['name']), accessrules.entries_of(conn)):
        if f['code'] in ('public', 'shadowed'):
            say('warn', f['text'])
    if p.get('rollback'):
        say('note', f'undone by itself in {p["rollback"]} minutes unless the next signed run from the controller, which needs the path to work, stops the timer')
    from .steps_infra import _infra
    m = _infra(conn, h)
    if m and accessrules.loaded(m) is False:
        say('note', f'{iface} on {h["name"]} takes everything today: from this plan on, only what the rules allow')


def _ansible(t, conn=None):
    return changes.shell_task(t, 'echo "conflict: the storage network rules need a rollback timer, which an Ansible export does not have: deploy the plan from the controller" >&2; exit 1')


changes.register('sfnet-rules', {'group': 'Firewall', 'label': 'Storage network rules', 'fields': [
    F('state', 'choice', 'Load or take off', options=['present', 'absent'], default='present'), ROLLBACK],
    'help': 'Default deny on the storage network interface: what the network needs for itself, the rules from the storage '
            'network page in order, then log and drop. Needs a rollback timer.'},
    ('state', 'rollback'), lambda p: _when(p['state'], 'Storage network rules (default deny)'), _check, _ansible, args_of=_args)
changes.VALIDATE['sfnet-rules'] = _validate
changes.EXTRA_BASH.append(BASH)
