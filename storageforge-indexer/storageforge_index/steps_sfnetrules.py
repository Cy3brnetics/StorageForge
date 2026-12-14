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

# Uses act, ok, conflict, fw_tool, fw_need_nft, fw_arm and fw_note of the change script. No apostrophes: the script text is checked for them.
# On an access hub of operator devices (cut: the operator slice), the way back also shuts that slice out (guard-set), so a table that
# goes back to one from before the devices never leaves them let through; fwd 1 turns forwarding on with the table, 0 takes back what
# an earlier load turned on. scope operators: the table has no default deny (accessrules.operators_ruleset). On a management gateway (gw:
# its subnets, mgmtgw.py) the way back shuts those subnets off from the interface (gwguard-set) in the same way, and fwd 1 turns forwarding on.
# fwifs: the interfaces it forwards on (an access hub: the interface; a gateway: that and its LAN legs), never the whole host; the way
# back puts forwarding as it was, per interface.
BASH = r"""
t_sfnet_rules() { local state=${1:-present} roll=${2:-} rules=${3:-} sum=${4:-} n=${5:-0} cut=${6:-} fwd=${7:-0} iface=${8:-} scope=${9:-} gw=${10:-} fwifs=${11:-} w stamp same=0 guard=0 flip=0 undo=() u what load cur want
  if [[ ! $roll =~ ^[1-9][0-9]{0,3}$ ]]; then
    conflict "a change to the storage network rules needs a rollback timer: a wrong rule on its interface can cut the controller off"; return 0
  fi
  if [[ -n $cut && ! ( $cut =~ ^[0-9.]+/[0-9]{1,2}$ && $iface =~ ^[A-Za-z0-9_.@-]{1,15}$ ) ]]; then conflict "the operator slice or the interface is not one the controller writes"; return 0; fi
  if [[ -n $gw && ! ( $gw =~ ^[0-9.]+/[0-9]{1,2}(,[0-9.]+/[0-9]{1,2}){0,63}$ && $iface =~ ^[A-Za-z0-9_.@-]{1,15}$ ) ]]; then conflict "the management subnets or the interface are not ones the controller writes"; return 0; fi
  if [[ -n $fwifs && ! $fwifs =~ ^[A-Za-z0-9_.@-]{1,15}(,[A-Za-z0-9_.@-]{1,15}){0,15}$ ]]; then conflict "the interfaces to forward on are not ones the controller writes"; return 0; fi
  fw_tool
  fw_need_nft || return 0
  stamp=${STAMP:-$(date +%Y%m%d-%H%M%S)}-$$
  if [[ $state == absent ]]; then
    if ! "$FW" sfnet-has; then ok "there are no storage network rules here"; return 0; fi
    act "take the default deny off the storage network interface: everything on it is let in again$([[ -n $cut ]] && echo ", but the operator devices, which this access hub then shuts out")$([[ -n $gw ]] && echo ", and the management subnets $gw, which this gateway then shuts off")" || return 0
    fw_arm "$roll" "$FW sfnet-back $stamp"
    if [[ -n $cut ]]; then
      fw_note "$roll" "$FW guard-del"
      "$FW" guard-set "$iface" "$cut" || { conflict "could not shut the operator devices out: the rules stay"; return 0; }
    fi
    if [[ -n $gw ]]; then
      fw_note "$roll" "$FW gwguard-del"
      "$FW" gwguard-set "$iface" "$gw" || { conflict "could not shut the management subnets off: the rules stay"; return 0; }
    fi
    if "$FW" sfnet-del "$stamp"; then ok "the storage network rules are off"; else conflict "could not take the storage network rules off"; fi
    return 0
  fi
  if [[ -z $rules || ! $sum =~ ^[0-9a-f]{64}$ ]]; then conflict "this plan brings no rules for this host: it is not a member of the storage network"; return 0; fi
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! printf "%s" "$rules" | base64 -d >"$w/sfnet.nft" 2>/dev/null || [[ $(sha256sum "$w/sfnet.nft" | cut -c1-64) != "$sum" ]]; then
    rm -rf -- "$w"; conflict "the rules did not decode to what the controller wrote: nothing changed"; return 0
  fi
  if [[ $scope == operators ]]; then what="the operator device rules are in place, with no default deny"; load="the operator device rules, with no default deny"
  else what="the storage network rules are in place: $n rules, then deny"; load="the storage network rules: what the network needs, $n rules, then log and deny"; fi
  "$FW" sfnet-same "$w/sfnet.nft" && same=1
  [[ -n $cut ]] && "$FW" guard-has && guard=1
  [[ -n $gw ]] && "$FW" gwguard-has && guard=1
  ((same)) || undo+=("$FW sfnet-back $stamp")
  [[ -n $cut ]] && undo+=("$FW guard-set $iface $cut")
  [[ -n $gw ]] && undo+=("$FW gwguard-set $iface $gw")
  want=""; [[ $fwd == 1 ]] && want=${fwifs:-$iface}
  cur=$("$FW" opfwd-ifs 2>/dev/null) || cur=""
  if [[ $cur != "$want" ]]; then
    flip=1
    if [[ -z $cur ]]; then undo+=("$FW opfwd-off"); elif [[ $cur == all ]]; then undo+=("$FW opfwd-on"); else undo+=("$FW opfwd-on $cur"); fi
  fi
  if ((same && !guard && !flip)); then rm -rf -- "$w"; ok "$what"; return 0; fi
  if ((!same)) && ! "$FW" sfnet-check "$w/sfnet.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses these rules: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 0
  fi
  if ! act "load $load$([[ -n $want ]] && echo ", and forward for the operator devices$([[ -n $gw ]] && echo " and into the management subnets $gw") on $want alone"), undone in $roll minutes unless confirmed"; then
    rm -rf -- "$w"; return 0
  fi
  fw_arm "$roll" "${undo[0]}"
  for u in "${undo[@]:1}"; do fw_note "$roll" "$u"; done
  if ((!same)) && ! "$FW" sfnet-set "$w/sfnet.nft" "$stamp"; then rm -rf -- "$w"; conflict "nft refused the rules: nothing changed"; return 0; fi
  rm -rf -- "$w"
  if ((flip)); then
    if [[ -n $want ]]; then "$FW" opfwd-on "$want" || { conflict "could not turn forwarding on, on $want"; return 0; }
    else "$FW" opfwd-off; fi
  fi
  [[ -n $cut ]] && "$FW" guard-del
  [[ -n $gw ]] && "$FW" gwguard-del
  ok "$what"
}
"""


def _validate(p: dict, where: str):
    roll = str(p.get('rollback') or '')
    if not RIGHT_ROLLBACK.fullmatch(roll):
        raise ValueError(f'{where}: a change to the storage network rules needs a rollback timer of 1 to 9999 minutes: a wrong rule can cut the controller off')


def operator_words(network: dict | None, host: str) -> list[str]:
    """[cut, fwd, iface] for an access hub: the operator slice when any device, revoked ones too, was homed to this member, '1' when
    it forwards for devices homed to it now and is no hub of the hub topology (whose wg-forward step forwards already), and the
    interface. A management gateway (mgmtgw.py) forwards too, and has the interface. ['', '0', ''] for every other member."""
    from . import sfnet
    if not network:
        return ['', '0', '']
    hubs = {d.get(f'hub_{s}') for d in network.get('devices') or [] for s in ('a', 'b')}
    cut = sfnet.operator_slice(network) if host in hubs else None
    gateway = bool(sfnet.gateway_records(network, host))
    if not cut and not gateway:
        return ['', '0', '']
    m = sfnet.member(network, host) or {}
    fwd = (bool(sfnet.homed(network, host)) or gateway) and not (network.get('topology') == 'hub' and m.get('hub'))
    return [cut or '', '1' if fwd else '0', sfnet.iface_of(network)]


def forward_word(conn, network: dict | None, host: str) -> str:
    """The interfaces this member forwards on, comma-separated: an access hub the storage network interface alone (its devices reach
    members over it, in and out), a management gateway that and the LAN leg of each subnet it is a gateway of, as its last network
    reading shows it. Empty for a member that forwards nothing. Forwarding goes on there alone, never for the whole host (opfwd-on)."""
    from . import sfnet
    ops = operator_words(network, host)
    if ops[1] != '1':
        return ''
    out = [ops[2]]
    if conn is not None:
        from . import mgmtgw
        for rec in sfnet.gateway_records(network or {}, host):
            lan = mgmtgw.lan_address(conn, network, host, rec['subnet'])
            if lan and lan[1] not in out and re.fullmatch(r'[A-Za-z0-9_.@-]{1,15}', lan[1]):
                out.append(lan[1])
    return ','.join(out[:16])


def gateway_word(network: dict | None, host: str) -> str:
    """The management subnets this member is a gateway of (active or standby), comma-separated: what its way back shuts off from the
    interface. Empty for every other member."""
    from . import sfnet
    return ','.join(sorted({r['subnet'] for r in sfnet.gateway_records(network or {}, host)}))


def _args(conn, t) -> list[str]:
    """The table for this member (base64), its SHA-256, how many stored rules it holds, then operator_words, the scope, gateway_word and forward_word: from the
    controller when the script is written. No table when the host is no member or the rules do not build; the check says why, and
    the script refuses."""
    from . import accessrules, sfnetwork
    params = t.get('params') or {}
    host = str(t.get('host') or '')
    if conn is None:
        return ['', '', '0', '', '0', '', '', '', '']
    network = sfnetwork.load(conn)
    ops, gw, fwifs = operator_words(network, host), gateway_word(network, host), forward_word(conn, network, host)
    scope = 'operators' if params.get('scope') == 'operators' else ''
    if params.get('state') == 'absent':
        return ['', '', '0', *ops, '', gw, fwifs]
    try:
        text, n = accessrules.member_ruleset(conn, host, scope, params.get('lockports') or None)
    except (accessrules.AccessError, LookupError):
        return ['', '', '0', '', '0', '', '', '', '']
    raw = text.encode()
    return [base64.b64encode(raw).decode(), hashlib.sha256(raw).hexdigest(), str(n), *ops, scope, gw, fwifs]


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
        text, n = accessrules.member_ruleset(conn, h['name'], p.get('scope') or '', p.get('lockports') or None)
    except accessrules.AccessError as exc:
        say('crit', str(exc))
        return
    gw = gateway_word(network, h['name'])
    if gw:
        say('note', f'{h["name"]} is a management gateway: it forwards the controller and the operator devices into {gw} on the administration ports, '
                    f'masqueraded, and drops the rest; its way back shuts {gw} off from {iface}')
    fwifs = forward_word(conn, network, h['name'])
    if fwifs:
        say('note', f'turns forwarding on for {fwifs} alone, never for the whole host, and drops what would leave one it turned on through any other '
                    'interface; the way back puts each interface\'s forwarding as it was')
    if p.get('scope') == 'operators':
        say('note', f'loads table inet {accessrules.TABLE} on {h["name"]} with the operator devices\' rules only: what they reach through it, and on '
                    f'{iface} only the administration ports from them. No default deny: everything else on {iface} is let in as before')
        if p.get('rollback'):
            say('note', f'undone by itself in {p["rollback"]} minutes unless the next signed run from the controller, which needs the path to work, stops the timer')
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
    F('state', 'choice', 'Load or take off', options=['present', 'absent'], default='present'), ROLLBACK,
    F('scope', 'choice', 'What to load', options=['', 'operators'], added=True),
    F('lockports', 'ports', 'Administration ports a lockdown plan opens to the controller and the operator devices', added=True)],
    'help': 'Default deny on the storage network interface: what the network needs for itself, the rules from the storage '
            'network page in order, then log and drop. Needs a rollback timer.'},
    ('state', 'rollback'), lambda p: _when(p['state'], 'Storage network rules (default deny)'), _check, _ansible, args_of=_args)
changes.VALIDATE['sfnet-rules'] = _validate
changes.EXTRA_BASH.append(BASH)
