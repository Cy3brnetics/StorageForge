"""The ssh-pq-kex plan step: make a managed host's sshd offer post-quantum key exchange (pqpolicy.py has the policy and the lists).

What it writes, and nothing else:

    /etc/ssh/sshd_config.d/10-storageforge-pq-kex.conf    KexAlgorithms <list>, and the list sshd had before, for pq-first
    /etc/ssh/sshd_config                                    an Include of sshd_config.d at its top, only when it has none

sshd keeps the first value it reads for a keyword, so the drop-in is named 10-: it sorts before a distribution's own drop-ins (RHEL's
50-redhat.conf sets no KexAlgorithms today, but Include order is what decides). The list is worked out on the host: what its OpenSSH
knows (`ssh -Q kex`, the client and sshd are one build) of pqpolicy.PQ_KEX, in that order. pq-first adds the classical algorithms sshd
offered before the step, minus the post-quantum ones.

It refuses and changes nothing when the host's OpenSSH has no post-quantum key exchange (RHEL 8, OpenSSH before 8.5), or cannot read an
Include (before 8.2). sshd -t reads the result before sshd is reloaded; a rejected change is put back from a copy taken first, and so is
one another line overrules (sshd -T must answer the intended list). A rollback timer undoes it unless StorageForge can still reach the
host, as the firewall steps do: pq-only refuses every client without post-quantum key exchange, StorageForge's own included if its
OpenSSH were old. state absent removes the drop-in (the undo), and leaves the Include, which other drop-ins may need.
"""
from __future__ import annotations

import shlex

from . import changes, pqpolicy
from .changes import F
from .steps_infra import ROLLBACK

MODES = ('pq-only', 'pq-first')
ARGS = ('mode', 'state', 'rollback')

BASH = r"""
# ── post-quantum key exchange for sshd (the ssh-pq-kex step) ─────────
pq_sshd_kex() { { sshd -T "$@" 2>/dev/null || true; } | awk 'tolower($1) == "kexalgorithms" { print $2; exit }'; }
pq_kex_without() { # what sshd -T answers with the drop-in out of the way: a copy of sshd_config whose Include lines name the files they match but it
  local main=$1 conf=$2 d=$3 t line w f out words
  t=$(mktemp) || return 0
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line =~ ^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]+(.*)$ ]]; then
      out=""
      read -ra words <<<"${BASH_REMATCH[1]}"
      for w in "${words[@]}"; do
        [[ $w == /* ]] || w=$d/$w
        while IFS= read -r f; do [[ $f -ef $conf ]] || out+=" $f"; done < <(compgen -G "$w")
      done
      [[ -z $out ]] || printf "Include%s\n" "$out"
    else
      printf "%s\n" "$line"
    fi
  done <"$main" >"$t"
  pq_sshd_kex -f "$t"; rm -f "$t"
}
pq_reload() { systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service sshd reload >/dev/null 2>&1 || service ssh reload >/dev/null 2>&1; }
pq_backup() { # a copy of sshd_config and the drop-in, and one script that puts them back: for a rejected change now, and for the rollback timer
  local bk=$1 main=$2 conf=$3
  mkdir -p "$bk" || { conflict "could not write $bk"; return 1; }
  chmod 0700 "$bk"; find "${bk%/*}" -maxdepth 1 -name "before-*" -mtime +7 -exec rm -rf {} + 2>/dev/null || true
  cp -a "$main" "$bk/main" || { conflict "could not copy $main"; return 1; }
  [[ -e $conf ]] && cp -a "$conf" "$bk/conf"
  { printf "#!/bin/sh\n# Written by StorageForge (the ssh-pq-kex step): puts sshd back as the copy in this folder has it.\n"
    printf "cp -a %s/main %s\n" "$bk" "$main"
    printf "if [ -e %s/conf ]; then cp -a %s/conf %s; else rm -f %s; fi\n" "$bk" "$bk" "$conf" "$conf"
    printf "systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service sshd reload >/dev/null 2>&1 || service ssh reload >/dev/null 2>&1\n"; } >"$bk/restore.sh"
}
t_ssh_pq_kex() { local mode=${1:-pq-only} state=${2:-present} roll=${3:-}
  local d=${SF_SSH_DIR:-/etc/ssh} bk=${SF_PQKEX_STATE:-/var/lib/storageforge/ssh-pq-kex}/before-$STAMP
  local main=$d/sshd_config conf=$d/sshd_config.d/10-storageforge-pq-kex.conf
  local have k pq="" list="" before="" cur ver err said w inc=1
  command -v sshd >/dev/null || { conflict "sshd is not installed on this host"; return 0; }
  if [[ $state == absent ]]; then
    [[ -e $conf ]] || { ok "sshd has no key exchange setting from StorageForge"; return 0; }
    act "remove $conf: sshd offers its own default key exchange again" || return 0
    pq_backup "$bk" "$main" "$conf" || return 0
    if [[ -n $roll ]]; then fw_tool; fw_arm "$roll" "sh $bk/restore.sh"; fi
    rm -f "$conf"
    err=$(mktemp)
    if ! sshd -t 2>"$err"; then said=$(cat "$err"); rm -f "$err"; sh "$bk/restore.sh"; conflict "sshd -t rejected its configuration without $conf, so it was put back: $said"; return 0; fi
    rm -f "$err"
    pq_reload || { sh "$bk/restore.sh"; conflict "sshd did not reload, so $conf was put back"; return 0; }
    [[ -n $roll ]] || rm -rf "$bk"
    ok "removed $conf: sshd offers $(pq_sshd_kex)"
    return 0
  fi
  [[ $mode == pq-only || $mode == pq-first ]] || { conflict "mode is pq-only or pq-first"; return 0; }
  command -v ssh >/dev/null || { conflict "the OpenSSH client is not installed: ssh -Q kex says what this OpenSSH build supports"; return 0; }
  ver=$(ssh -V 2>&1 | head -n 1)
  have=" $(ssh -Q kex </dev/null 2>/dev/null | tr "\n" " ") "
  for k in @PQ@; do [[ $have == *" $k "* ]] && pq+=${pq:+,}$k; done
  [[ -n $pq ]] || { conflict "this host has no post-quantum key exchange ($ver): OpenSSH 8.5 or later has sntrup761x25519, 9.9 mlkem768x25519 (RHEL 8 has neither). Nothing is changed"; return 0; }
  if [[ $ver =~ OpenSSH_([0-9]+)\.([0-9]+) ]] && ((BASH_REMATCH[1] < 8 || (BASH_REMATCH[1] == 8 && BASH_REMATCH[2] < 2))); then
    conflict "this OpenSSH ($ver) cannot Include sshd_config.d (8.2 or later can): set KexAlgorithms in $main by hand. Nothing is changed"; return 0
  fi
  [[ -r $main ]] || { conflict "$main cannot be read here"; return 0; }
  cur=$(pq_sshd_kex)
  if [[ -z $cur ]]; then
    if ((APPLY)); then conflict "sshd -T gives nothing here, so its configuration cannot be read: nothing is changed"; else missing "sshd -T needs root to read the configuration: run the report with sudo"; fi
    return 0
  fi
  grep -qiE "^[[:space:]]*Include[[:space:]]+([^[:space:]]*/)?sshd_config\.d/\*\.conf" "$main" || inc=0
  # what sshd offered before this step: from the drop-in once it is there, since sshd -T then answers with the drop-in in place. A
  # drop-in without that line (made by hand, or by an earlier version that wrote "none") leaves it unknown: sshd -T is asked again
  # with the drop-in out of the way
  before=$cur
  if [[ -e $conf ]]; then
    before=$(awk '$1 == "#" && $2 == "before:" { print $3; exit }' "$conf")
    [[ $before != none ]] || before=""
    [[ -n $before ]] || before=$(pq_kex_without "$main" "$conf" "$d")
  fi
  if [[ -z $before && $mode == pq-first ]]; then
    conflict "$conf does not say what sshd offered before it, and sshd -T without it gives nothing: remove it (state: absent) and run the step again. Nothing is changed"; return 0
  fi
  list=$pq
  if [[ $mode == pq-first ]]; then       # only names this OpenSSH knows: a bad header never reaches KexAlgorithms
    for k in ${before//,/ }; do [[ ,@PQC@, == *",$k,"* || ,$list, == *",$k,"* || $have != *" $k "* ]] || list+=,$k; done
  fi
  w=$(mktemp) || { conflict "could not make a temporary file"; return 0; }
  { printf "# Written by StorageForge (the ssh-pq-kex step, %s). sshd keeps the first KexAlgorithms it reads: this file sorts first.\n" "$mode"
    [[ -z $before ]] || printf "# before: %s\n" "$before"
    printf "KexAlgorithms %s\n" "$list"; } >"$w"
  if ((inc)) && cmp -s "$w" "$conf" && [[ $cur == "$list" ]]; then
    rm -f "$w"; ok "sshd offers $mode key exchange: $list"; return 0
  fi
  act "make sshd offer $mode key exchange: $list (it offers $cur)$( ((inc)) || echo ", and Include sshd_config.d at the top of $main")" || { rm -f "$w"; return 0; }
  pq_backup "$bk" "$main" "$conf" || { rm -f "$w"; return 0; }
  if [[ -n $roll ]]; then fw_tool; fw_arm "$roll" "sh $bk/restore.sh"; fi
  if ((!inc)); then
    if ! { { printf "Include %s/sshd_config.d/*.conf\n" "$d"; cat "$main"; } >"$main.storageforge-new" && chmod --reference="$main" "$main.storageforge-new" && mv -f "$main.storageforge-new" "$main"; }; then
      rm -f "$w" "$main.storageforge-new"; sh "$bk/restore.sh"; conflict "could not add the Include to $main: it was put back"; return 0
    fi
  fi
  mkdir -p "${conf%/*}"; install -m 0644 "$w" "$conf"; rm -f "$w"
  command -v restorecon >/dev/null && restorecon "$conf" "$main" 2>/dev/null || true
  err=$(mktemp)
  if ! sshd -t 2>"$err"; then
    said=$(cat "$err"); rm -f "$err"; sh "$bk/restore.sh"
    conflict "sshd -t rejected it, so everything was put back: $said"; return 0
  fi
  rm -f "$err"
  cur=$(pq_sshd_kex)
  if [[ $cur != "$list" ]]; then
    sh "$bk/restore.sh"
    conflict "with $conf in place sshd answers kexalgorithms $cur, not $list: an earlier line of its configuration wins. Everything was put back"; return 0
  fi
  durable "$conf" "$main"
  pq_reload || { sh "$bk/restore.sh"; conflict "sshd did not reload, so everything was put back"; return 0; }
  [[ -n $roll ]] || rm -rf "$bk"
  ok "sshd offers $mode key exchange: $list"
}
""".replace('@PQC@', ','.join(pqpolicy.PQ_KEX)).replace('@PQ@', ' '.join(pqpolicy.PQ_KEX))


def _check(conn, c, h, p, say):
    p = {**p, 'mode': p.get('mode') or 'pq-only', 'state': p.get('state') or 'present'}     # empty is the default
    if p['mode'] not in MODES:
        say('crit', 'mode is pq-only or pq-first')
        return
    if p['state'] == 'absent':
        say('note', 'removes the drop-in: sshd offers its default key exchange again, classical included')
        return
    r = pqpolicy.current_offer(conn, 'host', h['name'])
    if r and r['offered'] and not r['pq']:
        banner = r.get('banner') or 'its OpenSSH'
        if pqpolicy.mode_for(conn, subject_type='host', subject=h['name']) == 'strict':
            # the step is delivered over SSH like any other: under strict, a host that offers classical only is not reached at all
            say('crit', f'{h["name"]} offered no post-quantum key exchange when it was last probed ({banner}), and the policy is strict with no '
                        'exception for it, so the controller cannot reach it to run this step: grant it a temporary exception first, and remove '
                        'it once the step has run')
        say('warn', f'{h["name"]} offered no post-quantum key exchange when it was last probed ({banner}): if its OpenSSH has none (before 8.5), the step refuses and changes nothing')
    if p['mode'] == 'pq-only':
        say('warn', 'pq-only refuses every client without post-quantum key exchange: paramiko-based tools, PuTTY before 0.78, OpenSSH clients before 9.0 '
                    'and many appliances can no longer log in' + ('' if p['rollback'] else '. Stage a rollback timer to be safe'))
    else:
        say('note', 'pq-first offers post-quantum key exchange first, then the classical algorithms sshd offered before')
    say('note', 'sshd -t checks the result and sshd -T must answer the intended list; anything else is put back before sshd reloads')


def _title(p) -> str:
    if p.get('state') == 'absent':
        return 'Stop setting the SSH server key exchange'
    return f'SSH server: {"post-quantum key exchange first" if p.get("mode") == "pq-first" else "post-quantum key exchange only"}'


HEAD = ('APPLY=1; STAMP=$(date +%Y%m%d-%H%M%S); ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { :; }\n'
        'act() { echo "changed: $*"; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }; durable() { sync; }; '
        'fw_arm() { [[ -n $1 ]] || return 0; conflict "a rollback timer is not available from an Ansible export: leave the rollback empty"; }; fw_tool() { :; }\n')


def _ansible(t, conn=None):
    q = shlex.quote
    own = changes.words_of(t['params'], ARGS)
    return changes.shell_task(t, HEAD + BASH + '\nt_ssh_pq_kex ' + ' '.join(q(a) for a in own) + '\n')


changes.register('ssh-pq-kex', {'group': 'Hardening', 'label': 'Post-quantum SSH key exchange', 'fields': [
    F('mode', 'choice', 'Offer', options=list(MODES), default='pq-only'),
    F('state', 'choice', 'Set or remove', options=['present', 'absent'], default='present'), ROLLBACK],
    'help': 'Makes sshd offer post-quantum key exchange (mlkem768x25519, sntrup761x25519), worked out from what the host\'s OpenSSH has, in '
            'sshd_config.d/10-storageforge-pq-kex.conf. pq-only refuses every client without it: paramiko-based tools, PuTTY before 0.78, '
            'OpenSSH clients before 9.0 and many appliances. pq-first keeps the classical algorithms after them. A host whose OpenSSH has '
            'none (before 8.5, such as RHEL 8) is refused and left as it is.'},
    ARGS, _title, _check, _ansible)
changes.EXTRA_BASH.append(BASH)
