"""The sfnet-path step: the path probe of the storage network (ringpath.AGENT, storageforge-path) on a member, as a systemd service.

The probe pings each peer the member is the caller for over the network's interface every 2 seconds, reads `wg show`, and writes
what it saw to /var/lib/storageforge/sfnet-path.json, which the infrastructure reading carries to the controller (inframeasure
section `path`). This version observes only: it sets no endpoint, no route and no rule, so the step needs no rollback timer.

The program and its configuration come from the controller when the script is written (args_of), each as base64 with its SHA-256,
and the host checks both and has bash read the program (`bash -n`) before anything is put in place. sfnetwork.tasks() plans the
step for every active member while the network measures (sfnetwork.set_measure), and again when the configuration a reading shows
is not the one wanted; absent takes it off. Each run prints `PATH-PROBE <conf hash>` (empty once removed) for what is in place, which
the controller keeps (sfnetwork.record_path), so the next plans do not plan the step again before a reading shows it. A host
without systemd gets no probe and the step says so, as no fault: its peers probe it.
"""
from __future__ import annotations

import base64
import hashlib
import re

from . import changes
from .changes import F
from .steps_infra import _when

# Uses act, ok and conflict of the change script. No apostrophes: the script text is checked for them.
BASH = r"""
t_sfnet_path() { local state=${1:-present} prog=${2:-} psum=${3:-} conf=${4:-} csum=${5:-} n=${6:-0}
  local bin=${SF_PATH_BIN:-/usr/local/sbin/storageforge-path} cfg=${SF_PATH_CONF:-/etc/storageforge/path.conf} udir=${SF_UNIT_DIR:-/etc/systemd/system}
  local state_file=${SF_PATH_STATE:-/var/lib/storageforge/sfnet-path.json} unit=storageforge-path.service w
  if [[ $state == absent ]]; then
    if [[ ! -e $bin && ! -e $udir/$unit && ! -e $cfg ]]; then ok "there is no path probe here"; echo "PATH-PROBE "; return 0; fi
    act "stop the path probe and remove it" || return 0
    command -v systemctl >/dev/null && systemctl disable --now "$unit" >/dev/null 2>&1
    rm -f -- "$bin" "$udir/$unit" "$cfg" "$state_file"
    command -v systemctl >/dev/null && systemctl daemon-reload >/dev/null 2>&1
    ok "the path probe is removed"
    echo "PATH-PROBE "
    return 0
  fi
  if [[ -z $prog || -z $conf || ! $psum =~ ^[0-9a-f]{64}$ || ! $csum =~ ^[0-9a-f]{64}$ ]]; then
    conflict "this plan brings no path probe for this host: it is not an active member of the storage network"; return 0
  fi
  local id
  id=$(printf "%s" "$conf" | base64 -d 2>/dev/null | sed -n "s/^conf \([0-9a-f]\{64\}\)\$/\1/p" | tail -n 1)
  if ! command -v systemctl >/dev/null || [[ ! -d ${SF_SYSTEMD_RUN:-/run/systemd/system} ]]; then
    ok "no systemd here, and the path probe runs as a systemd service: none is installed, and its peers probe this host"
    echo "PATH-PROBE $id"; return 0
  fi
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! printf "%s" "$prog" | base64 -d >"$w/prog" 2>/dev/null || [[ $(sha256sum "$w/prog" | cut -c1-64) != "$psum" ]] \
     || ! printf "%s" "$conf" | base64 -d >"$w/conf" 2>/dev/null || [[ $(sha256sum "$w/conf" | cut -c1-64) != "$csum" ]]; then
    rm -rf -- "$w"; conflict "the path probe did not decode to what the controller wrote: nothing changed"; return 0
  fi
  if ! bash -n "$w/prog" 2>/dev/null; then rm -rf -- "$w"; conflict "bash cannot read the path probe: nothing changed"; return 0; fi
  cat >"$w/unit" <<SF_PATH_UNIT
[Unit]
Description=Path probe of the private network (observe only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$bin run
Restart=always
RestartSec=5
Nice=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/storageforge
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
MemoryMax=64M
TasksMax=64

[Install]
WantedBy=multi-user.target
SF_PATH_UNIT
  if cmp -s "$w/prog" "$bin" && cmp -s "$w/conf" "$cfg" && cmp -s "$w/unit" "$udir/$unit" && systemctl is-active -q "$unit" 2>/dev/null; then
    rm -rf -- "$w"; ok "the path probe is running, observing $n peers"; echo "PATH-PROBE $id"; return 0
  fi
  if ! act "install the path probe and start it: it pings $n peers over the storage network and writes what it saw, and switches nothing"; then
    rm -rf -- "$w"; return 0
  fi
  mkdir -p -- "$(dirname -- "$bin")" "$(dirname -- "$cfg")" "$udir" /var/lib/storageforge \
    && install -m 0755 "$w/prog" "$bin.part" && mv -f -- "$bin.part" "$bin" \
    && install -m 0644 "$w/conf" "$cfg.part" && mv -f -- "$cfg.part" "$cfg" \
    && install -m 0644 "$w/unit" "$udir/$unit.part" && mv -f -- "$udir/$unit.part" "$udir/$unit" \
    || { rm -rf -- "$w"; conflict "could not put the path probe in place"; return 0; }
  rm -rf -- "$w"
  systemctl daemon-reload >/dev/null 2>&1
  if systemctl enable -q "$unit" >/dev/null 2>&1 && systemctl restart "$unit" >/dev/null 2>&1; then
    ok "the path probe runs, observing $n peers"
    echo "PATH-PROBE $id"
  else
    conflict "the path probe is in place, and systemd would not start it"
  fi
}
"""


def _args(conn, t) -> list[str]:
    """The program and this member's configuration (base64), each with its SHA-256, and how many peers it probes: from the
    controller when the script is written. Empty when the host is no active member; the check says why, and the script refuses."""
    from . import ringpath, sfnetwork
    if conn is None or (t.get('params') or {}).get('state') == 'absent':
        return ['', '', '', '', '0']
    network = sfnetwork.load(conn)
    conf = sfnetwork.path_conf(network, str(t.get('host') or ''), conn) if network else None
    if not conf:
        return ['', '', '', '', '0']
    prog = ringpath.AGENT.encode()
    n = sum(1 for line in conf.splitlines() if line.startswith('peer '))
    return [base64.b64encode(prog).decode(), hashlib.sha256(prog).hexdigest(), base64.b64encode(conf.encode()).decode(),
            hashlib.sha256(conf.encode()).hexdigest(), str(n)]


def _check(conn, c, h, p, say):
    from . import sfnet, sfnetwork
    if p.get('state') == 'absent':
        say('note', f'stops the path probe on {h["name"]} and removes it, its configuration and its state')
        return
    network = sfnetwork.load(conn)
    if not network:
        say('crit', 'there is no storage network yet')
        return
    conf = sfnetwork.path_conf(network, h['name'], conn)
    if not conf:
        say('crit', f'{h["name"]} is not an active member of the storage network with a key')
        return
    peers = [line.split(' ', 4)[4] for line in conf.splitlines() if line.startswith('peer ')]
    say('note', f'installs storageforge-path as storageforge-path.service on {h["name"]}: every 2 s it pings {len(peers)} peer'
                f'{"" if len(peers) == 1 else "s"} over {sfnet.iface_of(network)} ({", ".join(peers) or "none yet"}) and writes what it saw '
                'for the next reading. It observes only: no endpoint, route or rule changes')


def _ansible(t, conn=None):
    head = ('APPLY=1; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { echo "info: $*"; }; act() { echo "changed: $*"; }\n')
    words = changes.words_of(t['params'], ('state',)) + _args(conn, t)
    return changes.shell_task(t, head + BASH + '\nt_sfnet_path ' + ' '.join(f"'{w}'" for w in words) + '\n')


changes.register('sfnet-path', {'group': 'Network', 'label': 'Storage network path probe', 'fields': [
    F('state', 'choice', 'Install or remove', options=['present', 'absent'], default='present')],
    'help': 'The path probe of the storage network on a member: pings its peers over the network every 2 s and writes what it '
            'saw for the next reading. Observe only: it switches nothing.'},
    ('state',), lambda p: _when(p['state'], 'Storage network path probe'), _check, _ansible, args_of=_args)
changes.EXTRA_BASH.append(BASH)

PUT = re.compile(r'^PATH-PROBE ?([0-9a-f]{64})?$', re.M)


def _heard(db, host, tasks, output):
    """After an apply on host: what the step said is in place, kept on the member (sfnetwork.record_path). Nothing when it did not
    get that far."""
    from . import sfnetwork
    said = PUT.findall(output or '')
    if not said:
        return
    conn = db.connect()
    try:
        sfnetwork.record_path(conn, host, said[-1])
    finally:
        conn.close()


changes.EXTRA['sfnet-path']['on_output'] = _heard
