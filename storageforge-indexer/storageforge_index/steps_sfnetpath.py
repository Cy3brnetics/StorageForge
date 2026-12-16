"""The storage network's relay paths on a member (the ring design, section 3): three steps.

    sfnet-path        the path probe (ringpath.AGENT, storageforge-path) as a systemd service
    sfnet-relay       a relay member's forwarders: one unit per pair it carries (socat, or the learning relay for a pair with both
                      ends behind NAT), the meters in front, a rollback timer
    sfnet-path-drill  each path of each pair the member steers tried in turn: does it have two independent paths?

The probe pings each peer the member is the caller for over the network's interface every 2 seconds, reads `wg show`, and writes
what it saw to /var/lib/storageforge/sfnet-path.json, which the infrastructure reading carries to the controller (inframeasure
section `path`). While the network relays (sfnetwork.relaying) its configuration names the steer file the pull timer writes from
the signed paths it verified, and then it also points the endpoint of a pair it is the caller of at one of the pair's relays when the
direct path is down, and back again on a backoff. It sets no route, no rule and no allowed address; the relays' ports and services
are the reviewed sfnet-relay step's, under a rollback timer, so the probe's own step needs none.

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
from .steps_infra import ROLLBACK, _when
from .steps_sfnetrules import RIGHT_ROLLBACK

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
Description=Path probe of the private network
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
  if ! act "install the path probe and start it: it pings $n peers over the storage network and writes what it saw$(grep -qx "mode steer" "$w/conf" && echo ", and steers the pairs it calls through their relays as the signed paths say" || echo ", and switches nothing")"; then
    rm -rf -- "$w"; return 0
  fi
  mkdir -p -- "$(dirname -- "$bin")" "$(dirname -- "$cfg")" "$udir" "$(dirname -- "$state_file")" \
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
    what = ('It also steers: for a pair it is the caller of, when the direct path is down it points the peer\'s endpoint at a relay the '
            'signed paths name (the pull timer brings them), and tries the direct path again on a backoff. No route, rule or allowed '
            'address changes' if 'mode steer' in conf.splitlines() else 'It observes only: no endpoint, route or rule changes')
    say('note', f'installs storageforge-path as storageforge-path.service on {h["name"]}: every 2 s it pings {len(peers)} peer'
                f'{"" if len(peers) == 1 else "s"} over {sfnet.iface_of(network)} ({", ".join(peers) or "none yet"}) and writes what it saw '
                f'for the next reading. {what}')


def _ansible(t, conn=None):
    head = ('APPLY=1; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { echo "info: $*"; }; act() { echo "changed: $*"; }\n')
    words = changes.words_of(t['params'], ('state',)) + _args(conn, t)
    return changes.shell_task(t, head + BASH + '\nt_sfnet_path ' + ' '.join(f"'{w}'" for w in words) + '\n')


changes.register('sfnet-path', {'group': 'Network', 'label': 'Storage network path probe', 'fields': [
    F('state', 'choice', 'Install or remove', options=['present', 'absent'], default='present')],
    'help': 'The path probe of the storage network on a member: pings its peers over the network every 2 s and writes what it '
            'saw for the next reading. Where the network relays, it also steers the pairs it is the caller of through their relays, '
            'as the signed paths say.'},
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


# ── sfnet-relay: a relay member's forwarders, one socat unit per port, behind meters and a rollback timer ──
# The ring design, section 3: a relay copies sealed WireGuard datagrams of one pair from one UDP port of 44000-44999 to the callee's
# own WireGuard endpoint from the directory, and back. One hop, no key held, no routing: there is no ip_forward, so the host never
# becomes a router. Each port is a unit of its own, storageforge-relay@PORT.service, whose ExecStart is socat with its target
# written out; it runs as a user systemd makes for it with no capability, a read-only system, at most TasksMax processes (socat
# forks one per source, so a spoofed flood stops there) and MemoryMax. In front of the ports a table of the firewall tool's
# (storageforge_relay) drops what comes too fast from one source, then too fast from all of them together (a meter whose set is
# full lets a new source through, and the total still holds), and anything but the caller where the caller has a fixed address;
# the ports themselves are opened by the firewall tool, in whichever firewall the host runs. All of it under a rollback timer.
RELAY_RATE = '25000/second'            # datagrams a relay passes on from one source: a full WireGuard tunnel, and no flood
RELAY_BURST = 5000
RELAY_TOTAL = '50000/second'           # and from every source together, per port: what holds when the per-source set is full
RELAY_TOTAL_BURST = 10000
# seconds without a datagram before socat lets a source go: the caller's probe pings through its relay every few seconds, so its own
# source never idles while the pair is relayed, and sources that are spoofed are gone within the minute
RELAY_IDLE = 60
RELAY_TASKS = 16
# socat forks a child per source; at the unit's TasksMax a fork fails and socat exits, which a flood of spoofed sources would do on
# purpose. max-children (socat 1.7.4 and later) makes it wait for a free child instead, below the limit
RELAY_CHILDREN = RELAY_TASKS - 4
RELAY_MEMORY = '32M'
RELAY_TABLE = 'storageforge_relay'
_LABEL = re.compile(r'[^A-Za-z0-9 ._:-]')
# The learning relay (learnfwd.py) for a pair with both ends behind NAT: no target to send to, so not socat. One Python process per
# port, of the standard library alone, which learns the two ends from their handshakes (its docstring says how, and what an
# attacker can do). It shares the units' name, their limits and the table's meters with socat's, and is installed beside them.
LEARN_PROGRAM = '/usr/local/sbin/storageforge-learn'
LEARN_TASKS = 4                        # one thread; a fork is never needed


def _label(text) -> str:
    return _LABEL.sub('', str(text or ''))[:63]


def _ep(text) -> tuple[str, int]:
    from . import sfnet
    got = sfnet.split_endpoint(text)
    if not got or got[1] is None:
        raise ValueError(f'{text!r} is not an address and a port')
    return got[0], got[1]


def relay_unit(port: int, target: str, what: str = '') -> str:
    """storageforge-relay@PORT.service: socat from the port to the callee's endpoint (target, address:port or [v6]:port)."""
    addr, tport = _ep(target)
    v6 = ':' in addr
    listen = f'UDP{6 if v6 else 4}-LISTEN:{int(port)},fork,reuseaddr,max-children={RELAY_CHILDREN}'
    to = f'UDP6:[{addr}]:{tport}' if v6 else f'UDP4:{addr}:{tport}'
    return f"""[Unit]
Description=Relay of the private network: UDP {int(port)} to one peer{f" ({_label(what)})" if what else ""}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=socat -T {RELAY_IDLE} {listen} {to}
DynamicUser=yes
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
TasksMax={RELAY_TASKS}
MemoryMax={RELAY_MEMORY}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"""


def learn_program() -> str:
    """The learning relay's program text, as it is installed on a relay member."""
    from pathlib import Path
    from . import learnfwd
    return Path(learnfwd.__file__).read_text(encoding='utf-8')


def learn_unit(port: int, keys: list, what: str = '') -> str:
    """storageforge-relay@PORT.service for a pair only a learning relay can carry: storageforge-learn on the port, knowing the two
    ends by their public keys (keys: each end's keys, its key and its next one while it rotates), under the socat unit's limits."""
    from . import sfnet
    ends = [[k for k in e if isinstance(k, str) and sfnet.WGKEY.fullmatch(k)] for e in keys]
    if len(ends) != 2 or not all(ends):
        raise ValueError('a learning relay needs the public keys of both ends of its pair')
    argv = f'python3 -I -S {LEARN_PROGRAM} run --port {int(port)} ' + ' '.join(f'--key {",".join(e)}' for e in ends)
    return f"""[Unit]
Description=Learning relay of the private network: UDP {int(port)} between two peers behind NAT{f" ({_label(what)})" if what else ""}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={argv}
DynamicUser=yes
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
TasksMax={LEARN_TASKS}
MemoryMax={RELAY_MEMORY}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"""


def relay_nft(work: list[dict]) -> str:
    """The relay member's table: per port, a source other than the caller dropped where the caller has a fixed address (pin), then
    over RELAY_RATE from one source, then over RELAY_TOTAL from all of them, then a counter. It accepts nothing: the firewall tool
    opens the ports."""
    lines = [f'table inet {RELAY_TABLE} {{',
             '\tcounter relay_dropped { comment "relay: over the rate, or not from the caller" }',
             '\tset relay_rate4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }',
             '\tset relay_rate6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }',
             '\tchain input {', '\t\ttype filter hook input priority -160; policy accept;']
    for x in sorted(work, key=lambda x: x['port']):
        what = f'relay {x["port"]}: {_label(" and ".join(x["pair"].split(chr(10))))}, generation {int(x.get("gen") or 1)}'
        if x.get('learn'):
            # a learning relay: either end may call from either family, from no fixed address (both are behind NAT)
            lines += [f'\t\tmeta nfproto {nf} udp dport {x["port"]} update @{st} {{ {fam} saddr limit rate over {RELAY_RATE} burst {RELAY_BURST} packets }} '
                      f'counter name "relay_dropped" drop comment "{what}, learning: over the rate"'
                      for nf, fam, st in (('ipv4', 'ip', 'relay_rate4'), ('ipv6', 'ip6', 'relay_rate6'))]
            lines += [f'\t\tudp dport {x["port"]} limit rate over {RELAY_TOTAL} burst {RELAY_TOTAL_BURST} packets counter name "relay_dropped" drop '
                      f'comment "{what}, learning: over the rate of all sources"',
                      f'\t\tudp dport {x["port"]} counter comment "{what}, learning"']
            continue
        addr, _ = _ep(x['to'])
        fam, st = ('ip6', 'relay_rate6') if ':' in addr else ('ip', 'relay_rate4')
        nf = 'ipv6' if fam == 'ip6' else 'ipv4'
        m = f'meta nfproto {nf} udp dport {x["port"]}'
        if x.get('pin'):
            lines.append(f'\t\t{m} {fam} saddr != {x["pin"]} counter name "relay_dropped" drop comment "{what}: not from the caller"')
        lines += [f'\t\t{m} update @{st} {{ {fam} saddr limit rate over {RELAY_RATE} burst {RELAY_BURST} packets }} '
                  f'counter name "relay_dropped" drop comment "{what}: over the rate"',
                  f'\t\t{m} limit rate over {RELAY_TOTAL} burst {RELAY_TOTAL_BURST} packets counter name "relay_dropped" drop '
                  f'comment "{what}: over the rate of all sources"',
                  f'\t\t{m} counter comment "{what}"']
    return '\n'.join(lines + ['\t}', '}']) + '\n'


def relay_blob(work: list[dict]) -> str:
    """What the step carries for a relay member: a line per port (relay PORT base64-of-its-unit for socat, learn PORT ... for a
    learning relay), the learning relay's program when a port needs it (prog base64), and the table (nft base64)."""
    out = []
    for x in sorted(work, key=lambda x: x['port']):
        what = x['pair'].replace(chr(10), ' and ')
        unit = learn_unit(x['port'], x['keys'], what) if x.get('learn') else relay_unit(x['port'], x['to'], what)
        out.append(f'{"learn" if x.get("learn") else "relay"} {int(x["port"])} {base64.b64encode(unit.encode()).decode()}')
    if any(x.get('learn') for x in work):
        out.append(f'prog {base64.b64encode(learn_program().encode()).decode()}')
    if work:
        out.append(f'nft {base64.b64encode(relay_nft(work).encode()).decode()}')
    return '\n'.join(out) + ('\n' if out else '')


# Uses act, ok, conflict, info, fw_tool, fw_need_nft, fw_arm, fw_note, fw_id and pkg_add of the change script. No apostrophes.
RELAY_BASH = r"""
t_sfnet_relay() { local state=${1:-present} roll=${2:-} blob=${3:-} sum=${4:-} n=${5:-0} udir=${SF_UNIT_DIR:-/etc/systemd/system} w stamp k p b u id m
  local -a want=() have=() undo=() add=() drop=() newunit=() open=() shut=()
  local nftsame=1 nftnew=0 needsocat=0 needpy=0 progdo=0 prog=${SF_SBIN:-/usr/local/sbin}/storageforge-learn
  if [[ ! $roll =~ ^[1-9][0-9]{0,3}$ ]]; then
    conflict "a relay needs a rollback timer: it opens ports and starts services on this host"; return 0
  fi
  if ! command -v systemctl >/dev/null || [[ ! -d ${SF_SYSTEMD_RUN:-/run/systemd/system} ]]; then
    conflict "a relay runs as systemd services, and systemd does not run this host: it cannot relay"; return 0
  fi
  if [[ $state != absent && ( -z $blob || ! $sum =~ ^[0-9a-f]{64}$ ) ]]; then
    conflict "this plan brings no relay ports for this host: it is not a relay of the storage network, or carries no pair"; return 0
  fi
  fw_tool
  fw_need_nft || return 0
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  mkdir -p "$w/units"
  if [[ $state != absent ]]; then
    if ! printf "%s" "$blob" | base64 -d >"$w/blob" 2>/dev/null || [[ $(sha256sum "$w/blob" | cut -c1-64) != "$sum" ]]; then
      rm -rf -- "$w"; conflict "the relay ports did not decode to what the controller wrote: nothing changed"; return 0
    fi
    while read -r k p b; do
      case $k in
        relay|learn) [[ $p =~ ^44[0-9]{3}$ ]] || { rm -rf -- "$w"; conflict "a relay port is not one of 44000-44999: nothing changed"; return 0; }
               printf "%s" "$b" | base64 -d >"$w/units/$p" 2>/dev/null || { rm -rf -- "$w"; conflict "a relay unit did not decode: nothing changed"; return 0; }
               want+=("$p")
               if [[ $k == learn ]]; then needpy=1; else needsocat=1; fi ;;
        prog) printf "%s" "$p" | base64 -d >"$w/prog" 2>/dev/null || { rm -rf -- "$w"; conflict "the learning relay did not decode: nothing changed"; return 0; } ;;
        nft) printf "%s" "$p" | base64 -d >"$w/relay.nft" 2>/dev/null || { rm -rf -- "$w"; conflict "the relay table did not decode: nothing changed"; return 0; } ;;
      esac
    done <"$w/blob"
    if ((needpy)) && [[ ! -s $w/prog ]]; then rm -rf -- "$w"; conflict "a learning relay port came without its program: nothing changed"; return 0; fi
    if ((needpy)) && ! command -v python3 >/dev/null; then
      if ((!APPLY)); then info "python3 is not installed: the run installs it, for the learning relay"
      else
        for m in apt-get dnf yum zypper pacman apk; do command -v "$m" >/dev/null && break; done
        pkg_add "$m" python3 >/dev/null 2>&1
        command -v python3 >/dev/null || { rm -rf -- "$w"; conflict "python3 did not install: a learning relay needs it"; return 0; }
      fi
    fi
    if ((needpy)) && command -v python3 >/dev/null && [[ $(python3 -I -S "$w/prog" version 2>/dev/null) != LEARN-VERSION* ]]; then
      rm -rf -- "$w"; conflict "the learning relay does not run with the python3 here (3.6 or later runs it): nothing changed"; return 0
    fi
    if ((needsocat)) && ! command -v socat >/dev/null; then
      if ((!APPLY)); then info "socat is not installed: the run installs it"
      else
        for m in apt-get dnf yum zypper pacman apk; do command -v "$m" >/dev/null && break; done
        pkg_add "$m" socat >/dev/null 2>&1
        command -v socat >/dev/null || { rm -rf -- "$w"; conflict "socat did not install: a relay needs it"; return 0; }
      fi
    fi
    if ((needsocat)) && command -v socat >/dev/null && ! grep -q max-children < <(socat -hh 2>/dev/null); then
      rm -rf -- "$w"; conflict "socat here is older than 1.7.4 and has no max-children, without which a flood stops the relay: nothing changed"; return 0
    fi
  fi
  for u in "$udir"/storageforge-relay@*.service; do
    [[ -e $u ]] || continue
    p=${u##*@}; p=${p%.service}
    [[ $p =~ ^44[0-9]{3}$ ]] && have+=("$p")
  done
  for p in "${want[@]}"; do
    id=$(fw_id allow udp "$p" - - input)
    if ! cmp -s "$w/units/$p" "$udir/storageforge-relay@$p.service"; then newunit+=("$p"); add+=("$p")
    elif ! systemctl is-active -q "storageforge-relay@$p.service" 2>/dev/null; then add+=("$p"); fi
    "$FW" has "$id" allow udp "$p" - - input || open+=("$p")
  done
  for p in "${have[@]}"; do
    [[ " ${want[*]} " == *" $p "* ]] || drop+=("$p")
  done
  if [[ -s $w/relay.nft ]]; then "$FW" relay-same "$w/relay.nft" || nftsame=0
  elif "$FW" relay-has; then nftsame=0; fi
  # the learning relay's program: put in place where a port needs it, taken away where none does
  if ((needpy)); then cmp -s -- "$w/prog" "$prog" || progdo=1
  elif [[ -e $prog ]]; then progdo=2; fi
  if [[ $state == absent ]]; then
    for p in "${have[@]}"; do id=$(fw_id allow udp "$p" - - input); "$FW" has "$id" allow udp "$p" - - input && shut+=("$p"); done
  else
    for p in "${drop[@]}"; do id=$(fw_id allow udp "$p" - - input); "$FW" has "$id" allow udp "$p" - - input && shut+=("$p"); done
  fi
  if ((${#add[@]} == 0 && ${#drop[@]} == 0 && ${#open[@]} == 0 && ${#shut[@]} == 0 && nftsame && progdo == 0)); then
    rm -rf -- "$w"
    if [[ $state == absent ]]; then ok "this host relays nothing"; else ok "this host relays ${#want[@]} port(s): ${want[*]}"; fi
    echo "RELAY-UNITS ${sum:--} ${want[*]}"; return 0
  fi
  if [[ -s $w/relay.nft && $nftsame == 0 ]] && ! "$FW" relay-check "$w/relay.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses the relay table: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 0
  fi
  if [[ $state == absent ]]; then m="stop the relay of the storage network on this host: ${#have[@]} port(s) closed and their services removed"
  else m="relay ${#want[@]} pair(s) of the storage network: UDP ${want[*]}, each a service with no capability (socat, or the learning relay for a pair behind NAT at both ends), under meters"; fi
  if ! act "$m, undone in $roll minutes unless confirmed"; then rm -rf -- "$w"; return 0; fi
  stamp=${STAMP:-$(date +%Y%m%d-%H%M%S)}-$$
  # the way back, in the order the changes are made (the timer undoes the last first)
  ((nftsame)) || undo+=("$FW relay-back $stamp")
  if ((progdo)); then
    if [[ -e $prog ]]; then cp -f -- "$prog" "$prog.before-$stamp"; undo+=("mv -f -- $prog.before-$stamp $prog")
    else undo+=("rm -f -- $prog"); fi
  fi
  for p in "${open[@]}"; do undo+=("$FW remove $(fw_id allow udp "$p" - - input) allow udp $p - - input"); done
  for p in "${shut[@]}"; do undo+=("$FW ensure $(fw_id allow udp "$p" - - input) allow udp $p - - input"); done
  for p in "${newunit[@]}" "${drop[@]}"; do
    u=$udir/storageforge-relay@$p.service
    if [[ -e $u ]]; then cp -f -- "$u" "$udir/.storageforge-relay@$p.service.before-$stamp"
      undo+=("mv -f -- $udir/.storageforge-relay@$p.service.before-$stamp $u && systemctl daemon-reload && systemctl enable -q --now storageforge-relay@$p.service")
    else undo+=("systemctl disable -q --now storageforge-relay@$p.service; rm -f -- $u; systemctl daemon-reload"); fi
  done
  # nothing to undo when only a unit in place that had stopped is started again
  if ((${#undo[@]})); then
    fw_arm "$roll" "${undo[0]}"
    for u in "${undo[@]:1}"; do fw_note "$roll" "$u"; done
  fi
  if ((!nftsame)); then
    if [[ -s $w/relay.nft ]]; then "$FW" relay-set "$w/relay.nft" "$stamp" || { rm -rf -- "$w"; conflict "nft refused the relay table"; return 0; }
    else "$FW" relay-del "$stamp"; fi
  fi
  for p in "${drop[@]}"; do
    systemctl disable -q --now "storageforge-relay@$p.service" >/dev/null 2>&1
    rm -f -- "$udir/storageforge-relay@$p.service"
  done
  for p in "${shut[@]}"; do "$FW" remove "$(fw_id allow udp "$p" - - input)" allow udp "$p" - - input; done
  if ((progdo == 1)); then
    mkdir -p -- "$(dirname -- "$prog")"
    install -m 0755 "$w/prog" "$prog.part" && mv -f -- "$prog.part" "$prog" || { rm -rf -- "$w"; conflict "could not put the learning relay in place"; return 0; }
  fi
  mkdir -p -- "$udir"
  for p in "${newunit[@]}"; do
    install -m 0644 "$w/units/$p" "$udir/.storageforge-relay@$p.service.part" && mv -f -- "$udir/.storageforge-relay@$p.service.part" "$udir/storageforge-relay@$p.service" \
      || { rm -rf -- "$w"; conflict "could not put the relay service for UDP $p in place"; return 0; }
  done
  rm -rf -- "$w"
  systemctl daemon-reload >/dev/null 2>&1
  for p in "${open[@]}"; do
    "$FW" ensure "$(fw_id allow udp "$p" - - input)" allow udp "$p" - - input || { conflict "could not open UDP $p"; return 0; }
  done
  for p in "${add[@]}"; do
    systemctl enable -q "storageforge-relay@$p.service" >/dev/null 2>&1 && systemctl restart "storageforge-relay@$p.service" >/dev/null 2>&1 \
      || { conflict "systemd would not start the relay service for UDP $p"; return 0; }
  done
  ((progdo == 2)) && rm -f -- "$prog"
  if [[ $state == absent ]]; then ok "this host relays nothing now"; else ok "this host relays ${#want[@]} port(s): ${want[*]}"; fi
  echo "RELAY-UNITS ${sum:--} ${want[*]}"
}
"""


def _relay_args(conn, t) -> list[str]:
    """The ports this relay carries (relay_blob, base64) with its SHA-256 and how many: from the controller when the script is
    written. Empty when it carries none; the check says why, and the script refuses."""
    from . import sfnetwork
    if conn is None or (t.get('params') or {}).get('state') == 'absent':
        return ['', '', '0']
    network = sfnetwork.load(conn)
    work = sfnetwork.relay_work(network, str(t.get('host') or '')) if network else []
    if not work:
        return ['', '', '0']
    blob = relay_blob(work).encode()
    return [base64.b64encode(blob).decode(), hashlib.sha256(blob).hexdigest(), str(len(work))]


def _relay_validate(p: dict, where: str):
    if not RIGHT_ROLLBACK.fullmatch(str(p.get('rollback') or '')):
        raise ValueError(f'{where}: a relay needs a rollback timer of 1 to 9999 minutes: it opens ports and starts services')


def _relay_check(conn, c, h, p, say):
    from . import sfnetwork
    if not p.get('rollback'):
        say('crit', 'a relay needs a rollback timer: it opens ports and starts services on this host')
    if p.get('state') == 'absent':
        say('note', f'stops every relay service on {h["name"]}, closes their ports and takes the relay table away')
        return
    network = sfnetwork.load(conn)
    work = sfnetwork.relay_work(network, h['name']) if network else []
    if not work:
        say('crit', f'{h["name"]} carries no pair as a relay of the storage network: give it the relay role, and run the network plan')
        return
    for x in work:
        a, b = x['pair'].split('\n')
        if x.get('learn'):
            say('note', f'UDP {x["port"]}: relays {a} and {b}, both behind NAT, as storageforge-relay@{x["port"]}.service: the learning relay '
                        f'({LEARN_PROGRAM}, Python\'s standard library), which both ends call. It learns an end only from a handshake whose '
                        'mac1 is keyed for the other, commits it only when the other end answers it, and passes sealed datagrams between the '
                        f'two by their receiver index, as a user of its own with no capability, a read-only system, at most {LEARN_TASKS} '
                        f'tasks and {RELAY_MEMORY} of memory')
            continue
        say('note', f'UDP {x["port"]}: relays {a} and {b} ({x["caller"]} calls), sealed datagrams to {x["to"]} and back, as '
                    f'storageforge-relay@{x["port"]}.service: socat as a user of its own with no capability, a read-only system, at most '
                    f'{RELAY_TASKS} processes and {RELAY_MEMORY} of memory' + (f'; only from {x["pin"]}' if x.get('pin') else ''))
    say('note', f'in front of the ports, at most {RELAY_RATE} datagrams from one source and {RELAY_TOTAL} from all of them; no forwarding '
                'is turned on, so the host does not route')
    if p.get('rollback'):
        say('note', f'undone by itself in {p["rollback"]} minutes unless the next signed run from the controller, which needs the path to work, stops the timer')


def _relay_ansible(t, conn=None):
    return changes.shell_task(t, 'echo "conflict: a relay needs a rollback timer, which an Ansible export does not have: deploy the plan from the controller" >&2; exit 1')


changes.register('sfnet-relay', {'group': 'Network', 'label': 'Storage network relay', 'fields': [
    F('state', 'choice', 'Relay or stop', options=['present', 'absent'], default='present'), ROLLBACK],
    'help': 'A relay member of the storage network: one service per pair it carries, copying sealed WireGuard datagrams from a '
            'port of 44000-44999 to the callee (socat), or between two ends behind NAT that both call it (the learning relay), behind '
            'rate meters. No forwarding, no key. Needs a rollback timer.'},
    ('state', 'rollback'), lambda p: _when(p['state'], 'Storage network relay'), _relay_check, _relay_ansible, args_of=_relay_args)
changes.VALIDATE['sfnet-relay'] = _relay_validate
changes.EXTRA_BASH.append(RELAY_BASH)

RELAY_PUT = re.compile(r'^RELAY-UNITS ([0-9a-f]{64}|-)((?: 44\d{3})*) ?$', re.M)


def _relay_heard(db, host, tasks, output):
    """After an apply on host whose run ended clean and whose rollback timer was confirmed (changes' on_confirmed): the ports the
    step said run there, kept on the member (sfnetwork.record_relay); the signed paths name only relays whose ports are in place. A
    run that failed, or whose confirm never came, is not heard: its timer puts back what was there, and the record still says so."""
    from . import sfnetwork
    said = RELAY_PUT.findall(output or '')
    if not said:
        return
    sha, ports = said[-1]
    conn = db.connect()
    try:
        sfnetwork.record_relay(conn, host, [int(p) for p in ports.split()], None if sha == '-' else sha)
    finally:
        conn.close()


changes.EXTRA['sfnet-relay']['on_confirmed'] = _relay_heard


# ── sfnet-path-drill: does this member have two independent paths? ──
# For each pair this member steers (its steer file, from the signed paths), the drill holds the pair on its direct path, then on each
# of its relays, for up to DRILL_HOLD seconds each, through the path probe's force file (it expires by itself, so a drill that dies
# ends on its own), pings the peer over the tunnel on each, and lets the probe have the pair back. Two paths that work, of which
# relays in one failure domain count once, are two independent paths. A ping counts for a path only when WireGuard still has the peer
# there after it: an answer that came another way (WireGuard follows the other end) is no answer of that path. A pair with both ends
# behind NAT (a learning pair) is drilled from its anchor: it is held on its direct path (when both ends have an endpoint) and on
# each learning relay for as long as the other end takes to come round to it (learn_hold), and only its relays count, since such a
# pair has no direct way in (lockdown.direct_way). It changes no rule, route or allowed address.
DRILL_HOLD = 30

DRILL_BASH = r"""
t_sfnet_path_drill() { local peers=${1:-} hold=${2:-30} steer=${SF_PATH_STEER:-/var/lib/storageforge/sfnet-steer.conf} force=${SF_PATH_FORCE:-/run/storageforge/path.force}
  local k a b c d key addr name idx t ok good total=0 two=0 line dom want iface lh learn kind
  local -A ADDR=() NAMEOF=() DOM=() DIRECT=() LHOLD=()
  [[ $hold =~ ^[1-9][0-9]?$ ]] || hold=30
  if [[ -z $peers ]]; then conflict "this plan brings no pair for this host to drill: it steers none, or is no member"; return 0; fi
  while read -r k a b c d; do
    case $k in
      peer) [[ $a =~ ^[A-Za-z0-9+/]{43}=$ && $b =~ ^[0-9a-fA-F.:]{2,45}$ ]] && ADDR[$a]=$b NAMEOF[$a]="$c${d:+ $d}" ;;
      learn) [[ $a =~ ^[A-Za-z0-9+/]{43}=$ && $b =~ ^[0-9a-fA-F.:]{2,45}$ && $c =~ ^[1-9][0-9]{0,3}$ && -n $d ]] && ADDR[$a]=$b LHOLD[$a]=$c NAMEOF[$a]=$d ;;
      domain) [[ -n $a ]] && DOM[$a]=$b ;;
    esac
  done < <(printf "%s" "$peers" | base64 -d 2>/dev/null)
  if ! command -v systemctl >/dev/null || ! systemctl is-active -q storageforge-path.service 2>/dev/null; then
    conflict "the path probe does not run here: the drill holds a pair on a path through it"; return 0
  fi
  [[ -r $steer ]] || { conflict "there is no steer file here: the probe has taken no signed paths yet (the pull timer brings them)"; return 0; }
  act "hold each pair this host steers on each of its paths for up to $hold s, ping the peer over it, and give the pair back to the probe" || return 0
  mkdir -p -- "$(dirname -- "$force")"
  iface=$(awk "\$1 == \"iface\" { print \$2; exit }" "${SF_PATH_CONF:-/etc/storageforge/path.conf}" 2>/dev/null)
  [[ $iface =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || iface=sf0
  local -a keys=() vias=() veps=()
  while read -r k a b c d; do
    if [[ $k == path && -n ${ADDR[$a]:-} && -z ${LHOLD[$a]:-} ]]; then keys+=("$a"); DIRECT[$a]=$b
    elif [[ $k == learn && -n ${LHOLD[$a]:-} && -z ${DIRECT[$a]+x} ]]; then keys+=("$a"); DIRECT[$a]=
    elif [[ $k == learnhow && -n ${LHOLD[$a]:-} && $c != - ]]; then DIRECT[$a]=$c; fi
  done <"$steer"
  ((${#keys[@]})) || { conflict "the signed paths name no pair this host steers to drill"; return 0; }
  for key in "${keys[@]}"; do
    vias=() veps=() learn=0 lh=$hold kind=
    if [[ -n ${LHOLD[$key]:-} ]]; then learn=1 lh=${LHOLD[$key]} kind=" (learning relay)"; fi
    while read -r k a b c d; do
      [[ ( $k == via && $learn == 0 ) || ( $k == learn && $learn == 1 ) ]] && [[ $a == "$key" ]] && vias+=("$c${d:+ $d}") veps+=("$b")
    done <"$steer"
    name=${NAMEOF[$key]} addr=${ADDR[$key]} good=0
    local -A seen_dom=()
    for ((idx = -1; idx < ${#vias[@]}; idx++)); do
      if ((idx < 0)) && [[ -z ${DIRECT[$key]:-} ]]; then
        info "$name: no direct path to try: neither end can call the other$kind"; echo "PATH-DRILL-LEG $key -1 0"; continue
      fi
      printf "force %s %s %s\n" "$key" "$idx" "$(( $(date +%s) + lh ))" >"$force.part" && mv -f -- "$force.part" "$force"
      ok=0
      # only once the probe has pointed the peer at this path (it reads the force file each round): a ping before would go the old way
      if ((idx < 0)); then want=${DIRECT[$key]}; else want=${veps[idx]}; fi
      for ((t = 0; t < lh; t++)); do
        [[ $(wg show "$iface" endpoints 2>/dev/null | awk -v k="$key" "\$1 == k { print \$2 }") == "$want" ]] && break
        sleep 1
      done
      if ((t < lh)); then
        for ((; t < lh; t++)); do
          # an answer counts only while WireGuard still has the peer on this path: one that came another way says nothing of it
          if ping -n -c 1 -W 1 "$addr" >/dev/null 2>&1 \
             && [[ $(wg show "$iface" endpoints 2>/dev/null | awk -v k="$key" "\$1 == k { print \$2 }") == "$want" ]]; then ok=1; break; fi
        done
      fi
      if ((idx < 0)); then line="direct"; dom="direct"; else line="relay ${vias[idx]}"; dom=${DOM[${vias[idx]}]:-relay:${vias[idx]}}; fi
      if ((ok)); then
        if ((idx < 0 && learn)); then
          info "$name: direct works, and is not counted: both ends are behind NAT, so nothing keeps it open"
        else
          info "$name: $line works$kind"
          [[ -z ${seen_dom[$dom]:-} ]] && good=$((good + 1))
          seen_dom[$dom]=1
        fi
      else info "$name: $line does not answer$kind"; fi
      echo "PATH-DRILL-LEG $key $idx $ok"
    done
    unset seen_dom
    rm -f -- "$force"
    total=$((total + 1))
    if ((good >= 2)); then two=$((two + 1)); echo "PATH-DRILL $key two"; ok "$name: two independent paths ($good)$kind"
    else echo "PATH-DRILL $key one"; conflict "$name: fewer than two independent paths work ($good)$kind"; fi
  done
  rm -f -- "$force"
  info "$two of $total pair(s) have two independent paths"
}
"""


def _drill_args(conn, t) -> list[str]:
    """The pairs this member steers with relays (peer KEY ADDRESS NAME lines), the learning pairs it anchors (learn KEY ADDRESS HOLD
    NAME) and each relay's failure domain (domain RELAY DOMAIN), base64, and how long it holds a path."""
    from . import sfnetwork
    host = str(t.get('host') or '')
    hold = str((t.get('params') or {}).get('hold') or DRILL_HOLD)
    if conn is None:
        return ['', hold]
    network = sfnetwork.load(conn)
    lines = sfnetwork.drill_lines(network, host) if network else []
    return [base64.b64encode(''.join(f'{x}\n' for x in lines).encode()).decode() if lines else '', hold if hold.isdigit() else str(DRILL_HOLD)]


def _drill_check(conn, c, h, p, say):
    from . import sfnetwork
    network = sfnetwork.load(conn)
    lines = sfnetwork.drill_lines(network, h['name']) if network else []
    pairs = [x.split(' ', 3)[3] for x in lines if x.startswith('peer ')]
    learning = [(x.split(' ', 4)[4], x.split(' ', 4)[3]) for x in lines if x.startswith('learn ')]
    if not pairs and not learning:
        say('crit', f'{h["name"]} steers no relayed pair of the storage network: nothing to drill')
        return
    if pairs:
        say('note', f'holds {", ".join(pairs)} on the direct path and then on each relay for up to {p.get("hold") or DRILL_HOLD} s, pings over '
                    'each, and gives the pair back to the path probe. Traffic of the pair may stall for a few seconds; nothing else changes')
    for name, hold in learning:
        say('note', f'holds {name} (both ends behind NAT: a learning relay) on its direct path and then on each learning relay for up to {hold} s, '
                    f'while {name} comes round to it, pings over each, and counts only the relays. Traffic of the pair may stall for up to that long')


def _drill_ansible(t, conn=None):
    head = ('APPLY=1; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; info() { echo "info: $*"; }; act() { echo "changed: $*"; }\n')
    words = _drill_args(conn, t)
    return changes.shell_task(t, head + DRILL_BASH + '\nt_sfnet_path_drill ' + ' '.join(f"'{w}'" for w in words) + '\n')


changes.register('sfnet-path-drill', {'group': 'Network', 'label': 'Storage network path drill', 'fields': [
    F('hold', 'number', 'Seconds to hold each path', placeholder=str(DRILL_HOLD))],
    'help': 'Tries each path of each pair the member steers, the direct one and every relay, and says whether it has two independent paths.'},
    (), lambda p: 'Storage network path drill', _drill_check, _drill_ansible, args_of=_drill_args)
changes.EXTRA_BASH.append(DRILL_BASH)

DRILL_SAID = re.compile(r'^PATH-DRILL ([A-Za-z0-9+/]{43}=) (two|one)$', re.M)


def drill_heard(conn, network: dict | None, host: str, output: str, now: int | None = None) -> list[tuple[str, str]]:
    """What a drill on host said of each pair it steers, kept by the peer's name (sfnet_path_drills): the lockdown's two proven paths
    (lockdown.preflight) read it, for a day. A key that is no member's now is left out."""
    from . import lockdown
    by_key = {m.get('public_key'): m['host'] for m in (network or {}).get('members') or [] if m.get('public_key')}
    out = []
    for key, result in DRILL_SAID.findall(output or ''):
        peer = by_key.get(key)
        if peer:
            lockdown.record_drill(conn, host, peer, result, now)
            out.append((peer, result))
    return out


def _drill_output(db, host, tasks, output):
    from . import sfnetwork
    conn = db.connect()
    try:
        drill_heard(conn, sfnetwork.load(conn), host, output)
    finally:
        conn.close()


changes.EXTRA['sfnet-path-drill']['on_output'] = _drill_output
