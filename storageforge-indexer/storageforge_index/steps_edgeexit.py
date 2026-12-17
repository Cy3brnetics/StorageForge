"""The plan steps of SF Edge's exit, on the main controller (the SF Edge design, "The exit"). Not lab-tested.

    edge-exit         run the exit (the Dockerfile's edgeexit target) on a Docker host as the compose project sf-edge-exit: the exit,
                      CrowdSec in its network namespace, and Authelia under the profile login (phase 6). It enrols with a one-time
                      token from the edge controller, which reaches the host from the vault as edge-site's does, and is spliced into
                      nothing but a file only root reads. CrowdSec's bouncer key is made on the host, once, and never leaves it.
                      absent: `docker compose down` and the files removed, the volumes (its keys, its certificates) kept
    edge-exit-purge   destructive: removes the exit's volumes
    edge-route        the exit fetches its newest bundle now and says whether it serves a resource. The resource itself, its
                      rules and its targets are planned on the edge controller (its Resources page); this is the main side's check
                      that what was published there is served
    edge-cert         the exit asks its ACME authority for a resource's certificate now, over HTTP-01 through itself, and installs
                      it (it also does so by itself every ten minutes for what it lacks or what ends within 30 days)
    edge-dnat         on a Proxmox VE host with one public address: forwards 80, 443 and the edge network's WireGuard port(s), and
                      nothing else, to the exit's guest, as nftables table ip storageforge_edge_dnat. Always with a rollback timer,
                      through storageforge-fwrules (steps_infra.py), as the storage network's rules are. A management port (22, 8006,
                      and the edge controller's 8470 and 8471) is never forwarded: refused when the plan is saved, by the check, by
                      the table's writer and by the host's script. The edge controller's API is reached over the edge network only,
                      even with the controller in the exit's guest

<dir> is /etc/storageforge-edge-exit. Hosts with Podman instead of Docker are not handled yet.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import shlex

from . import changes, steps_tunnels
from .changes import F
from .secretstore import SECRET_DIR, secret_ok
from . import steps_edge
from .steps_infra import ROLLBACK, _when

PROJECT = 'sf-edge-exit'
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
RIGHT_ROLLBACK = re.compile(r'[1-9]\d{0,3}')
EXIT_ARGS = ('secret', 'url', 'image', 'wg_port', 'state')
DNAT_ARGS = ('state', 'rollback')


# The compose file and the forwards are pure text, shared with the edge controller's own wizard (storageforge_edge/composefiles.py,
# which needs no main controller): one source for both.
from storageforge_edge.composefiles import (CROWDSEC_IMAGE, DNAT_TABLE, IFACE, NEVER, RELAY_FIRST, RELAY_PORTS_DEFAULT, TCP_PORTS, DnatError, dnat_ruleset,  # noqa: E402,F401
                                            exit_compose, parse_udp_ports, worker_image)


# ── what runs on the host ───────────────────────────────────────────
# Uses act, ok, conflict and the tunnel steps' secret helpers; edge-dnat uses fw_tool, fw_need_nft and fw_arm. No apostrophes.
BASH = r"""
# ── the edge exit, as a compose service ─────────────────────────────
edge_exit_running() { [[ -n $(docker compose -p sf-edge-exit -f "$1" --env-file "$2" ps --status running -q exit 2>/dev/null) ]]; }
edge_exit_cmd() { local d=${SF_EDGE_EXIT_DIR:-/etc/storageforge-edge-exit}; docker compose -p sf-edge-exit -f "$d/compose.yml" --env-file "$d/env" exec -T exit storageforge-edge-exit "$@"; }

t_edge_exit() { local secret=$1 url=$2 image=$3 wgport=$4 state=${5:-present} compose64=${6:-} d=${SF_EDGE_EXIT_DIR:-/etc/storageforge-edge-exit} f compose want rc i key
  f=$(tun_secret_file "$secret"); compose=$d/compose.yml
  if ! command -v docker >/dev/null; then
    if [[ $state == absent ]]; then ok "Docker is not installed, so no exit runs here from it"; return 0; fi
    conflict "Docker is not installed: this step runs the exit as a compose service (a host with Podman alone is not handled yet)"; return 0
  fi
  if [[ $state == absent ]]; then
    if [[ ! -e $compose ]]; then ok "no exit started by StorageForge is here"; return 0; fi
    act "stop the exit and CrowdSec and remove their compose file, token and key. The volumes stay, with the exit keys and certificates: edge-exit-purge removes them" || return 0
    if ! docker compose -p sf-edge-exit -f "$compose" --env-file "$d/env" down >/dev/null 2>&1; then conflict "docker compose down failed: docker compose -p sf-edge-exit -f $compose down says why"; return 0; fi
    rm -f "$d/token" "$d/env" "$d/crowdsec-key" "$compose"
    ok "the exit no longer runs here: what it published is no longer reached through it. Its keys stay in the volume sf-edge-exit_state"
    return 0
  fi
  docker compose version >/dev/null 2>&1 || { conflict "the docker compose plugin is not installed"; return 0; }
  want=$(printf "%s" "$compose64" | base64 -d 2>/dev/null) || want=
  if [[ -z $want ]]; then conflict "this plan brings no compose file for the exit: its settings are not valid"; return 0; fi
  if [[ ! -r $f && -e $compose && $(cat "$compose") == "$want" && -s $d/token && -s $d/env && -s $d/crowdsec-key ]] && edge_exit_running "$compose" "$d/env"; then
    ok "the exit runs here ($image), for ${url:-its edge controller over the edge network}, on 80, 443 and $wgport/udp"; return 0
  fi
  if [[ ! -r $f && ! -s $d/token ]]; then tun_secret_missing "$f" "$secret" "exit enrolment token"; return 0; fi
  act "run the exit ($image) for ${url:-its edge controller, which it reaches over the edge network,} as the compose project sf-edge-exit, from $compose: it publishes 80 and 443 and $wgport/udp and nothing else. Its token goes in $d/token and the CrowdSec key it makes here in $d/env and $d/crowdsec-key, which only root reads" || return 0
  mkdir -p "$d" && chmod 0700 "$d" || { conflict "could not make $d"; return 0; }
  if [[ -r $f ]]; then
    rc=0; tun_secret_take "$f" "$d/token" || rc=$?
    if ((rc)); then conflict "the file at $f does not hold an enrolment token: one line, as the edge controller showed it"; return 0; fi
  fi
  if [[ ! -s $d/env ]]; then
    key=$(od -An -tx1 -N32 /dev/urandom | tr -d " \n")
    [[ ${#key} -eq 64 ]] || { conflict "could not make the CrowdSec key"; return 0; }
    ( umask 077; printf "STORAGEFORGE_EDGE_CROWDSEC_KEY=%s\n" "$key" >"$d/env" ) || { conflict "could not write $d/env"; return 0; }
  fi
  # Compose takes the secret of a read-only service from a file only: the key is in a file of its own, and in env for CrowdSec
  if [[ ! -s $d/crowdsec-key ]]; then
    key=; while IFS= read -r i; do [[ $i == STORAGEFORGE_EDGE_CROWDSEC_KEY=* ]] && key=${i#*=}; done <"$d/env"
    [[ ${#key} -eq 64 ]] || { conflict "$d/env holds no CrowdSec key"; return 0; }
    ( umask 077; printf "%s" "$key" >"$d/crowdsec-key" ) || { conflict "could not write $d/crowdsec-key"; return 0; }
  fi
  if [[ ! -e $compose || $(cat "$compose") != "$want" ]]; then
    ( umask 077; printf "%s\n" "$want" >"$compose.new" ) && mv -f "$compose.new" "$compose" || { rm -f "$compose.new"; conflict "could not write $compose"; return 0; }
  fi
  if ! docker compose -p sf-edge-exit -f "$compose" --env-file "$d/env" up -d >/dev/null 2>&1; then
    conflict "docker compose up failed: docker compose -p sf-edge-exit -f $compose --env-file $d/env up -d says why (an image this host cannot pull, or 80 or 443 taken, is the usual reason)"; return 0
  fi
  for i in 1 2 3 4 5 6; do sleep "${SF_TUNNEL_WAIT:-1}"; edge_exit_running "$compose" "$d/env" || break; done
  if ! edge_exit_running "$compose" "$d/env"; then
    conflict "the exit did not stay running: docker compose -p sf-edge-exit logs exit says why (a token used up or out of date, a controller it cannot reach, or no WireGuard in this kernel)"; return 0
  fi
  rm -f -- "$f"
  ok "the exit runs here: deny by default, behind its WAF. The token is in $d/token and on no command line, and the copy in $f is removed"
}

t_edge_exit_purge() { local project=$1 d=${SF_EDGE_EXIT_DIR:-/etc/storageforge-edge-exit} v gone=
  command -v docker >/dev/null || { ok "Docker is not installed: there are no volumes to remove"; return 0; }
  if [[ $project != sf-edge-exit ]]; then conflict "only the compose project sf-edge-exit, which edge-exit makes, is removed here"; return 0; fi
  if [[ -e $d/compose.yml ]]; then conflict "the exit is still set up here: run edge-exit with state absent first"; return 0; fi
  for v in state root logs crowdsec-data crowdsec-config authelia-config; do docker volume inspect "sf-edge-exit_$v" >/dev/null 2>&1 && gone="$gone sf-edge-exit_$v"; done
  if [[ -z $gone ]]; then ok "no volume of the exit is here"; return 0; fi
  act "remove the volumes$gone: the exit keys, its certificates and their keys, its logs and CrowdSec state. It has to enrol again, with a new token" || return 0
  for v in $gone; do docker volume rm "$v" >/dev/null 2>&1 || { conflict "docker volume rm $v failed: is a container still using it?"; return 0; }; done
  ok "the volumes$gone are removed"
}

edge_exit_here() { local d=${SF_EDGE_EXIT_DIR:-/etc/storageforge-edge-exit}
  command -v docker >/dev/null || { conflict "Docker is not installed: no exit runs here"; return 1; }
  [[ -e $d/compose.yml ]] || { conflict "no exit started by StorageForge is here: run edge-exit first"; return 1; }
  edge_exit_running "$d/compose.yml" "$d/env" || { conflict "the exit is not running: docker compose -p sf-edge-exit logs exit says why"; return 1; }
}

t_edge_route() { local name=$1 out
  edge_exit_here || return 0
  edge_exit_cmd pull-once >/dev/null 2>&1
  if out=$(edge_exit_cmd route "$name" 2>&1); then ok "$out"; else conflict "$out"; fi
}

t_edge_cert() { local domain=$1 out
  edge_exit_here || return 0
  out=$(edge_exit_cmd cert list 2>&1)
  act "ask the ACME authority for a certificate for $domain now, proved over HTTP-01 through this exit" || return 0
  if out=$(edge_exit_cmd cert issue "$domain" 2>&1); then ok "$(printf "%s" "$out" | head -n 1)"; else conflict "$(printf "%s" "$out" | head -c 600)"; fi
}

# ── the forwards to an exit on a Proxmox VE host with one public address ──
t_edge_dnat() { local state=${1:-present} roll=${2:-} rules=${3:-} sum=${4:-} what=${5:-} w stamp
  if [[ ! $roll =~ ^[1-9][0-9]{0,3}$ ]]; then
    conflict "the forwards to an exit need a rollback timer: a wrong forward on the public interface can cut this host off"; return 0
  fi
  fw_tool
  fw_need_nft || return 0
  stamp=${STAMP:-$(date +%Y%m%d-%H%M%S)}-$$
  if [[ $state == absent ]]; then
    if ! "$FW" edgednat-has; then ok "no forward to an exit is here"; return 0; fi
    act "take the forwards to the exit away: 80, 443 and the WireGuard port are this host again" || return 0
    fw_arm "$roll" "$FW edgednat-back $stamp"
    if "$FW" edgednat-del "$stamp"; then ok "the forwards to the exit are off"; else conflict "could not take the forwards off"; fi
    return 0
  fi
  if [[ -z $rules || ! $sum =~ ^[0-9a-f]{64}$ ]]; then conflict "this plan brings no forwards: its settings are not valid"; return 0; fi
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 0; }
  if ! printf "%s" "$rules" | base64 -d >"$w/dnat.nft" 2>/dev/null || [[ $(sha256sum "$w/dnat.nft" | cut -c1-64) != "$sum" ]]; then
    rm -rf -- "$w"; conflict "the forwards did not decode to what the controller wrote: nothing changed"; return 0
  fi
  if grep -Eq "dport (22|8006|8470|8471)([^0-9]|$)|:(22|8006|8470|8471)([^0-9]|$)" "$w/dnat.nft"; then
    rm -rf -- "$w"; conflict "these forwards name a management port (22, 8006, 8470 or 8471), which is never forwarded to an exit: nothing changed"; return 0
  fi
  if "$FW" edgednat-same "$w/dnat.nft"; then rm -rf -- "$w"; ok "the forwards to the exit are in place: $what"; return 0; fi
  if ! "$FW" edgednat-check "$w/dnat.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses these forwards: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 0
  fi
  if ! act "forward $what, undone in $roll minutes unless confirmed. 22 and 8006 stay this host, and the edge controller is never forwarded"; then rm -rf -- "$w"; return 0; fi
  fw_arm "$roll" "$FW edgednat-back $stamp"
  if "$FW" edgednat-set "$w/dnat.nft" "$stamp"; then ok "the forwards to the exit are in place: $what"; else conflict "nft refused the forwards: nothing changed"; fi
  rm -rf -- "$w"
}
"""


# ── checks ──────────────────────────────────────────────────────────
def _exit_args(conn, t) -> list[str]:
    p = t.get('params') or {}
    if p.get('state') == 'absent':
        return ['']
    try:
        dev = p.get('devices_port')
        text = exit_compose(str(p.get('url') or ''), str(p.get('image') or ''), int(p.get('wg_port') or 0),
                            devices_port=int(dev) if dev not in (None, '') else None, dns=p.get('dns') == 'yes', dot=p.get('dot') == 'yes',
                            relay_ports=relay_ports_of(p))
    except (ValueError, TypeError):
        return ['']
    return [base64.b64encode(text.encode()).decode()]


RELAY_CHOICES = [str(RELAY_PORTS_DEFAULT), '0', '8', '32', '64', '128', '256']


def relay_ports_of(p: dict) -> int:
    """The step's relay ports: the default when not given, else the number (exit_compose and dnat_ruleset refuse one out of 0-1000)."""
    v = p.get('relay_ports')
    if v in (None, ''):
        return RELAY_PORTS_DEFAULT
    try:
        return int(v)
    except (TypeError, ValueError):
        return -1


def _check_exit(conn, c, h, p, say):
    if not secret_ok(p, say):
        return
    if p['state'] == 'absent':
        say('note', 'stops the exit and CrowdSec StorageForge started here and removes their compose file, token and key. The volumes stay, with the '
                    'exit\'s keys and certificates, so it comes back as the same node; edge-exit-purge removes them. What it published is no longer reached')
        return
    if p.get('url') and not steps_edge.EDGE_URL.fullmatch(p['url']):
        say('crit', 'the edge controller is https://address:port, as its nodes reach it, such as https://edge.example.net:8470, or nothing')
    elif not p.get('url'):
        say('note', 'no edge controller URL: the token has to be one that enrols over the edge network (the controller calls the exit at the '
                    'public address given when the token was made). Only a controller whose link has not joined its network needs the URL')
    if not steps_edge.IMAGE.fullmatch(p['image'] or ''):
        say('crit', 'the image is the exit\'s image, built from the Dockerfile\'s edgeexit target, such as registry.example.net/storageforge-edgeexit:0.6.15.8')
    try:
        port = int(p.get('wg_port') or 0)
    except (TypeError, ValueError):
        port = 0
    if not 1024 <= port <= 65535 or port in NEVER:
        say('crit', 'the WireGuard port is the edge network\'s port (the edge controller\'s Network tab, or net show there), 1024 to 65535')
    dev = p.get('devices_port')
    if dev not in (None, ''):
        try:
            dev = int(dev)
        except (TypeError, ValueError):
            dev = 0
        if not 1024 <= dev <= 65535 or dev in NEVER or dev == port:
            say('crit', 'the remote devices\' port is the one the edge controller\'s Devices tab shows, 1024 to 65535, not the edge network\'s')
        else:
            say('warn', f'also publishes {dev}/udp, for remote devices: WireGuard answers only devices whose key the edge controller added')
    rp = relay_ports_of(p)
    if not 0 <= rp <= 1000:
        say('crit', 'the relay ports published are 0 to 1000')
    elif rp:
        say('warn', f'also publishes {RELAY_FIRST}-{RELAY_FIRST + rp - 1}/udp, the edge network\'s relay ports: the exit passes sealed WireGuard '
                    'packets on between two other nodes of the edge network, only for the pairs the edge controller signed. With Docker\'s '
                    f'default userland proxy that is {2 * rp} small docker-proxy processes on the host (none with "userland-proxy": false)')
    else:
        say('note', 'publishes no relay ports: this exit relays nothing for the other nodes')
    say('note', f'the enrolment token is read on {h["name"]} from {SECRET_DIR}/{p["secret"]}: before running, storageforge-index vault send-secret {p["secret"]} --host {h["name"]}. '
                'It is put in a file only root reads and handed to the container as a secret, never on a command line. CrowdSec\'s bouncer key is made on the host')
    say('warn', f'publishes 80 and 443 (tcp) and {port or "the WireGuard port"}/udp of {h["name"]} to the internet. Every resource is deny by default: '
                'what no rule on the edge controller allows gets a 403, and the WAF blocks from the start')
    say('note', 'needs Docker with the compose plugin, WireGuard and nf_tables in the kernel. The exit\'s firewall is its own network namespace\'s, not the host\'s. '
                'Pulls the CrowdSec image (pinned by digest; Wolfi does not package it, a recorded supply-chain exception). Not lab-tested')


def _check_exit_purge(conn, c, h, p, say):
    if p.get('project') != PROJECT:
        say('crit', f'the compose project is {PROJECT}, the one edge-exit makes')
    say('warn', 'removes the exit\'s keys, its certificates, its logs and CrowdSec\'s state: it has to enrol again with a new token, and get its certificates again')


def _check_route(conn, c, h, p, say):
    if not NAME.fullmatch(p.get('name') or ''):
        say('crit', 'the resource is named as on the edge controller: lower case letters, digits and dashes')
    say('note', f'the exit on {h["name"]} fetches its newest bundle and says whether it serves {p.get("name")}. The resource, its rules and its targets '
                'are planned on the edge controller (Resources), each with its own review: this changes nothing')


def _check_cert(conn, c, h, p, say):
    d = str(p.get('domain') or '').lower().rstrip('.')
    if not DOMAIN.fullmatch(d):
        say('crit', 'the domain is a resource\'s domain, such as files.example.org')
    say('note', f'the exit on {h["name"]} asks its ACME authority (Let\'s Encrypt unless set otherwise on the edge controller) for {d}, proved over HTTP-01 '
                f'on port 80 of the exit: {d} has to resolve to the exit\'s public address, which the exit checks first. The key is made on the exit. '
                'The certificate is classical (ECDSA P-384): no public authority issues a post-quantum one, a recorded exception')


def dnat_of(p: dict) -> str:
    if p.get('api_port') not in (None, ''):
        # a plan saved before the controller moved onto the edge network asked for its port: it is never forwarded now
        raise DnatError('the edge controller\'s port is never forwarded to an exit: its nodes reach it over the edge network, through its '
                        'link. Take the port out of this plan')
    return dnat_ruleset(str(p.get('iface') or ''), str(p.get('exit') or ''), p.get('wg_ports') or '', str(p.get('public') or ''),
                        dns=p.get('dns') == 'yes', dot=p.get('dot') == 'yes', relay_ports=relay_ports_of({**p, 'relay_ports': p.get('relay_ports') or 0}))


def _dnat_what(p: dict) -> str:
    try:
        udp = parse_udp_ports(p.get('wg_ports') or '')
    except DnatError:
        udp = []
    return f'tcp 80 and 443 and udp {", ".join(map(str, udp)) or "?"}' + (' and 53 (udp and tcp: its nameserver)' if p.get('dns') == 'yes' else '') \
        + (' and tcp 853 (the remote devices\' DNS over TLS)' if p.get('dot') == 'yes' else '') \
        + (f' and udp {RELAY_FIRST}-{RELAY_FIRST + int(p["relay_ports"]) - 1} (relay ports)' if str(p.get('relay_ports') or '0').isdigit() and int(p.get('relay_ports') or 0) else '') \
        + f' on {p.get("iface")} to {p.get("exit")}'


def _dnat_args(conn, t) -> list[str]:
    p = t.get('params') or {}
    if p.get('state') == 'absent':
        return ['', '', '']
    try:
        raw = dnat_of(p).encode()
    except DnatError:
        return ['', '', '']
    return [base64.b64encode(raw).decode(), hashlib.sha256(raw).hexdigest(), _dnat_what(p)]


def _validate_dnat(p: dict, where: str):
    if not RIGHT_ROLLBACK.fullmatch(str(p.get('rollback') or '')):
        raise ValueError(f'{where}: forwards to an exit need a rollback timer of 1 to 9999 minutes: a wrong forward can cut the host off')
    if p.get('state') != 'absent':
        try:
            dnat_of(p)
        except DnatError as exc:
            raise ValueError(f'{where}: {exc}') from None


def _check_dnat(conn, c, h, p, say):
    from . import pvenode
    if not p.get('rollback'):
        say('crit', 'forwards to an exit need a rollback timer: a wrong forward on the public interface can cut this host off')
    if conn is not None and not pvenode.is_proxmox_host(conn, h['name']):
        say('warn', f'{h["name"]} does not look like a Proxmox VE node: this step is for a Proxmox VE host with one public address and the exit in a guest')
    if p.get('state') == 'absent':
        say('warn', f'takes the forwards to the exit off {h["name"]}: visitors and the exit\'s sites no longer reach it through this host')
        return
    try:
        dnat_of(p)
    except DnatError as exc:
        say('crit', str(exc))
        return
    say('note', f'loads table ip {DNAT_TABLE} on {h["name"]}: forwards {_dnat_what(p)}, and nothing else. Port 22 and 8006 stay the host\'s, always, '
                'and the edge controller\'s 8470 is never forwarded (its nodes reach it over the edge network). '
                'TCP or UDP resources on other ports are not forwarded by this step')
    say('note', 'the guest\'s default gateway has to be this host (its replies come back through it), and a Proxmox VE firewall that filters forwarded '
                'traffic has to let these ports through to the guest')
    if p.get('dns') == 'yes':
        say('note', 'on a host install.sh --exit set up, its private bridge\'s forward chain (table ip storageforge_lxc) lets 53 through, and the exit '
                    'it installed publishes 53, only when it ran with --exit-nameserver: run it again with that option')
    if p.get('rollback'):
        say('note', f'undone by itself in {p["rollback"]} minutes unless the next signed run from the controller, which needs the path to work, stops the timer')


def _ansible(fn: str, args: tuple, more=None):
    def render(t, conn=None):
        words = changes.words_of(t['params'], args) + (more(conn, t) if more else [])
        call = ' '.join(shlex.quote(w) for w in words)
        return changes.shell_task(t, steps_tunnels.HEAD + steps_tunnels.BASH + BASH + f'\n{fn} {call}\n')
    return render


def _ansible_dnat(t, conn=None):
    return changes.shell_task(t, 'echo "conflict: forwards to an exit need a rollback timer, which an Ansible export does not have: deploy the plan from the controller" >&2; exit 1')


changes.register('edge-exit', {'group': 'Network', 'label': 'Run an edge exit (not lab-tested)', 'fields': [
    F('secret', 'name', 'Enrolment token (a vault secret)', required=True, placeholder='edge-exit-token'),
    F('url', 'text', 'Edge controller (only for a token that enrols at its URL)', placeholder='https://edge.example.net:8470'),
    F('image', 'image', 'Image', required=True, placeholder='storageforge-edgeexit:0.6.15.8'),
    F('wg_port', 'number', 'The edge network\'s WireGuard port', required=True, placeholder='53311'),
    F('devices_port', 'number', 'Remote devices\' WireGuard port (only with devices)', placeholder='51821'),
    F('dns', 'choice', 'Nameserver of a domain (publishes 53)', options=['no', 'yes'], default='no'),
    F('dot', 'choice', 'Remote devices\' DNS over TLS published (publishes tcp 853)', options=['no', 'yes'], default='no'),
    F('relay_ports', 'choice', f'Relay ports published, udp from {RELAY_FIRST} (0: it relays nothing)', options=RELAY_CHOICES,
      default=str(RELAY_PORTS_DEFAULT)),
    F('state', 'choice', 'Run or remove', options=['present', 'absent'], default='present')],
    'help': 'Runs the exit as a compose service with CrowdSec beside it: it enrols with the one-time token the edge controller showed, pulls signed '
            'bundles and serves the resources it is given, deny by default and behind a WAF. Publishes 80, 443, the WireGuard port and its relay ports only (and the remote devices\' port, when given). The token '
            'reaches the host with vault send-secret. Removing it keeps its keys and certificates; edge-exit-purge removes them.'},
    EXIT_ARGS, lambda p: 'Stop the edge exit' if p['state'] == 'absent' else f'Run an edge exit for {p.get("url") or "an edge controller"}',
    _check_exit, _ansible('t_edge_exit', EXIT_ARGS, _exit_args), args_of=_exit_args)
changes.register('edge-exit-purge', {'group': 'Network', 'label': 'Remove an edge exit\'s keys and certificates (not lab-tested)', 'destructive': True,
    'confirm_of': 'project', 'fields': [
        F('project', 'name', 'Compose project', required=True, default=PROJECT, placeholder=PROJECT),
        F('confirm', 'confirm', 'Type the project again to confirm', required=True)],
    'help': 'Removes the volumes of the exit edge-exit ran: its keys, certificates, logs and CrowdSec state. Run edge-exit with state absent first.'},
    ('project',), lambda p: 'Remove the edge exit\'s keys and certificates', _check_exit_purge, _ansible('t_edge_exit_purge', ('project',)))
changes.register('edge-route', {'group': 'Network', 'label': 'Check an edge resource is served (not lab-tested)', 'fields': [
    F('name', 'name', 'Resource', required=True, placeholder='files')],
    'help': 'The exit on this host fetches its newest bundle now and says whether it serves the resource, and its certificate\'s state. The resource '
            'is published on the edge controller.'},
    ('name',), lambda p: f'Check edge resource {p.get("name")} is served', _check_route, _ansible('t_edge_route', ('name',)))
changes.register('edge-cert', {'group': 'Network', 'label': 'Get an edge resource\'s certificate (not lab-tested)', 'fields': [
    F('domain', 'text', 'Domain', required=True, placeholder='files.example.org')],
    'help': 'The exit on this host asks its ACME authority for the domain\'s certificate now, over HTTP-01 through itself. It also does this by itself '
            'for any domain it serves without one, and renews 30 days before the end.'},
    ('domain',), lambda p: f'Get the certificate of {p.get("domain")}', _check_cert, _ansible('t_edge_cert', ('domain',)))
changes.register('edge-dnat', {'group': 'Firewall', 'label': 'Forward to an edge exit on a Proxmox VE host (not lab-tested)', 'fields': [
    F('state', 'choice', 'Forward or take off', options=['present', 'absent'], default='present'),
    F('iface', 'name', 'Public interface', required=True, placeholder='vmbr0'),
    F('public', 'ipv4', 'Public address (empty: every address on it)', placeholder='203.0.113.7'),
    F('exit', 'ipv4', 'The exit guest\'s address', required=True, placeholder='10.10.10.20'),
    F('wg_ports', 'ports', 'WireGuard port(s), udp', required=True, placeholder='53311'),
    F('dns', 'choice', 'The exit is a nameserver: forward 53 (udp and tcp)', options=['no', 'yes'], default='no'),
    F('dot', 'choice', 'Remote devices\' DNS over TLS is published: forward tcp 853', options=['no', 'yes'], default='no'),
    F('relay_ports', 'choice', f'Relay ports to forward, udp from {RELAY_FIRST}: as many as the exit publishes (0: none)',
      options=['0', *[o for o in RELAY_CHOICES if o != '0']], default='0'),
    ROLLBACK],
    'help': 'On a Proxmox VE host with one public address: forwards 80, 443 and the edge network\'s WireGuard port to the exit\'s guest, and nothing '
            'else (22, 8006 and the edge controller\'s 8470 never: its nodes reach it over the edge network). With relay ports, as many as the exit publishes. With the exit a nameserver of a domain, 53 too (udp and tcp). With remote devices, add their port to the WireGuard ports (the edge controller\'s Devices tab). '
            'With the devices\' encrypted DNS published on the exit\'s public address, tcp 853 too (DNS over HTTPS is on 443). Needs a rollback timer.'},
    DNAT_ARGS, lambda p: _when(p['state'], f'Forward 80, 443 and WireGuard to the edge exit {p.get("exit") or ""}'.rstrip()),
    _check_dnat, _ansible_dnat, args_of=_dnat_args)
changes.VALIDATE['edge-dnat'] = _validate_dnat
changes.EXTRA_BASH.append(BASH)
