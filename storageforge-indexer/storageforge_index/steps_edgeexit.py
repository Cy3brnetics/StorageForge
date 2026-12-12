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
                      through storageforge-fwrules (steps_infra.py), as the storage network's rules are. Port 22 and 8006 are never
                      forwarded: refused when the plan is saved, by the check, by the table's writer and by the host's script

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
CROWDSEC_IMAGE = 'docker.io/crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42'
DNAT_TABLE = 'storageforge_edge_dnat'
NEVER = (22, 8006)          # ssh and the Proxmox VE web interface: never forwarded to an exit, whatever a plan says
TCP_PORTS = (80, 443)
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
RIGHT_ROLLBACK = re.compile(r'[1-9]\d{0,3}')
EXIT_ARGS = ('secret', 'url', 'image', 'wg_port', 'state')
DNAT_ARGS = ('state', 'rollback')


class DnatError(ValueError):
    """A forward to an exit that is refused. The text says why, for a person."""


# ── the exit's compose file ─────────────────────────────────────────
def exit_compose(url: str, image: str, wg_port: int, folder: str = '/etc/storageforge-edge-exit', devices_port: int | None = None) -> str:
    """The compose file edge-exit writes: docker/edge-exit/compose.yml with its settings filled in, its token and CrowdSec's key in
    files only root reads (tests/test_edge_exit_steps.py holds the two to the same services, ports and limits). devices_port: the
    remote devices' UDP port, published too when the exit has devices."""
    if not steps_edge.EDGE_URL.fullmatch(url) or not steps_edge.IMAGE.fullmatch(image) or not 1024 <= int(wg_port) <= 65535 or int(wg_port) in NEVER:
        raise ValueError('the exit\'s settings are not valid')
    if devices_port is not None and (not 1024 <= int(devices_port) <= 65535 or int(devices_port) in NEVER or int(devices_port) == int(wg_port)):
        raise ValueError('the devices\' port is 1024 to 65535, and not the edge network\'s')
    udp = [int(wg_port)] + ([int(devices_port)] if devices_port is not None else [])
    log = '    logging: {driver: json-file, options: {max-size: 5m, max-file: "3"}}'
    lines = [
        '# the edge exit, written by StorageForge (edge-exit step). It publishes 80 and 443 and the edge network\'s WireGuard port only',
        f'name: {PROJECT}', 'services:', '  exit:', f'    image: {image}', '    restart: unless-stopped', '    read_only: true', '    user: "0:0"',
        '    cap_drop: [ALL]', '    cap_add: [NET_ADMIN, SETUID, SETGID, CHOWN]', '    security_opt: ["no-new-privileges:true"]',
        '    sysctls: {net.ipv4.ip_unprivileged_port_start: "0", net.ipv4.conf.all.src_valid_mark: "1"}',
        f'    ports: ["80:80/tcp", "443:443/tcp", {", ".join(f"{chr(34)}{u}:{u}/udp{chr(34)}" for u in udp)}]',
        '    environment:', f'      STORAGEFORGE_EDGE_URL: "{url}"', '      STORAGEFORGE_EDGE_TOKEN_FILE: /run/secrets/edge-exit-token',
        '      STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE: /run/secrets/crowdsec-bouncer-key', '      TZ: "${TZ:-UTC}"',
        '    secrets: [edge-exit-token, crowdsec-bouncer-key]',
        '    volumes: ["state:/var/lib/storageforge-edge-exit", "root:/etc/storageforge-edge", "logs:/var/log/storageforge-edge-exit"]',
        '    tmpfs: ["/run/storageforge-edge-exit:rw,noexec,nosuid,nodev,size=64m,mode=0711", "/tmp:rw,noexec,nosuid,nodev,size=64m"]',
        '    deploy: {resources: {limits: {cpus: "2", memory: 1g, pids: 256}}}', log,
        '  crowdsec:', f'    image: {CROWDSEC_IMAGE}', '    restart: unless-stopped', '    network_mode: service:exit', '    depends_on: [exit]',
        '    cap_drop: [ALL]', '    security_opt: ["no-new-privileges:true"]', '    environment:',
        '      COLLECTIONS: crowdsecurity/nginx crowdsecurity/modsecurity crowdsecurity/http-cve',
        '      BOUNCER_KEY_edgeexit: "${STORAGEFORGE_EDGE_CROWDSEC_KEY:?the key file is missing}"', '      TZ: "${TZ:-UTC}"',
        '    volumes: ["logs:/var/log/edge-exit:ro", "crowdsec-data:/var/lib/crowdsec/data", "crowdsec-config:/etc/crowdsec"]',
        '    configs: [{source: crowdsec-acquis, target: /etc/crowdsec/acquis.d/edge-exit.yaml}]',
        '    deploy: {resources: {limits: {cpus: "1", memory: 512m, pids: 128}}}', log,
        'configs:', '  crowdsec-acquis:', '    content: |', '      filenames: [/var/log/edge-exit/access.log, /var/log/edge-exit/error.log]',
        '      labels: {type: nginx}',
        'secrets:', '  edge-exit-token:', f'    file: {folder}/token', '  crowdsec-bouncer-key:', '    environment: STORAGEFORGE_EDGE_CROWDSEC_KEY',
        'volumes:', '  state:', '  root:', '  logs:', '  crowdsec-data:', '  crowdsec-config:']
    return '\n'.join(lines) + '\n'


# ── the forwards on a Proxmox VE host ───────────────────────────────
def parse_udp_ports(text) -> list[int]:
    if isinstance(text, (list, tuple)):
        words = [str(w) for w in text]
    else:
        words = [w for w in re.split(r'[\s,]+', str(text or '').strip()) if w]
    out = []
    for w in words:
        if not re.fullmatch(r'[0-9]{1,5}', w) or not 1 <= int(w) <= 65535:
            raise DnatError(f'{w!r} is not a port')
        out.append(int(w))
    if not out:
        raise DnatError('the edge network\'s WireGuard port is needed: the exit\'s sites reach it there')
    if len(out) > 8:
        raise DnatError('at most 8 WireGuard ports')
    return sorted(set(out))


def dnat_ruleset(iface: str, exit_address: str, udp_ports, public: str = '') -> str:
    """table ip storageforge_edge_dnat: what reaches iface (for public, when given) on tcp 80 and 443 and on the WireGuard ports
    (udp) is sent to the exit, and nothing else. 22 and 8006 are refused whatever is asked: the host's own ssh and web interface
    stay the host's."""
    if not IFACE.fullmatch(iface or ''):
        raise DnatError('the public interface is a name such as vmbr0')
    try:
        ex = ipaddress.IPv4Address(exit_address)
    except ValueError:
        raise DnatError('the exit\'s address is the IPv4 address of its guest, such as 10.10.10.20') from None
    if ex.is_loopback or ex.is_multicast or ex.is_unspecified or ex.is_link_local:
        raise DnatError(f'{ex} cannot be an exit\'s address')
    pub = None
    if public:
        try:
            pub = ipaddress.IPv4Address(public)
        except ValueError:
            raise DnatError('the public address is this host\'s IPv4 address, or empty for every address on the interface') from None
    udp = parse_udp_ports(udp_ports)
    for p in [*TCP_PORTS, *udp]:
        if p in NEVER:
            raise DnatError(f'port {p} is never forwarded to an exit: it is the host\'s own ' + ('ssh' if p == 22 else 'web interface'))
    match = f'iifname "{iface}"' + (f' ip daddr {pub}' if pub else '')
    L = [f'# the edge exit\'s forwards: written by StorageForge (edge-dnat step). 80, 443 and the WireGuard port(s), nothing else.',
         f'table ip {DNAT_TABLE} {{', '\tcounter forwarded { comment "sent to the exit" }',
         '\tchain prerouting {', '\t\ttype nat hook prerouting priority dstnat; policy accept;']
    for p in TCP_PORTS:
        L.append(f'\t\t{match} tcp dport {p} counter name "forwarded" dnat to {ex}:{p}')
    for p in udp:
        L.append(f'\t\t{match} udp dport {p} counter name "forwarded" dnat to {ex}:{p} comment "the edge network\'s WireGuard"')
    L += ['\t}', '}']
    text = '\n'.join(L) + '\n'
    for p in NEVER:                                      # the writer's own last word
        if re.search(rf'dport {p}\b|:{p}\b', text):
            raise DnatError(f'port {p} would be forwarded')
    return text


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
    rm -f "$d/token" "$d/env" "$compose"
    ok "the exit no longer runs here: what it published is no longer reached through it. Its keys stay in the volume sf-edge-exit_state"
    return 0
  fi
  docker compose version >/dev/null 2>&1 || { conflict "the docker compose plugin is not installed"; return 0; }
  want=$(printf "%s" "$compose64" | base64 -d 2>/dev/null) || want=
  if [[ -z $want ]]; then conflict "this plan brings no compose file for the exit: its settings are not valid"; return 0; fi
  if [[ ! -r $f && -e $compose && $(cat "$compose") == "$want" && -s $d/token && -s $d/env ]] && edge_exit_running "$compose" "$d/env"; then
    ok "the exit runs here ($image), for $url, on 80, 443 and $wgport/udp"; return 0
  fi
  if [[ ! -r $f && ! -s $d/token ]]; then tun_secret_missing "$f" "$secret" "exit enrolment token"; return 0; fi
  act "run the exit ($image) for $url as the compose project sf-edge-exit, from $compose: it publishes 80 and 443 and $wgport/udp and nothing else. Its token goes in $d/token and the CrowdSec key it makes here in $d/env, which only root reads" || return 0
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
  if grep -Eq "dport (22|8006)([^0-9]|$)|:(22|8006)([^0-9]|$)" "$w/dnat.nft"; then
    rm -rf -- "$w"; conflict "these forwards name port 22 or 8006, which are never forwarded to an exit: nothing changed"; return 0
  fi
  if "$FW" edgednat-same "$w/dnat.nft"; then rm -rf -- "$w"; ok "the forwards to the exit are in place: $what"; return 0; fi
  if ! "$FW" edgednat-check "$w/dnat.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses these forwards: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 0
  fi
  if ! act "forward $what, undone in $roll minutes unless confirmed. 22 and 8006 stay this host"; then rm -rf -- "$w"; return 0; fi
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
                            devices_port=int(dev) if dev not in (None, '') else None)
    except (ValueError, TypeError):
        return ['']
    return [base64.b64encode(text.encode()).decode()]


def _check_exit(conn, c, h, p, say):
    if not secret_ok(p, say):
        return
    if p['state'] == 'absent':
        say('note', 'stops the exit and CrowdSec StorageForge started here and removes their compose file, token and key. The volumes stay, with the '
                    'exit\'s keys and certificates, so it comes back as the same node; edge-exit-purge removes them. What it published is no longer reached')
        return
    if not steps_edge.EDGE_URL.fullmatch(p['url'] or ''):
        say('crit', 'the edge controller is https://address:port, as its nodes reach it, such as https://edge.example.net:8470')
    if not steps_edge.IMAGE.fullmatch(p['image'] or ''):
        say('crit', 'the image is the exit\'s image, built from the Dockerfile\'s edgeexit target, such as registry.example.net/storageforge-edgeexit:0.6.12')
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
    return dnat_ruleset(str(p.get('iface') or ''), str(p.get('exit') or ''), p.get('wg_ports') or '', str(p.get('public') or ''))


def _dnat_what(p: dict) -> str:
    try:
        udp = parse_udp_ports(p.get('wg_ports') or '')
    except DnatError:
        udp = []
    return f'tcp 80 and 443 and udp {", ".join(map(str, udp)) or "?"} on {p.get("iface")} to {p.get("exit")}'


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
    say('note', f'loads table ip {DNAT_TABLE} on {h["name"]}: forwards {_dnat_what(p)}, and nothing else. Port 22 and 8006 stay the host\'s, always. '
                'TCP or UDP resources on other ports are not forwarded by this step')
    say('note', 'the guest\'s default gateway has to be this host (its replies come back through it), and a Proxmox VE firewall that filters forwarded '
                'traffic has to let these ports through to the guest')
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
    F('url', 'text', 'Edge controller', required=True, placeholder='https://edge.example.net:8470'),
    F('image', 'image', 'Image', required=True, placeholder='storageforge-edgeexit:0.6.12'),
    F('wg_port', 'number', 'The edge network\'s WireGuard port', required=True, placeholder='53311'),
    F('devices_port', 'number', 'Remote devices\' WireGuard port (only with devices)', placeholder='51821'),
    F('state', 'choice', 'Run or remove', options=['present', 'absent'], default='present')],
    'help': 'Runs the exit as a compose service with CrowdSec beside it: it enrols with the one-time token the edge controller showed, pulls signed '
            'bundles and serves the resources it is given, deny by default and behind a WAF. Publishes 80, 443 and the WireGuard port only (and the remote devices\' port, when given). The token '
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
    ROLLBACK],
    'help': 'On a Proxmox VE host with one public address: forwards 80, 443 and the edge network\'s WireGuard port to the exit\'s guest, and nothing '
            'else (22 and 8006 never). With remote devices, add their port to the WireGuard ports (the edge controller\'s Devices tab). '
            'Needs a rollback timer.'},
    DNAT_ARGS, lambda p: _when(p['state'], f'Forward 80, 443 and WireGuard to the edge exit {p.get("exit") or ""}'.rstrip()),
    _check_dnat, _ansible_dnat, args_of=_dnat_args)
changes.VALIDATE['edge-dnat'] = _validate_dnat
changes.EXTRA_BASH.append(BASH)
