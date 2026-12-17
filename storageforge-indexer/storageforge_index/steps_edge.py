"""The edge-site and edge-site-purge plan steps: run SF Edge's site connector (storageforge-edge-site, the Dockerfile's edgesite
target) on a host of a site's network, as a compose service (the SF Edge design, "The site connector"). Not lab-tested.

The site is added on the edge controller first (its Sites page, or `storageforge-edge site add`), which shows a one-time enrolment
token once. That token is put in the vault (`vault secret-add NAME`) and reaches the host with the plan, as the tunnel steps' do
(steps_tunnels.py): it is in no plan, script, playbook or log, and it is spliced into nothing but a file only root reads, which the
compose file hands to the container as a secret. The connector's keys are made in its own volume when it joins, never in a plan.

    edge-site         present: <dir>/compose.yml and <dir>/token (0600), and `docker compose up -d`; looks before it acts, so a
                      rerun with the same settings and the connector running changes nothing. absent: `docker compose down` and the
                      two files removed, the volumes kept: the connector's keys, so it comes back as the same node. With dns_bind,
                      the site's LAN DNS (the edge controller's dns-site-set, sitedns.py) is published on that LAN address only:
                      53, 853 and doh_port (8853 by default), an IPv4 address only; the check says when another listener of the
                      host held those ports at its last reading. The compose file it replaces is kept (compose.yml.prev) until the
                      new one runs: when `up -d` fails or the connector does not stay running (a port taken since), the previous
                      file is put back and started again, so a connector that ran keeps running
    edge-site-purge   destructive: removes the two volumes (its keys and the bundles it applied). The site then has to be added
                      again on the controller and enrol with a new token

<dir> is /etc/storageforge-edge-site, the compose project sf-edge-site. Hosts that run Podman instead of Docker are not handled yet:
the step says so and does nothing.
"""
from __future__ import annotations

import ipaddress
import re
import shlex

from . import changes, steps_tunnels
from .changes import F
from .secretstore import SECRET_DIR, secret_ok
from storageforge_edge.composefiles import EDGE_URL, IMAGE, site_dns_ports  # noqa: F401  (one source, shared with the edge controller's own wizard)

PROJECT = 'sf-edge-site'
SITE_ARGS = ('secret', 'url', 'image', 'state', 'dns_bind', 'doh_port')
PURGE_ARGS = ('project',)

# No apostrophes: the script text is checked for values that could end a quoted word.
BASH = r"""
# ── the edge site connector, as a compose service ───────────────────
edge_site_compose() { # $1 the URL (empty: the token enrols over the edge network), $2 the image, $3 the token file, $4 the LAN address its DNS is published on (empty: none), $5 its DNS over HTTPS port: the compose file, on stdout
  local env=("    environment:") ports=() head="it opens no port on this host" h=${4:-} limits="    deploy: {resources: {limits: {cpus: \"0.5\", memory: 128m, pids: 64}}}"
  [[ -n $1 ]] && env+=("      STORAGEFORGE_EDGE_URL: \"$1\"")
  if [[ -n ${4:-} ]]; then
    ports=("    ports:" "      - \"$h:53:10053/udp\"" "      - \"$h:53:10053/tcp\"" "      - \"$h:853:10853/tcp\"" "      - \"$h:${5:-8853}:10443/tcp\"")
    head="it publishes its LAN DNS on $4 only"; limits="    deploy: {resources: {limits: {cpus: \"0.5\", memory: 192m, pids: 160}}}"
  fi
  printf "%s\n" "# the edge site connector, written by StorageForge (edge-site step): $head" \
    "name: sf-edge-site" "services:" "  site:" "    image: $2" "    restart: unless-stopped" "    read_only: true" "    user: \"0:0\"" \
    "    cap_drop: [ALL]" "    cap_add: [NET_ADMIN, SETUID, SETGID]" "    security_opt: [\"no-new-privileges:true\"]" \
    "${env[@]}" "      STORAGEFORGE_EDGE_TOKEN_FILE: /run/secrets/edge-site-token" \
    "    secrets: [edge-site-token]" "    volumes:" "      - state:/var/lib/storageforge-edge-site" "      - root:/etc/storageforge-edge" \
    "    tmpfs:" "      - /run/storageforge-edge-site:rw,noexec,nosuid,nodev,size=4m,mode=0700" "      - /tmp:rw,noexec,nosuid,nodev,size=4m" \
    "${ports[@]}" "$limits" \
    "    logging: {driver: json-file, options: {max-size: 5m, max-file: \"3\"}}" \
    "secrets:" "  edge-site-token:" "    file: $3" "volumes:" "  state:" "  root:"
}
edge_site_running() { [[ -n $(docker compose -p sf-edge-site -f "$1" ps --status running -q site 2>/dev/null) ]]; }

edge_site_back() { # $1 the compose file, $2 why: the compose file this run replaced put back and started again, when there was one
  local c=$1 said=
  if [[ -e $c.prev ]]; then
    mv -f "$c.prev" "$c"
    if docker compose -p sf-edge-site -f "$c" up -d >/dev/null 2>&1; then said="the previous compose file is back in $c and its connector started again"
    else said="the previous compose file is back in $c, but it did not start either: docker compose -p sf-edge-site -f $c up -d says why"; fi
  fi
  conflict "$2${said:+; $said}"
}

t_edge_site() { local secret=$1 url=$2 image=$3 state=${4:-present} dns_bind=${5:-} doh_port=${6:-8853} d=${SF_EDGE_SITE_DIR:-/etc/storageforge-edge-site} f compose want rc i opens
  f=$(tun_secret_file "$secret"); compose=$d/compose.yml
  if ! command -v docker >/dev/null; then
    if [[ $state == absent ]]; then ok "Docker is not installed, so no site connector runs here from it"; return 0; fi
    conflict "Docker is not installed: this step runs the site connector as a compose service (a host with Podman alone is not handled yet)"; return 0
  fi
  if [[ $state == absent ]]; then
    if [[ ! -e $compose ]]; then ok "no site connector started by StorageForge is here"; return 0; fi
    act "stop the site connector and remove its compose file and token file. Its volumes stay, with its keys: edge-site-purge removes them" || return 0
    if ! docker compose -p sf-edge-site -f "$compose" down >/dev/null 2>&1; then conflict "docker compose down failed: docker compose -p sf-edge-site -f $compose down says why"; return 0; fi
    rm -f "$d/token" "$compose" "$compose.prev"
    ok "the site connector no longer runs here: what its site served through it is no longer reached. Its keys stay in the volume sf-edge-site_state"
    return 0
  fi
  docker compose version >/dev/null 2>&1 || { conflict "the docker compose plugin is not installed"; return 0; }
  if [[ $dns_bind == *:* ]]; then conflict "the LAN DNS is published on an IPv4 address: the connector answers IPv4 only"; return 0; fi
  want=$(edge_site_compose "$url" "$image" "$d/token" "$dns_bind" "$doh_port")
  if [[ ! -r $f && -e $compose && $(cat "$compose") == "$want" && -s $d/token ]] && edge_site_running "$compose"; then
    ok "the site connector runs here ($image), for ${url:-its edge controller over the edge network}"; return 0
  fi
  if [[ ! -r $f && ! -s $d/token ]]; then tun_secret_missing "$f" "$secret" "site enrolment token"; return 0; fi
  opens="It calls out to its exits and opens no port here"
  [[ -n $dns_bind ]] && opens="It calls out to its exits and publishes the LAN DNS on $dns_bind: 53 (udp, tcp), 853 and $doh_port (tcp)"
  act "run the site connector ($image) for ${url:-its edge controller, which it reaches through its exit,} as the compose project sf-edge-site, from $compose, with its enrolment token in $d/token, which only root reads. $opens" || return 0
  mkdir -p "$d" && chmod 0700 "$d" || { conflict "could not make $d"; return 0; }
  if [[ -r $f ]]; then
    rc=0; tun_secret_take "$f" "$d/token" || rc=$?
    if ((rc)); then conflict "the file at $f does not hold an enrolment token: one line, as the edge controller showed it"; return 0; fi
  fi
  rm -f "$compose.prev"
  if [[ ! -e $compose || $(cat "$compose") != "$want" ]]; then
    [[ -e $compose ]] && { cp -p "$compose" "$compose.prev" || { conflict "could not keep a copy of $compose"; return 0; }; }
    ( umask 077; printf "%s\n" "$want" >"$compose.new" ) && mv -f "$compose.new" "$compose" || { rm -f "$compose.new" "$compose.prev"; conflict "could not write $compose"; return 0; }
  fi
  if ! docker compose -p sf-edge-site -f "$compose" up -d >/dev/null 2>&1; then
    edge_site_back "$compose" "docker compose up failed: docker compose -p sf-edge-site -f $compose up -d says why (an image this host cannot pull, or a port another listener holds, is the usual reason)"; return 0
  fi
  for i in 1 2 3 4 5 6; do sleep "${SF_TUNNEL_WAIT:-1}"; edge_site_running "$compose" || break; done
  if ! edge_site_running "$compose"; then
    edge_site_back "$compose" "the site connector did not stay running: docker compose -p sf-edge-site logs site says why (a token used up or out of date, or a controller it cannot reach)"; return 0
  fi
  rm -f -- "$f" "$compose.prev"
  ok "the site connector runs here. Its keys are made in its own volume; the token is in $d/token and on no command line, and the copy in $f is removed"
}

t_edge_site_purge() { local project=$1 d=${SF_EDGE_SITE_DIR:-/etc/storageforge-edge-site} v gone=
  command -v docker >/dev/null || { ok "Docker is not installed: there are no volumes to remove"; return 0; }
  if [[ $project != sf-edge-site ]]; then conflict "only the compose project sf-edge-site, which edge-site makes, is removed here"; return 0; fi
  if [[ -e $d/compose.yml ]]; then conflict "the site connector is still set up here: run edge-site with state absent first"; return 0; fi
  for v in sf-edge-site_state sf-edge-site_root; do docker volume inspect "$v" >/dev/null 2>&1 && gone="$gone $v"; done
  if [[ -z $gone ]]; then ok "no volume of the site connector is here"; return 0; fi
  act "remove the volumes$gone: the site connector keys and the bundles it applied. Its site has to enrol again, with a new token" || return 0
  for v in $gone; do docker volume rm "$v" >/dev/null 2>&1 || { conflict "docker volume rm $v failed: is a container still using it?"; return 0; }; done
  ok "the volumes$gone are removed"
}
"""


def _check_site(conn, c, h, p, say):
    if not secret_ok(p, say):
        return
    if p['state'] == 'absent':
        say('note', 'stops the site connector StorageForge started here and removes its compose file and token file. Its volumes stay, with its keys, so '
                    'it comes back as the same node; edge-site-purge removes them')
        return
    if p.get('url') and not EDGE_URL.fullmatch(p['url']):
        say('crit', 'the edge controller is https://address:port, as its nodes reach it, such as https://edge.example.net:8470, or nothing')
    elif not p.get('url'):
        say('note', 'no edge controller URL: the token has to be one that enrols over the edge network, through the exit it names. Only a '
                    'controller whose link has not joined its network needs the URL')
    if not IMAGE.fullmatch(p['image'] or ''):
        say('crit', 'the image is the site connector\'s image, built from the Dockerfile\'s edgesite target, such as registry.example.net/storageforge-edgesite:0.6.15.6')
    say('note', f'the enrolment token is read on {h["name"]} from {SECRET_DIR}/{p["secret"]}: before running, storageforge-index vault send-secret {p["secret"]} --host {h["name"]}. '
                'It is put in a file only root reads and handed to the container as a secret, never on a command line. Its keys are made in its own volume')
    dns_check(conn, h, p, say)
    if not p.get('dns_bind'):
        say('note', 'needs Docker with the compose plugin. The connector opens no port on this host; it forwards only to the targets its site allows on the edge '
                    'controller, and its firewall drops and logs everything else. Not lab-tested')


def dns_check(conn, h, p, say) -> None:
    """dns_bind: the site's LAN DNS published on that address, 53 (udp, tcp), 853 and doh_port. Refused on an address that is not a
    private IPv4 one, and where the host's last reading has another listener on one of those ports (systemd-resolved's stub on
    127.0.0.53 is not on the address, so it does not count). Listeners on the address itself that hold 853 and 53 are taken for this
    connector's own (its DoH port may be another before this change, and a reading may miss one): if they are not, `up -d` fails and
    the step puts the previous compose file back. Only the last reading is looked at: a listener started since is found by that."""
    bind = str(p.get('dns_bind') or '')
    if not bind:
        return
    try:
        doh = int(p.get('doh_port') or 8853)
        site_dns_ports(bind, doh)
    except ValueError as exc:
        say('crit', str(exc))
        return
    want = {('udp', 53), ('tcp', 53), ('tcp', 853), ('tcp', doh)}
    held = []
    if conn is not None:
        from . import netfacts
        for x in (netfacts.reading(conn, h['name']) or {}).get('listeners') or []:
            proto, port, addr = str(x.get('proto') or '')[:3], x.get('port'), str(x.get('addr') or '').strip('[]')
            if (proto, port) in want and addr in (bind, '0.0.0.0', '::', '*'):
                held.append((proto, port, addr))
    got = {(pr, po) for pr, po, a in held}
    if held and all(a == bind for _, _, a in held) and ('tcp', 853) in got and got & {('udp', 53), ('tcp', 53)}:
        say('note', f'{", ".join(f"{pr} {po}" for pr, po in sorted(got))} on {bind} are held already: this connector\'s own when it runs here '
                    'with its DNS on (if another listener holds them, the step puts the previous compose file back)')
    elif held:
        say('crit', f'{", ".join(f"{pr} {po} on {a}" for pr, po, a in sorted(held))} is held by another listener on {h["name"]}: give the machine a '
                    f'second LAN address for the DNS, or move that listener')
    say('note', f'publishes the site\'s LAN DNS on {bind} only: 53 (udp, tcp), 853 (DNS over TLS) and {doh} (DNS over HTTPS). Turn it on for the site on '
                'the edge controller too (dns-site-set, listen ' + bind + '); its firewall lets only the LAN ranges set there in. Not lab-tested')
    try:
        if ipaddress.ip_address(bind).is_loopback:
            say('crit', 'a loopback address is not on the LAN')
    except ValueError:
        pass


def _check_purge(conn, c, h, p, say):
    if p.get('project') != PROJECT:
        say('crit', f'the compose project is {PROJECT}, the one edge-site makes')
    say('warn', 'removes the site connector\'s keys and the bundles it applied: its site has to be added again on the edge controller and enrol with a new token')


def _ansible(fn: str, args: tuple):
    def render(t):
        call = ' '.join(shlex.quote(w) for w in changes.words_of(t['params'], args))
        return changes.shell_task(t, steps_tunnels.HEAD + steps_tunnels.BASH + BASH + f'\n{fn} {call}\n')
    return render


changes.register('edge-site', {'group': 'Network', 'label': 'Run an edge site connector (not lab-tested)', 'fields': [
    F('secret', 'name', 'Enrolment token (a vault secret)', required=True, placeholder='edge-site-token'),
    F('url', 'text', 'Edge controller (only for a token that enrols at its URL)', placeholder='https://edge.example.net:8470'),
    F('image', 'image', 'Image', required=True, placeholder='storageforge-edgesite:0.6.15.6'),
    F('state', 'choice', 'Run or remove', options=['present', 'absent'], default='present'),
    F('dns_bind', 'text', 'Publish the site\'s LAN DNS on (a LAN address of this host; empty: none)', added=True, placeholder='192.168.1.5'),
    F('doh_port', 'number', 'DNS over HTTPS port', added=True, placeholder='8853')],
    'help': 'Runs the site connector as a compose service: it enrols with the one-time token the edge controller showed when the site was added, '
            'makes its keys in its own volume, calls out to its exits and forwards only to its targets. The token reaches the host with vault send-secret. '
            'Removing it keeps its keys; edge-site-purge removes them.'},
    SITE_ARGS, lambda p: 'Stop the edge site connector' if p['state'] == 'absent' else f'Run an edge site connector for {p.get("url") or "an edge controller"}',
    _check_site, _ansible('t_edge_site', SITE_ARGS))
changes.register('edge-site-purge', {'group': 'Network', 'label': 'Remove an edge site connector\'s keys (not lab-tested)', 'destructive': True,
    'confirm_of': 'project', 'fields': [
        F('project', 'name', 'Compose project', required=True, default=PROJECT, placeholder=PROJECT),
        F('confirm', 'confirm', 'Type the project again to confirm', required=True)],
    'help': 'Removes the volumes of the site connector edge-site ran: its keys and the bundles it applied. Run edge-site with state absent first. '
            'Its site then has to enrol again with a new token.'},
    PURGE_ARGS, lambda p: 'Remove the edge site connector\'s keys', _check_purge, _ansible('t_edge_site_purge', PURGE_ARGS))
changes.EXTRA_BASH.append(BASH)
