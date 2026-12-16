"""The edge controller's own plan steps (SF Edge phase 7): what the deploy wizard's plan (edgedeploy.py) is made of, beside edge-exit,
edge-site, edge-dnat and the Proxmox VE and runtime steps that exist already. Not lab-tested.

    edge-controller   on a host: the edge controller, its sign-in service, its proxy and its link to the edge network as the
                      compose project sf-edge, from images (composefiles.controller_compose). It trusts this controller's public key
                      as its admin client (`admin trust`), makes the edge network on the port the plan chose when there is none,
                      waits for its link to join it (so every token after it enrols over the edge network), and writes the one-time
                      token of an exit that runs on the same host into that host's secrets folder (never a command line, a plan or a
                      log), for the edge-exit step after it. It prints the address, the key fingerprint and the certificate's SHA-256,
                      which the controller pins (on_output). Its page is published on bind:port only, never on 0.0.0.0 or a public
                      address unless public_ok says it is meant to be (a crit in the check otherwise; a warning and a standing
                      finding with it). On a host that runs an exit too, guard names the networks its port stays open to there
                      (table inet storageforge_edge_ui, before Docker's forwarding), with the edge network's and the remote
                      devices' ranges added on the host. absent: `docker compose down`, the volumes kept, the guard taken off
    edge-admin-device on the edge controller's host, after its exit has started: this controller's own way in when it cannot reach the
                      edge controller's address (an exit on the internet, this controller at home): a WireGuard device of this
                      controller's host on that exit's client network, which reaches the edge controller's page (and its admin
                      API, behind the same proxy) over the edge network. Its key pair and preshared key are this controller's,
                      made into the vault when the plan was made; the step hands the public key and the preshared key (from the
                      vault, on stdin) to `admin client-device`, and prints the exit's client address, endpoint and key, which
                      this controller keeps (on_output)
    edge-admin-link   on this controller's own host, in a plan after that: the WireGuard interface sfeadm0 to the exit's client
                      address and nothing else (AllowedIPs one /32), with the key pair and the preshared key from the vault. The
                      controller's container reaches the edge controller through it (its host routes and masquerades it).
                      absent: taken down
    edge-enrol        in this controller: a node's one-time token from the edge controller (a signed admin request), put in the vault
                      for that node's host and step only, which the host's run then takes on its stdin. A site is added with its
                      allow list first. A node that is enrolled already is left alone. An exit's token carries its public address
                      (endpoint), where the controller calls it to enrol it over the edge network; a site's names the exit it joins
                      through, so it waits (up to wait seconds) for one to have joined
    edge-configure    in this controller, after the nodes' runs: each exit's public address, the domains, and the optional first resource (its
                      exit, its target on a site, its access rule), as plans on the edge controller. It waits for the exits to join
    edge-backup       in this controller: the edge controller's encrypted backup, pulled now (before a removal)
    edge-forget       in this controller: the connection is forgotten (the last step of a removal); the backups stay

The controller steps' host is edge:controller. Their requests are signed with this controller's key from the vault; the edge
controller audits each as admin:main.
"""
from __future__ import annotations

import base64
import ipaddress
import re
import shlex
import time

from . import changes, edgeconnection, steps_tunnels
from .changes import F
from storageforge_edge.composefiles import CONTROLLER_PROJECT, DOMAIN, EDGE_URL, IMAGE, controller_compose, ui_guard_ruleset

HOST = 'edge:controller'
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
CTL_ARGS = ('domain', 'bind', 'port', 'url', 'wg_port', 'nodes', 'state')
WG_IFACE = 'sfeadm0'
DEV_PIN = re.compile(r'^EDGE-ADMIN-DEVICE client=(\S+) exit=(\S+) address=(\S+) exit_address=(\S+) port=([0-9]+) endpoint=(\S+) exit_public=(\S+)\s*$',
                     re.M)
CTL_DIR = '/etc/storageforge-edge'
PIN = re.compile(r'^EDGE-CONTROLLER-PIN url=(\S+) EDGE-IDENT fingerprint=([0-9a-f]{64}) tls=([0-9a-f]{64}) port=([0-9]*)\s*$', re.M)
FIRST_ADMIN = re.compile(r'^EDGE-FIRST-ADMIN name=([a-z0-9][a-z0-9._-]{0,63})\s*$', re.M)
WAIT = 300

# No apostrophes: the script text is checked for values that could end a quoted word.
BASH = r"""
# ── the edge controller, as a compose service ───────────────────────
t_edge_controller() { local domain=$1 bind=$2 port=$3 url=$4 wgport=$5 nodes=$6 state=${7:-present} compose64=${8:-} key64=${9:-} guard64=${10:-} admin=${11:-} email=${12:-} asecret=${13:-} d=${SF_EDGE_DIR:-/etc/storageforge-edge} compose want e i n name kind ep cep tok f line way
  compose=$d/compose.yml
  if ! command -v docker >/dev/null; then
    if [[ $state == absent ]]; then ok "Docker is not installed, so no edge controller runs here from it"; return 0; fi
    conflict "Docker is not installed: the edge controller runs as a compose service. Install Docker first (runtime-install)"; return 0
  fi
  if [[ $state == absent ]]; then
    edge_ui_guard_off
    if [[ ! -e $compose ]]; then ok "no edge controller started by a plan is here"; return 0; fi
    act "stop the edge controller and remove its compose file. Its volumes stay, with its keys and database: a backup was taken first" || return 0
    if ! docker compose -p sf-edge -f "$compose" down >/dev/null 2>&1; then conflict "docker compose down failed: docker compose -p sf-edge -f $compose down says why"; return 0; fi
    rm -f "$compose"
    ok "the edge controller no longer runs here. Its volumes stay (sf-edge_data, sf-edge_tls, sf-edge_authelia)"
    return 0
  fi
  docker compose version >/dev/null 2>&1 || { conflict "the docker compose plugin is not installed"; return 0; }
  if [[ -n $(docker ps -q --filter label=com.docker.compose.project=storageforge-edge 2>/dev/null) ]]; then
    conflict "an edge controller installed by hand runs here (compose project storageforge-edge): adopt it under Edge instead of deploying another"; return 0
  fi
  want=$(printf "%s" "$compose64" | base64 -d) || { conflict "the compose file did not come whole"; return 0; }
  e="docker compose -p sf-edge -f $compose exec -T edge storageforge-edge"
  if [[ -e $compose && $(cat "$compose") == "$want" ]] && $e healthcheck >/dev/null 2>&1; then
    ok "the edge controller runs here, for $url"
  else
    act "run the edge controller for $url as the compose project sf-edge, from $compose: its page and API on $bind:$port only, its keys made in its own volumes" || return 0
    mkdir -p "$d" && chmod 0700 "$d" || { conflict "could not make $d"; return 0; }
    ( umask 077; printf "%s\n" "$want" >"$compose.new" ) && mv -f "$compose.new" "$compose" || { rm -f "$compose.new"; conflict "could not write $compose"; return 0; }
    if ! docker compose -p sf-edge -f "$compose" up -d >/dev/null 2>&1; then
      conflict "docker compose up failed: docker compose -p sf-edge -f $compose up -d says why (an image this host cannot pull is the usual reason)"; return 0
    fi
    for i in $(seq 1 60); do $e healthcheck >/dev/null 2>&1 && break; sleep "${SF_EDGE_WAIT:-5}"; done
    $e healthcheck >/dev/null 2>&1 || { conflict "the edge controller did not become healthy: docker compose -p sf-edge logs edge says why"; return 0; }
    ok "the edge controller runs here, for $url"
  fi
  if ((APPLY)); then
    line=$(printf "%s" "$key64" | base64 -d | $e admin trust main --key-file - 2>&1) || { conflict "it would not trust this controller: $line"; return 0; }
    ok "$line"
    if [[ -n $wgport ]] && grep -q "port=$" < <($e ident); then
      $e net create --port "$wgport" >/dev/null 2>&1 || { conflict "the edge network could not be made on port $wgport"; return 0; }
      ok "the edge network is made, its WireGuard on udp $wgport"
    fi
    if line=$($e link wait --seconds "${SF_EDGE_LINK_WAIT:-180}" 2>&1); then ok "$line: its nodes enrol and pull over it, never at its URL"
    else conflict "$line"; return 0; fi
    for n in $nodes; do
      IFS=: read -r name kind ep cep <<<"$n"
      way=(); [[ -n $ep ]] && way+=(--endpoint "$ep"); [[ -n $cep ]] && way+=(--controller-endpoint "$cep")
      tok=$($e node-token "$name" --kind "$kind" "${way[@]}" 2>/dev/null) || { conflict "no token for $name"; return 0; }
      if [[ -n $tok ]]; then
        f=$(tun_secret_file "edge-token-$name"); mkdir -p "${f%/*}" && chmod 0700 "${f%/*}"
        ( umask 077; printf "%s\n" "$tok" >"$f" ); tok=
        ok "a one-time token for $kind $name, which runs on this host too, is in a file only root reads"
      else
        ok "$kind $name is enrolled already"
      fi
    done
    edge_ui_guard "$port" "$guard64" "$e" || return 0
    line=$($e ident) || { conflict "the edge controller did not say who it is"; return 0; }
    echo "EDGE-CONTROLLER-PIN url=$url $line"
    edge_first_admin "$e" "$admin" "$email" "$asecret" "$compose"
  else
    missing "would: trust this controller as its admin client, make the edge network on udp ${wgport:-its port} when there is none, wait for its link to join it, and a token for each node on this host"
    [[ -n $guard64 ]] && missing "would: refuse tcp $port on this host to everything but the network of $bind, the edge network and the remote devices"
    [[ -n $admin ]] && missing "would: make $admin the first admin of its sign-in service, unless a user of that name is there already"
  fi
  return 0
}

# the first admin of the sign-in service: made once, its password from the secrets folder on stdin (never a command line), the file
# removed once the user exists. A user of that name that is there already is left as it is
edge_first_admin() { local e=$1 name=$2 email=$3 secret=$4 compose=$5 f line
  [[ -n $name ]] || return 0
  [[ -n $secret ]] && f=$(tun_secret_file "$secret")
  if grep -qF "\"username\": \"$name\"" < <($e authelia user list --json 2>/dev/null); then
    ok "$name is a user of the sign-in service already: left as it is"
    [[ -n $f ]] && rm -f -- "$f"
    echo "EDGE-FIRST-ADMIN name=$name"
    return 0
  fi
  if [[ -z $f || ! -r $f ]]; then
    conflict "the password of the first admin $name is not here: make the user on this host with docker compose -p sf-edge -f $compose exec edge storageforge-edge authelia user add $name --role admin, or save the edge plan again with a password and apply it"
    return 0
  fi
  act "make $name the first admin of the sign-in service, the password from the vault on standard input" || return 0
  if line=$($e authelia user add "$name" --role admin ${email:+--email "$email"} --password-stdin <"$f" 2>&1); then
    rm -f -- "$f"
    ok "$name is the first admin of the sign-in service: sign in on the page and register a second factor (its one-time code: authelia codes, on this host)"
    echo "EDGE-FIRST-ADMIN name=$name"
  else
    conflict "the first admin $name was not made: $(printf "%s" "$line" | tail -n 2 | tr "\n" " " | head -c 300)"
  fi
  return 0
}

# the guard of the page on an exit host: tcp PORT from the networks the plan names, and the two ranges the edge controller has
edge_ui_guard() { local port=$1 g64=$2 e=$3 w r
  if [[ -z $g64 ]]; then edge_ui_guard_off; return 0; fi
  fw_tool
  fw_need_nft || return 1
  w=$(mktemp -d) || { conflict "could not make a temporary folder"; return 1; }
  if ! printf "%s" "$g64" | base64 -d >"$w/ui.nft" 2>/dev/null; then rm -rf -- "$w"; conflict "the guard of the page did not come whole"; return 1; fi
  r=$($e net ranges 2>/dev/null) || r=
  if [[ -n $r && $r =~ ^[0-9./,\ ]+$ ]]; then printf "add element inet storageforge_edge_ui allowed_v4 { %s }\n" "$r" >>"$w/ui.nft"; fi
  if "$FW" edgeui-same "$w/ui.nft"; then rm -rf -- "$w"; ok "tcp $port on this host is open to the network it is published on only"; return 0; fi
  if ! "$FW" edgeui-check "$w/ui.nft" >/dev/null 2>"$w/err"; then
    conflict "nft refuses the guard of the page: $(head -c 300 "$w/err" | tr "\n" " ")"; rm -rf -- "$w"; return 1
  fi
  if act "refuse tcp $port on this host to everything but the network it is published on, the edge network and the remote devices"; then
    if "$FW" edgeui-set "$w/ui.nft"; then ok "tcp $port on this host is open to the network it is published on only"
    else conflict "nft refused the guard of the page"; rm -rf -- "$w"; return 1; fi
  fi
  rm -rf -- "$w"
  return 0
}
edge_ui_guard_off() {
  command -v nft >/dev/null || return 0
  fw_tool
  "$FW" edgeui-has || return 0
  act "take the guard of the page off this host" || return 0
  "$FW" edgeui-del && ok "the guard of the page is off this host"
}

# ── this controller as a remote device of an exit: its own way in to the edge controller ──
t_edge_admin_device() { local client=$1 exit=$2 public=$3 secret=$4 wait=${5:-300} d=${SF_EDGE_DIR:-/etc/storageforge-edge} e f line
  e="docker compose -p sf-edge -f $d/compose.yml exec -T edge storageforge-edge"
  if [[ ! -e $d/compose.yml ]]; then conflict "no edge controller started by a plan is here: its edge-controller step comes first"; return 0; fi
  f=$(tun_secret_file "$secret")
  if [[ ! -r $f ]]; then tun_secret_missing "$f" "$secret" "preshared key of this controller as a device"; return 0; fi
  act "make this controller a device of exit $exit, which reaches the page of the edge controller over the edge network and nothing else" || return 0
  if line=$($e admin client-device "$client" --exit "$exit" --public-key "$public" --psk-file - --wait "$wait" <"$f" 2>&1); then
    printf "%s\n" "$line" | grep "^EDGE-ADMIN-DEVICE " || { conflict "the edge controller gave no device"; return 0; }
    ok "this controller is a device of exit $exit: it reaches the page there, over the edge network"
  else
    conflict "$(printf "%s" "$line" | tail -n 3 | head -c 600)"
  fi
}

# ── its tunnel, on this controller own host ──
t_edge_admin_link() { local state=${1:-present} keyname=${2:-} pskname=${3:-} address=${4:-} peer=${5:-} endpoint=${6:-} public=${7:-} i=sfeadm0 kf pf w
  if [[ $state == absent ]]; then
    if ! ip link show dev "$i" >/dev/null 2>&1 && [[ ! -e /etc/systemd/system/storageforge-edge-admin.service ]]; then ok "no tunnel to the edge controller is here"; return 0; fi
    act "take the tunnel to the edge controller down" || return 0
    systemctl disable --now storageforge-edge-admin.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/storageforge-edge-admin.service /etc/storageforge-edge-admin/wg.conf
    ip link del dev "$i" >/dev/null 2>&1 || true
    ok "the tunnel to the edge controller is down"
    return 0
  fi
  if [[ -z $address || -z $peer || -z $endpoint || -z $public ]]; then
    conflict "this controller is not a device of an exit yet: apply the plan with the edge-admin-device step first"; return 0
  fi
  if ! command -v wg >/dev/null; then
    if ((APPLY)); then
      local m; for m in apt-get dnf yum zypper pacman; do command -v "$m" >/dev/null && break; done
      doing "install wireguard-tools"
      pkg_add "$m" wireguard-tools >/dev/null 2>&1
    fi
    command -v wg >/dev/null || { missing "wireguard-tools is not installed: --apply installs it"; return 0; }
  fi
  kf=$(tun_secret_file "$keyname"); pf=$(tun_secret_file "$pskname")
  if [[ ! -r $kf ]]; then tun_secret_missing "$kf" "$keyname" "WireGuard key of this controller as a device"; return 0; fi
  if [[ ! -r $pf ]]; then tun_secret_missing "$pf" "$pskname" "preshared key of this controller as a device"; return 0; fi
  if ip link show dev "$i" >/dev/null 2>&1 && grep -qx "$public" < <(wg show "$i" peers 2>/dev/null) \
      && grep -q " $address/32 " < <(ip -4 -o address show dev "$i"); then
    ok "the tunnel to the edge controller is up: $peer through $endpoint"; return 0
  fi
  act "bring up $i: this host as a device of the exit, $address, reaching $peer (the page of the edge controller) and nothing else" || return 0
  install -d -m 0700 /etc/storageforge-edge-admin
  w=/etc/storageforge-edge-admin/wg.conf
  ( umask 077
    { printf "[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\nEndpoint = %s\nPersistentKeepalive = 25\n" \
        "$(head -n 1 "$kf")" "$public" "$(head -n 1 "$pf")" "$peer" "$endpoint"; } >"$w.new" ) && mv -f "$w.new" "$w"
  cat >/etc/systemd/system/storageforge-edge-admin.service <<SF_EDGEADM
[Unit]
Description=This controller as a device of the edge: its tunnel to the page of the edge controller
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/ip link del dev $i
ExecStart=/usr/sbin/ip link add dev $i type wireguard
ExecStart=/usr/bin/wg setconf $i $w
ExecStart=/usr/sbin/ip address add $address/32 dev $i
ExecStart=/usr/sbin/ip link set dev $i up
ExecStart=/usr/sbin/ip route replace $peer/32 dev $i
ExecStop=/usr/sbin/ip link del dev $i
[Install]
WantedBy=multi-user.target
SF_EDGEADM
  reload_systemd >/dev/null 2>&1 || systemctl daemon-reload
  systemctl enable -q storageforge-edge-admin.service 2>/dev/null || true
  if systemctl restart storageforge-edge-admin.service; then ok "the tunnel to the edge controller is up: $peer through $endpoint"
  else conflict "the tunnel did not come up: systemctl status storageforge-edge-admin says why"; fi
}
"""


# ── edge-controller ──────────────────────────────────────────────────
def _images(conn) -> tuple[str, str, str]:
    """The edge controller's, its proxy's and its link's (the site connector's image) images."""
    from . import __version__
    imgs = edgeconnection.alerts.get_setting(conn, 'edge.images') if conn is not None else None
    imgs = imgs if isinstance(imgs, dict) else {}
    return (imgs.get('edge') or f'storageforge-edge:{__version__}', imgs.get('proxy') or f'storageforge-edgeproxy:{__version__}',
            imgs.get('site') or f'storageforge-edgesite:{__version__}')


def local_nodes(p: dict) -> list[tuple[str, str]]:
    """(name, kind) of the nodes on the controller's host: nodes is name:kind[:endpoint[:controller endpoint]] words."""
    out = []
    for w in str(p.get('nodes') or '').split():
        name, kind = (w.split(':') + ['', ''])[:2]
        if NAME.fullmatch(name) and kind in ('exit', 'site'):
            out.append((name, kind))
    return out


def _ctl_args(conn, t) -> list[str]:
    """The words after CTL_ARGS: the compose file, this controller's key and the guard (base64), then the first admin's name, email and
    vault secret (empty when none is made). Every way out gives as many words."""
    p = t.get('params') or {}
    admin = _admin_words(p)
    if p.get('state') == 'absent':
        return ['', '', '', '', '', '']
    image, proxy, link = _images(conn)
    try:
        text = controller_compose(p['domain'], p['bind'], int(p['port']), image, proxy, p.get('tls_names') or '', link,
                                  mgmt_public=bool(p.get('public_ok')), dns_bind=p.get('dns_bind') or '127.0.0.1')
        nets = guard_nets(p)
        guard = ui_guard_ruleset(int(p['port']), nets) if nets else ''
    except (KeyError, ValueError, TypeError):
        return ['', '', ''] + admin
    key = edgeconnection.admin_public(conn) if conn is not None else None
    return [base64.b64encode(text.encode()).decode(), edgeconnection.admin_public_text(key) if key else '',
            base64.b64encode(guard.encode()).decode() if guard else ''] + admin


def _admin_words(p: dict) -> list[str]:
    from .edgedeploy import ADMIN_EMAIL, ADMIN_USER
    name, email, secret = (str(p.get(k) or '') for k in ('admin_user', 'admin_email', 'admin_secret'))
    if not ADMIN_USER.fullmatch(name) or (email and not ADMIN_EMAIL.fullmatch(email)) or not NAME.fullmatch(secret):
        return ['', '', '']
    return [name, email, secret]


def _ctl_secrets(conn, t) -> list[tuple[str, str]]:
    """The first admin's password, delivered as a file while the vault holds it: once the user exists it is taken out, and a rerun
    of the plan finds the user and needs none."""
    p = t.get('params') or {}
    name = _admin_words(p)[2]
    if not name or p.get('state') == 'absent' or conn is None or not edgeconnection.has_secret(conn, name):
        return []
    return [(name, 'file')]


def guard_nets(p: dict) -> list[str]:
    """The networks the page's port stays open to on a host that runs an exit too (the plan's guard): none when there is no guard."""
    out = []
    for w in str(p.get('guard') or '').split():
        out.append(str(ipaddress.ip_network(w, strict=False)))
    return out


def public_ways(conn, host: str, bind: str) -> str | None:
    """Why publishing on bind puts the page on the internet, or None: a public address, or every address of a host that has one (or
    whose network has not been read, so that none can be ruled out)."""
    try:
        ip = ipaddress.ip_address(bind)
    except ValueError:
        return None
    if ip.is_global:
        return f'{bind} is a public address'
    if not ip.is_unspecified:
        return None
    if conn is None:
        return f'{bind} is every address of {host}'
    from . import netfacts
    from .edgedeploy import _globals
    net = netfacts.reading(conn, host)
    if net is None:
        return f'{bind} is every address of {host}, whose network has not been read: none of them can be ruled out as public'
    pub = _globals(net, versions=(4, 6))
    return f'{bind} is every address of {host}, among them {pub[0]}, which is public' if pub else None


def _check_ctl(conn, c, h, p, say):
    if p['state'] == 'absent':
        say('warn', f'stops the edge controller on {h["name"]}: its nodes keep serving what they have, but nothing changes until it runs again. '
                    'Its volumes stay; the main controller keeps its backups')
        return
    if not DOMAIN.fullmatch(p.get('domain') or ''):
        say('crit', 'the domain is the name browsers and nodes reach the edge controller by, such as edge.example.net')
    try:
        port = int(p.get('port') or 0)
    except (TypeError, ValueError):
        port = 0
    if not 1024 <= port <= 65535 or port in (22, 8006, 8471):
        say('crit', 'the port is 1024 to 65535 (8470 by default), not 8471 (its nodes\' listener, inside the compose project)')
    if not EDGE_URL.fullmatch(p.get('url') or ''):
        say('crit', 'the address nodes reach it at is https://address:port')
    for name, kind in local_nodes(p):
        say('note', f'{kind} {name} runs on this host too: its one-time token is made here and written to a file only root reads, for the step that runs it')
    for w in str(p.get('nodes') or '').split():
        name, kind, ep, cep = (w.split(':') + ['', '', ''])[:4]
        if kind == 'site':
            say('crit', f'site {name} cannot have its token made here: a site enrols through an exit that has joined, so it is enrolled after the exits')
        for addr in (ep, cep):
            if addr:
                try:
                    ipaddress.ip_address(addr)
                except ValueError:
                    say('crit', f'{name}: {addr} is not an IP address')
    if conn is not None and not edgeconnection.admin_public(conn):
        say('crit', 'this controller has no key for the edge controller yet: plan it again from the Edge wizard, which makes one')
    image, proxy, link = _images(conn)
    if not IMAGE.fullmatch(image) or not IMAGE.fullmatch(proxy) or not IMAGE.fullmatch(link):
        say('crit', 'the edge controller\'s images are not image names (setting edge.images)')
    say('note', f'pulls {image}, {proxy} and {link} (and the sign-in service\'s image, pinned by digest): the host must be able to pull them')
    say('note', 'its link (the site connector\'s image, as root with NET_ADMIN in its own network namespace) puts the controller on the edge '
                'network and calls out to every exit: its nodes enrol and pull over that only, and nothing of it is published to the internet. '
                'Needs WireGuard in the host\'s kernel')
    if conn is not None:
        from . import netfacts
        net = netfacts.reading(conn, h['name']) or {}
        busy = [x for x in net.get('listeners') or [] if x.get('proto', '').startswith('tcp') and x.get('port') == port]
        if busy:
            say('crit', f'tcp {port} is in use on {h["name"]} already ({busy[0].get("process") or "a process"}): choose another port')
    bind = p.get('bind') or '127.0.0.1'
    why = public_ways(conn, h['name'], bind)
    if why and not p.get('public_ok'):
        say('crit', f'its page would be on the internet: {why}. Publish it on a LAN address, or on 127.0.0.1 and reach it from a device of an '
                    'exit; or say it is meant (Its page may be on the internet)')
    elif why:
        say('warn', f'its page is on the internet, as chosen: {why}. It is behind the sign-in service with a second factor; the edge controller '
                    'and this one keep a warning (edge-mgmt-public) while it is')
    else:
        say('note', f'its page is published on {bind}, port {port}, only: nothing of it is on the internet')
    try:
        nets = guard_nets(p)
        if nets:
            ui_guard_ruleset(port or 8470, nets)
            say('note', f'tcp {port} on {h["name"]} is refused to everything but {", ".join(nets)}, the edge network and the remote devices '
                        '(an nftables table before Docker\'s forwarding): the exit here is on the internet')
    except ValueError as exc:
        say('crit', f'the guard of its page: {exc}')
    say('note', 'it trusts this controller\'s public key as its admin client (signed requests, no token) and prints its fingerprint and certificate\'s '
                'SHA-256, which this controller pins')
    if p.get('admin_user'):
        if _admin_words(p)[0] != p['admin_user']:
            say('crit', 'the first admin is a name of lower-case letters, digits, dots, dashes and underscores, with an email such as alice@example.org')
        else:
            say('note', f'then makes {p["admin_user"]} the first admin of its sign-in service, unless a user of that name is there already: the password '
                        f'comes from the vault ({p.get("admin_secret")}) on standard input, and leaves the vault once the user exists')
    else:
        say('note', 'its own admins are users of its sign-in service: make the first with `authelia user add` there')


def _on_ctl_output(db, host: str, tasks: list[dict], output: str) -> None:
    _on_first_admin(db, output)
    m = None
    for m in PIN.finditer(output or ''):
        pass
    if not m:
        return
    from . import deploy
    direct = not any((t.get('params') or {}).get('admin') == 'edge' for t in tasks or [])
    with deploy.hook_conn(db) as c:
        row = edgeconnection.pin_deployed(c, m[1], m[2], m[3], 'system', host=host, direct=direct)
        if m[4]:
            row['network_port'] = int(m[4])
            edgeconnection._save(c, row, 'system')


def _on_first_admin(db, output: str) -> None:
    """The step said the first admin exists (made now, or there already): its password leaves the vault, and the setup checklist
    knows. Only on that line: a run that failed before it keeps the password for the next."""
    m = None
    for m in FIRST_ADMIN.finditer(output or ''):
        pass
    if not m:
        return
    from . import deploy
    with deploy.hook_conn(db) as c:
        c.execute('DELETE FROM device_credentials WHERE name = :n', {'n': edgeconnection.ADMIN_SECRET})
        edgeconnection.alerts.set_setting(c, edgeconnection.FIRST_ADMIN_KEY, {'name': m[1], 'at': int(time.time())}, 'system')


def _check_device(conn, h, p, say):
    from storageforge_edge import keys
    if not keys.wireguard_public_ok(p.get('public') or ''):
        say('crit', 'this controller\'s WireGuard public key is not one: plan it again from the Edge wizard, which makes it')
    if not NAME.fullmatch(p.get('exit') or ''):
        say('crit', 'the exit is a node\'s name')
    say('note', f'makes this controller\'s host a device of exit {p.get("exit")} on the edge controller (its preshared key from the vault, on '
                'standard input, sealed there to the exit): it reaches the edge controller\'s page on the exit\'s client address and nothing '
                'else. Waits for the exit to have joined; then this controller sends its requests there, still signed and checked against the '
                'pinned certificate')


def _on_device_output(db, host: str, tasks: list[dict], output: str) -> None:
    m = None
    for m in DEV_PIN.finditer(output or ''):
        pass
    if not m:
        return
    from . import deploy
    with deploy.hook_conn(db) as c:
        edgeconnection.device_made(c, dict(zip(('client', 'exit', 'address', 'exit_address', 'port', 'endpoint', 'exit_public'), m.groups())),
                                   'system')


def _link_args(conn, t) -> list[str]:
    d = edgeconnection.device(conn) if conn is not None else None
    if not d or (t.get('params') or {}).get('state') == 'absent':
        return ['', '', '', '']
    return [d['address'], d['exit_address'], d['endpoint'], d['exit_public']]


def _check_link(conn, h, p, say):
    if p.get('state') == 'absent':
        say('note', f'takes the tunnel to the edge controller down on {h["name"]}: this controller then reaches it at its address only')
        return
    d = edgeconnection.device(conn) if conn is not None else None
    if not d:
        say('crit', 'this controller is not a device of an exit yet: apply the plan with the edge-admin-device step first')
        return
    say('note', f'brings up {WG_IFACE} on {h["name"]}: {d["address"]}, to exit {d["exit"]} at {d["endpoint"]}, reaching {d["exit_address"]} '
                f'(the edge controller\'s page) and nothing else; a systemd unit brings it up at boot. Needs WireGuard in the host\'s kernel')


def _ansible(fn: str, args: tuple, more=None):
    def render(t, conn=None):
        words = changes.words_of(t['params'], args) + (more(conn, t) if more else [])
        call = ' '.join(shlex.quote(w) for w in words)
        return changes.shell_task(t, steps_tunnels.HEAD + steps_tunnels.BASH + BASH + f'\n{fn} {call}\n')
    return render


# ── the steps run in this controller ─────────────────────────────────
def _say(out: list, level: str, text: str) -> None:
    out.append(f'  {level:<9} {text}\n')


def _status(db, conn) -> dict:
    return edgeconnection.refresh(db, conn)


def _enrolled(st: dict, name: str) -> bool:
    return any(n.get('name') == name for n in st.get('nodes') or [])


def _check_enrol(conn, c, h, p, say):
    if p.get('kind') not in ('exit', 'site'):
        say('crit', 'the kind is exit or site')
    if not NAME.fullmatch(p.get('node') or ''):
        say('crit', 'the node\'s name is lower-case letters, digits and -')
    say('note', f'asks the edge controller for a one-time token for {p.get("kind")} {p.get("node")} (a signed request), and puts it in the vault as '
                f'{p.get("secret")}, released only to {p.get("target")} for its {"edge-exit" if p.get("kind") == "exit" else "edge-site"} step. '
                'Nothing is asked for a node that is enrolled already')
    if p.get('kind') == 'exit' and p.get('endpoint'):
        say('note', f'the edge controller calls exit {p.get("node")} at {p.get("controller_endpoint") or p["endpoint"]} to enrol it over the edge network')
    if p.get('kind') == 'site':
        say('note', f'site {p.get("node")} enrols through {p.get("via") or "the first exit that has joined"}: this waits up to '
                    f'{p.get("wait") or WAIT} seconds for one')
    if conn is not None and not edgeconnection.get(conn):
        say('note', 'no edge controller is connected yet: the plan\'s edge-controller step pins it before this runs')


def run_enrol(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    from .vault import Vault
    p = t['params']
    out.append(f'\n{_title_enrol(p)}\n')
    step = 'edge-exit' if p['kind'] == 'exit' else 'edge-site'
    allow = [w for w in str(p.get('allow') or '').split() if w]
    try:
        st = _status(db, conn)
        if _enrolled(st, p['node']):
            _say(out, 'ok', f'{p["kind"]} {p["node"]} is enrolled already')
            if p['kind'] == 'site' and allow:
                site = next((s for s in st.get('sites') or [] if s.get('name') == p['node']), None)
                if site is not None and sorted(site.get('allowed') or []) != sorted(allow) and mode == 'apply':
                    edgeconnection.plan(db, conn, 'site-allow', {'name': p['node'], 'allowed': allow})
                    _say(out, '->', f'site {p["node"]} now allows {", ".join(allow)}')
            return 0
        if mode != 'apply':
            _say(out, 'missing', f'would: ask the edge controller for a one-time token for {p["kind"]} {p["node"]}, into the vault for {p["target"]}')
            return 0
        way = {k: p[k] for k in ('endpoint', 'controller_endpoint', 'via') if p.get(k)}
        deadline = time.time() + int(p.get('wait') or WAIT)
        while True:
            try:
                if p['kind'] == 'site' and not any(s.get('name') == p['node'] for s in st.get('sites') or []):
                    got = edgeconnection.plan(db, conn, 'site-add', {'name': p['node'], 'allowed': allow, **way})
                else:
                    got = edgeconnection.plan(db, conn, 'token-new', {'name': p['node'], 'kind': p['kind'], 'replace': False, **way})
                break
            except edgeconnection.EdgeConnError as exc:
                # a site joins through an exit that has joined: the exits of the same plan may still be starting
                if p['kind'] != 'site' or 'joined' not in str(exc) or time.time() >= deadline:
                    raise
                time.sleep(5)
                st = _status(db, conn)
        token = (got.get('shown_once') or {}).get('token')
        if not token:
            _say(out, 'conflict', 'the edge controller gave no token')
            return 1
        try:
            with Vault(db, conn).unlock() as v:
                v.store_credential(p['secret'], 'secret', token, policy={'hosts': [p['target']], 'steps': [step]},
                                   made={'origin': 'given', 'created_at': int(time.time())})
        finally:
            token = None
        _say(out, '->', f'a one-time token for {p["kind"]} {p["node"]} is in the vault as {p["secret"]}, for {p["target"]} only; it is good for 24 hours')
        return 0
    except edgeconnection.EdgeConnError as exc:
        _say(out, 'conflict', str(exc))
        return 1


def _title_enrol(p):
    return f'Enrol {p.get("kind")} {p.get("node")} with the edge controller'


def _endpoints(p: dict) -> list[tuple[str, str]]:
    out = []
    for w in str(p.get('endpoints') or '').split():
        name, _, addr = w.partition('=')
        if NAME.fullmatch(name) and addr:
            out.append((name, addr))
    return out


RULES = ('none', 'public', 'addresses')


def first_rules(p: dict) -> list[dict]:
    rule = p.get('rule') or 'none'
    if rule == 'public':
        return [{'action': 'allow', 'match': {'source': ['any']}, 'note': 'set by the deploy wizard: everyone'}]
    if rule == 'addresses':
        return [{'action': 'allow', 'match': {'source': [w for w in str(p.get('sources') or '').split() if w]}}]
    return []


def _domains(p: dict) -> list[dict]:
    """edge-configure's domains: name:kind:hosting:exit,exit:wildcard, space-separated (edgedeploy.domains_text)."""
    out = []
    for w in str(p.get('domains') or '').split():
        name, kind, hosting, exits, wc = (w.split(':') + ['', '', '', '', ''])[:5]
        if name and kind in ('external', 'internal') and hosting in ('exits', 'manual', 'internal'):
            d = {'name': name, 'kind': kind, 'hosting': hosting}
            if hosting == 'exits':
                d['exits'] = [x for x in exits.split(',') if NAME.fullmatch(x)]
            if wc == '1':
                d['wildcard'] = True
            out.append(d)
    return out


EXIT_ROLES = ('active', 'standby', 'drain')


def resource_exits(p: dict) -> list[dict]:
    """The first resource's exits, [{exit, role}] in order: the exits field (name:role, space-separated; a name alone is active), or a
    plan saved before it: its exit (active) and standby."""
    out, seen = [], set()
    words = str(p.get('exits') or '').split()
    if words:
        for w in words:
            name, _, role = w.partition(':')
            role = role or 'active'
            if NAME.fullmatch(name) and role in EXIT_ROLES and name not in seen:
                seen.add(name)
                out.append({'exit': name, 'role': role})
        return out
    for name, role in ((p.get('exit'), 'active'), (p.get('standby'), 'standby')):
        if name and name not in seen:
            seen.add(name)
            out.append({'exit': name, 'role': role})
    return out


def exits_text(exits: list[dict]) -> str:
    return ' '.join(f'{e["exit"]}:{e["role"]}' for e in exits)


def _served_text(exits: list[dict]) -> str:
    if not exits:
        return 'no exit'
    by = {}
    for e in exits:
        by.setdefault(e['role'], []).append(e['exit'])
    return '; '.join(f'{role} {", ".join(by[role])}' for role in EXIT_ROLES if by.get(role))


def _check_configure(conn, c, h, p, say):
    eps = _endpoints(p)
    for name, addr in eps:
        say('note', f'sites call exit {name} at {addr}')
    for d in _domains(p):
        say('note', f'adds {d["kind"]} domain {d["name"]}' + (f', its nameservers exits {", ".join(d["exits"])}' if d.get('exits') else
                                                           ', its DNS kept by hand' if d['hosting'] == 'manual' else ''))
    if p.get('resource'):
        say('note', f'adds resource {p["resource"]} ({p.get("domain")}) served from exits: {_served_text(resource_exits(p))}'
                    + (f', forwarding to {p.get("address")}:{p.get("port")} on site {p.get("site")}' if p.get('site') else ''))
        if p.get('rule') == 'public':
            say('warn', f'{p.get("domain")} is open to everyone on the internet, behind the WAF: narrow its rule on the edge controller\'s page when it should not be')
        elif (p.get('rule') or 'none') == 'none':
            say('note', 'with no access rule the resource serves nobody (deny by default): add one on the edge controller\'s page')
    say('note', f'waits up to {p.get("wait") or WAIT} seconds for the exits to join, then makes each change as a plan on the edge controller, audited there')


def run_configure(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    out.append('\nSet up the edge controller\'s exits and first resource\n')
    exits = [n for n, _ in _endpoints(p)] + [e['exit'] for e in resource_exits(p)]
    try:
        st = _status(db, conn)
        if mode != 'apply':
            missing = [x for x in dict.fromkeys(exits) if not _enrolled(st, x)]
            _say(out, 'missing', 'would: ' + (f'wait for {", ".join(missing)} to join, then ' if missing else '')
                 + 'set each exit\'s public address' + (f' and add resource {p["resource"]}' if p.get('resource') else ''))
            return 0
        deadline = time.time() + int(p.get('wait') or WAIT)
        while any(not _enrolled(st, x) for x in exits) and time.time() < deadline:
            time.sleep(5)
            st = _status(db, conn)
        late = [x for x in dict.fromkeys(exits) if not _enrolled(st, x)]
        if late:
            _say(out, 'conflict', f'{", ".join(late)} did not join within {int(p.get("wait") or WAIT)} seconds: see the exit\'s container logs, then run this plan again')
            return 1
        for name, addr in _endpoints(p):
            _done(out, db, conn, 'exit-endpoint', {'name': name, 'endpoint': addr}, f'sites call exit {name} at {addr}')
        for d in _domains(p):
            _done(out, db, conn, 'domain-add', {k: v for k, v in d.items() if not (k == 'hosting' and d['kind'] == 'internal')},
                  f'domain {d["name"]} ({d["kind"]})')
        if p.get('resource'):
            have = {r['name'] for r in st.get('resources') or []}
            if p['resource'] not in have:
                params = {'name': p['resource'], 'domain': p.get('domain'), 'protocol': p.get('protocol') or 'https'}
                _done(out, db, conn, 'resource-add', params, f'resource {p["resource"]} for {p.get("domain")}')
            rex = resource_exits(p)
            if rex:
                _done(out, db, conn, 'resource-exit', {'name': p['resource'], 'exits': rex},
                      f'{p["resource"]} is served from exits: {_served_text(rex)}')
            if p.get('site'):
                _done(out, db, conn, 'target-add', {'resource': p['resource'], 'site': p['site'], 'address': p.get('address'), 'port': int(p.get('port') or 0)},
                      f'{p["resource"]} forwards to {p.get("address")}:{p.get("port")} on site {p["site"]}')
            rules = first_rules(p)
            if rules:
                _done(out, db, conn, 'rules-set', {'resource': p['resource'], 'rules': rules}, f'{p["resource"]} has its first access rule')
        return 0
    except edgeconnection.EdgeConnError as exc:
        _say(out, 'conflict', str(exc))
        return 1


def _done(out, db, conn, kind, params, said):
    """One plan on the edge controller; one that changes nothing is fine (a rerun)."""
    try:
        edgeconnection.plan(db, conn, kind, params)
        _say(out, '->', said)
    except edgeconnection.EdgeConnError as exc:
        text = str(exc)
        if 'changes nothing' in text or 'already' in text:
            _say(out, 'ok', said + ' (already)')
            return
        raise


def _check_backup(conn, c, h, p, say):
    say('note', 'pulls the edge controller\'s encrypted backup now and keeps it with this controller\'s backups (edge/), before anything is removed')


def run_backup(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    out.append('\nKeep a backup of the edge controller\n')
    if mode != 'apply':
        _say(out, 'missing', 'would: pull the edge controller\'s encrypted backup')
        return 0
    try:
        rec = edgeconnection.pull_backup(db, conn)
    except edgeconnection.EdgeConnError as exc:
        _say(out, 'conflict', f'{exc}: nothing is removed without a backup')
        return 1
    _say(out, '->', f'kept {rec["path"]} ({rec["size"]} bytes)')
    return 0


def _check_forget(conn, c, h, p, say):
    say('warn', 'forgets the edge controller here: its status, findings and exposure leave this controller\'s views. Its backups and the vault\'s key stay')


def run_forget(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    out.append('\nForget the edge controller\n')
    if mode != 'apply':
        _say(out, 'missing', 'would: forget the edge controller (its backups stay)')
        return 0
    edgeconnection.forget(conn, actor)
    _say(out, '->', 'the edge controller is forgotten; its backups stay in the backups folder, under edge/')
    return 0


def _no_ansible(t, conn=None):
    raise ValueError('this step runs in the controller itself, through the edge controller\'s API: not in a playbook')


changes.CHECKS['edgerule'] = re.compile(r'none|public|addresses')
changes.CHECKS['edgeuser'] = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
changes.CHECKS['edgeemail'] = re.compile(r'[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}')
changes.register('edge-controller', {'group': 'Network', 'label': 'Run the edge controller (not lab-tested)', 'fields': [
    F('domain', 'text', 'The name browsers use', required=True, placeholder='edge.example.net'),
    F('bind', 'ipv4', 'Published on (address: the host\'s LAN address, or 127.0.0.1)', required=True, default='127.0.0.1', placeholder='192.168.1.20'),
    F('port', 'number', 'Port', required=True, default='8470'),
    F('url', 'text', 'The address this controller reaches it at (its nodes use the edge network)', required=True, placeholder='https://edge.example.net:8470'),
    F('wg_port', 'number', 'The edge network\'s WireGuard port (made when there is none)', placeholder='53311'),
    F('nodes', 'text', 'Nodes on this host too (name:exit or name:site)', placeholder='exit1:exit'),
    F('state', 'choice', 'Run or remove', options=['present', 'absent'], default='present'),
    F('dns_bind', 'ipv4', 'Where the LAN asks it for internal names (port 53: 127.0.0.1, or the host\'s LAN address; never public)',
      default='127.0.0.1', placeholder='192.168.1.20', added=True),
    F('public_ok', 'bool', 'Its page may be on the internet (a warning stays while it is)', default=False, added=True),
    F('guard', 'text', 'On a host that runs an exit too: the networks its port stays open to (CIDR, space-separated)', placeholder='192.168.1.0/24',
      added=True),
    F('admin', 'choice', 'How this controller reaches it: at its address, or over the edge network', options=['direct', 'edge'], default='direct',
      added=True),
    F('admin_user', 'edgeuser', 'The first admin of its sign-in service (made once; empty: none)', placeholder='alice', added=True),
    F('admin_email', 'edgeemail', 'The first admin\'s email', placeholder='alice@example.org', added=True),
    F('admin_secret', 'name', 'Vault secret of the first admin\'s password', placeholder=edgeconnection.ADMIN_SECRET, added=True)],
    'help': 'Runs the edge controller, its sign-in service and its proxy as a compose service, trusts this controller as its admin client and '
            'pins it here. Its page is published on the address given only: a public one is refused unless you say it is meant. '
            'Removing it keeps its volumes.'},
    CTL_ARGS, lambda p: 'Stop the edge controller' if p['state'] == 'absent' else f'Run the edge controller for {p.get("url") or "its nodes"}',
    _check_ctl, _ansible('t_edge_controller', CTL_ARGS, _ctl_args), args_of=_ctl_args)
changes.EXTRA['edge-controller']['on_output'] = _on_ctl_output
changes.SECRETS_OF['edge-controller'] = _ctl_secrets

DEV_ARGS = ('client', 'exit', 'public', 'secret', 'wait')
changes.register('edge-admin-device', {'group': 'Network', 'label': 'This controller as a device of an edge exit (not lab-tested)', 'fields': [
    F('client', 'name', 'This controller as the edge controller knows it', required=True, default=edgeconnection.CLIENT),
    F('exit', 'name', 'The exit on this host', required=True, placeholder='exit1'),
    F('public', 'text', 'This controller\'s WireGuard public key', required=True),
    F('secret', 'name', 'Vault secret of its preshared key', required=True, default=edgeconnection.WG_PSK_SECRET),
    F('wait', 'number', 'Seconds to wait for the exit to have joined', default=str(WAIT))],
    'help': 'On the edge controller\'s host, after its exit started: this controller\'s host becomes a device of that exit, which reaches the '
            'edge controller\'s page and nothing else, over the edge network. For when this controller cannot reach its address.'},
    DEV_ARGS, lambda p: f'Make this controller a device of exit {p.get("exit")}', lambda conn, c, h, p, say: _check_device(conn, h, p, say),
    _ansible('t_edge_admin_device', DEV_ARGS))
changes.EXTRA['edge-admin-device']['on_output'] = lambda db, host, tasks, output: _on_device_output(db, host, tasks, output)

LINK_ARGS = ('state', 'key', 'secret')
changes.register('edge-admin-link', {'group': 'Network', 'label': 'This controller\'s tunnel to the edge controller (not lab-tested)', 'fields': [
    F('state', 'choice', 'Up or down', options=['present', 'absent'], default='present'),
    F('key', 'secret', 'Vault secret of its WireGuard key', required=True, default=edgeconnection.WG_KEY_SECRET),
    F('secret', 'name', 'Vault secret of its preshared key', required=True, default=edgeconnection.WG_PSK_SECRET)],
    'help': 'On this controller\'s own host, once the edge-admin-device step ran: its WireGuard interface to the exit\'s client address, '
            'the one way it reaches the edge controller.'},
    LINK_ARGS, lambda p: 'Take the tunnel to the edge controller down' if p.get('state') == 'absent' else 'Bring up the tunnel to the edge controller',
    lambda conn, c, h, p, say: _check_link(conn, h, p, say), _ansible('t_edge_admin_link', LINK_ARGS, lambda conn, t: _link_args(conn, t)),
    args_of=lambda conn, t: _link_args(conn, t))
changes.MAKES_SECRET['edge-controller'] = lambda t: [f'edge-token-{n}' for n, _ in local_nodes(t.get('params') or {})] \
    if (t.get('params') or {}).get('state') != 'absent' else []

changes.register('edge-enrol', {'group': 'Network', 'label': 'Enrol an edge node (not lab-tested)', 'fields': [
    F('node', 'name', 'Node', required=True, placeholder='exit1'),
    F('kind', 'choice', 'Kind', options=['exit', 'site'], default='exit'),
    F('allow', 'text', 'A site\'s allow list (address:port[/udp], space-separated)', placeholder='192.168.1.10:443'),
    F('secret', 'name', 'Vault secret for its token', required=True, placeholder='edge-token-exit1'),
    F('target', 'host', 'The host it runs on', required=True, placeholder='exit1'),
    F('endpoint', 'text', 'An exit\'s public address, where the edge controller calls it', placeholder='203.0.113.7', added=True),
    F('controller_endpoint', 'text', 'An exit\'s address as the edge controller\'s host reaches it, when not the public one', placeholder='10.10.10.20', added=True),
    F('via', 'name', 'A site\'s exit, which it joins through (empty: the first that has joined)', placeholder='exit1', added=True),
    F('wait', 'number', 'Seconds a site waits for an exit to have joined', placeholder='300', added=True)],
    'help': 'Runs in this controller: a one-time token for the node from the edge controller, into the vault for its host only. The node enrols over '
            'the edge network: the edge controller calls an exit at its public address, and a site joins through an exit.'},
    ('node', 'kind', 'allow', 'secret', 'target'), _title_enrol, _check_enrol, _no_ansible)
changes.CONTROLLER['edge-enrol'] = run_enrol
changes.register('edge-configure', {'group': 'Network', 'label': 'Set up edge exits and a first resource (not lab-tested)', 'fields': [
    F('endpoints', 'text', 'Exits\' public addresses (name=address, space-separated)', placeholder='exit1=203.0.113.7'),
    F('domains', 'text', 'Domains (name:external|internal:exits|manual|internal:exit,exit, space-separated)', placeholder='example.org:external:exits:exit1,exit2',
      added=True),
    F('resource', 'name', 'First resource (optional)', placeholder='files'),
    F('domain', 'text', 'Its domain', placeholder='files.example.org'),
    F('protocol', 'choice', 'What the exit speaks to the target (visitors always get HTTPS): https if the target serves TLS, http if '
      'it serves plain HTTP', options=['https', 'http'], default='https'),
    F('exits', 'text', 'Its exits (name:active|standby|drain, space-separated; active by default)', placeholder='exit1:active exit2:active',
      added=True),
    F('exit', 'name', 'Its exit (plans saved before several exits)', placeholder='exit1'),
    F('standby', 'name', 'Its standby exit (plans saved before several exits)', placeholder='exit2'),
    F('site', 'name', 'Its site', placeholder='home'), F('address', 'ipv4', 'Target address', placeholder='192.168.1.10'),
    F('port', 'number', 'Target port', placeholder='443'),
    F('rule', 'edgerule', 'Access rule (none, public or addresses)', default='none'),
    F('sources', 'text', 'Addresses it allows (with addresses)', placeholder='198.51.100.0/24'),
    F('wait', 'number', 'Seconds to wait for the exits to join', default=str(WAIT))],
    'help': 'Runs in this controller, after the exits started: their public addresses and the optional first resource, as plans on the edge controller.'},
    ('endpoints', 'domains', 'resource', 'domain', 'protocol', 'exits', 'exit', 'standby', 'site', 'address', 'port', 'rule', 'sources', 'wait'),
    lambda p: 'Set up the edge exits' + (f' and resource {p["resource"]}' if p.get('resource') else ''), _check_configure, _no_ansible)
changes.CONTROLLER['edge-configure'] = run_configure
changes.register('edge-backup', {'group': 'Network', 'label': 'Keep a backup of the edge controller (not lab-tested)', 'fields': [],
    'help': 'Runs in this controller: the edge controller\'s encrypted backup, pulled now.'},
    (), lambda p: 'Keep a backup of the edge controller', _check_backup, _no_ansible)
changes.CONTROLLER['edge-backup'] = run_backup
changes.register('edge-forget', {'group': 'Network', 'label': 'Forget the edge controller (not lab-tested)', 'fields': [],
    'help': 'Runs in this controller: the last step of removing the edge. Its backups stay.'},
    (), lambda p: 'Forget the edge controller', _check_forget, _no_ansible)
changes.CONTROLLER['edge-forget'] = run_forget
changes.EXTRA_BASH.append(BASH)
