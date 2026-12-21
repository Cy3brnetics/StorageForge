#!/bin/sh
# StorageForge one-line installer.
#
#   curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --branch mcp
#   curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --edge
#   curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --auto-update
#
# It clones the repository, checks out the latest release (or the branch you name), builds the images and starts the stack
# with Docker Compose, waits until the app is healthy, then prints what to do next. Run it again to upgrade: it fetches,
# checks out the newest release or the branch head, and rebuilds. It installs nothing outside the folder it clones into and
# Docker's own volumes, and it never installs Docker for you. The one exception is --auto-update, which adds a systemd service
# and timer (storageforge-update) that install each new signed release of the installation's branch.
#
# Run with no options in a terminal (also through `curl … | sh`, which reads the answers from /dev/tty), it asks: where to
# install, which branch, the database, the network, whether to join a tailnet, a display name and logo, the sign-in name and the
# first admin, automatic updates and which features to turn on. It shows a summary and the command that installs the same way
# without questions, and changes nothing until you confirm. It uses whiptail or dialog when one is installed, and plain numbered
# questions otherwise (or with --plain, which also suits a screen reader). Give any option, or --non-interactive, and it asks
# nothing, as before. An answers file (--answers FILE: KEY=VALUE lines, read as text, never run) gives every answer at once.
#
# --edge installs SF Edge's controller alone (docker-compose.edge.yml), without the rest of StorageForge: its page and API over
# TLS behind a reverse proxy, and Authelia for the sign-in. Installing SF Edge from StorageForge is the preferred way; this is the
# way without it (docs/edge-standalone.md). It runs the proxy branch unless you name another. The questions offer it as an
# edition, "Edge controller only". --exit installs an SF Edge exit (docker/edge-exit/compose.yml) with the token an edge controller
# made for it (docs/edge-exit.md, "Install"); on a Proxmox VE host it also forwards the exit's ports to its container.
#
# Run as root on a Proxmox VE host, it installs into a new LXC container instead of onto the host (asked, or the default without
# questions; --no-lxc installs on the host as before): an unprivileged Debian container with Docker inside, made with pct, into
# which it pushes itself and runs again with the same answers. An installation already on the host stays there. docs/install.md,
# "On a Proxmox VE host".
#
# Licensed under the Apache License, version 2.0. Read it before you run it: curl -fsSL <url> -o install.sh && less install.sh
set -eu

REPO_URL=${STORAGEFORGE_REPO:-https://github.com/Cy3brnetics/StorageForge.git}
INSTALL_URL=https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh
TTY=${STORAGEFORGE_TTY:-/dev/tty}       # where the questions are asked; only tests set another
PVE_ROOT=${STORAGEFORGE_PVE_ROOT:-}     # what a Proxmox VE host's files are under; only tests set it (and run as themselves)
SELF=$0                                 # this script, to push into a container (nothing when it was piped to sh)

# The web UI's features that can be turned off (Admin → Features; storageforge-index features). Kept in step with
# storageforge_index/features.py, which a test checks. Everything not listed here (Topology, Datacenter, hosts and scans,
# Security, Admin and sign-in) is always on.
FEATURES='backups moves schedule planner workloads toolbox network sfnet hostlogs agent'
FEATURES_DEFAULT='backups moves schedule planner workloads toolbox network hostlogs'
feature_label() {
    case $1 in
        backups) echo 'Backup jobs' ;; moves) echo 'Moves' ;; schedule) echo 'Schedule' ;; planner) echo 'Planner' ;;
        workloads) echo 'Workloads' ;; toolbox) echo 'Toolbox' ;; network) echo 'Network devices' ;;
        sfnet) echo 'Storage network' ;; hostlogs) echo 'Host logs' ;; agent) echo 'Agent' ;;
    esac
}
feature_about() {
    case $1 in
        backups) echo 'backup and snapshot jobs on your hosts, tracked and checked (needs Moves)' ;;
        moves) echo 'copy, move and mirror data between hosts with rsync' ;;
        schedule) echo 'run tasks, changes and moves on a timetable' ;;
        planner) echo 'design disks, pools and shares before you build them' ;;
        workloads) echo 'VMs and containers on your hosts, captured and moved' ;;
        toolbox) echo 'install self-hosted tools from a catalog (needs Workloads)' ;;
        network) echo 'switches, routers and firewalls: map, dashboard, network scan' ;;
        sfnet) echo 'an encrypted overlay network between your hosts' ;;
        hostlogs) echo 'collect and search the journal of each host' ;;
        agent) echo 'an optional program on hosts that reports in real time' ;;
    esac
}
feature_needs() { case $1 in backups) echo moves ;; toolbox) echo workloads ;; esac; }

usage() {
    cat <<'EOF'
Usage: install.sh [options]

  --dir DIR            where to clone (default: /opt/storageforge as root, ~/storageforge otherwise)
  --branch NAME        run a branch instead of the latest release: main, mcp, proxy, mcp-proxy or sf-files
  --ref REF            run this tag or commit instead of the latest release
  --postgres           use PostgreSQL instead of SQLite (adds a PostgreSQL container)
  --localhost          publish the web UI on 127.0.0.1 only, for a reverse proxy in front
  --port PORT          publish the web UI on this port (default 8443)
  --auth-domain NAME   the name browsers open the web UI by, with a dot in it (such as sf.home.lan): people sign in at
                       https://NAME:PORT. Default: this machine's full name when it has a dot. Also added to the certificate
  --auth-domains LIST  more names people sign in by, on the same port, separated by commas (such as nas.example.org):
                       each has its own sign-in session, the same accounts. "none" takes away the ones set before.
                       The name on your tailnet is not given here: it is added once the stack has joined
  --no-start           clone and configure, but do not build or start
  --auto-update        also install a systemd timer that installs each new signed release of this branch
                       (main, or the --branch you name), checked against the release key in the repository. With --edge
                       or --exit too: an exit or a site never takes a release newer than its edge controller's
  --update-window HH:MM-HH:MM
                       with --auto-update: install only between these times (this machine's clock; it may run past
                       midnight). An exit's default is 03:00-05:00, its quiet hours: installing restarts it. Each
                       exit restarts at its own place in the window (from its host name); give each exit its own
                       window to keep them further apart
  --features LIST      the features to turn on, separated by commas; the rest are off (default: all on). Also
                       "all" or "none". They are: backups (needs moves), moves, schedule, planner, workloads,
                       toolbox (needs workloads), network, sfnet, hostlogs, agent. Change them later in Admin → Features
  --display-name NAME  the name the web UI shows for your lab or company (white label; none by default)
  --logo FILE          an SVG or PNG logo for the web UI, at most 256 KiB
  --site-name NAME     the site's own name (default: the display name), set with the display name and logo
  --admin-user NAME    make the first admin with this name; the password is read from $STORAGEFORGE_ADMIN_PASSWORD
                       (12 characters or more), or asked for when the installer asks questions. Without one, the
                       last steps give an invite link (and its QR code) where the admin chooses it. With --edge,
                       SF Edge's first admin, in its own sign-in service
  --admin-email EMAIL  the first admin's email, for the sign-in service when this version has one
  --edge               install only SF Edge's controller (alias SFProxy), not the StorageForge stack; it runs the proxy
                       branch unless --branch or --ref says otherwise
  --domain NAME        with --edge: the name browsers reach it by (default this machine's full name, when it has a dot);
                       the sign-in cookie is for it, so it has to be a name, not an address
  --bind ADDR          with --edge: publish its page on this address (default 127.0.0.1, this machine only; use the LAN
                       address for a browser elsewhere, or its Tailscale 100.x address for your tailnet: SF Edge's own
                       stack has no Tailscale container). --port sets its port (default 8470). Its nodes never use it: they
                       reach it over the edge network, which its link joins by calling out to each exit. A public address
                       (anything but a private, loopback, CGNAT, link-local or ULA one, and 0.0.0.0 or ::) is refused
  --edge-public        with --edge --bind: allow a public address after all. The page is then on the internet, guarded only
                       by its sign-in: it is never there by default (docs/edge-standalone.md)
  --exit               install an SF Edge exit (docker/edge-exit/compose.yml), not the StorageForge stack; it runs the proxy
                       branch unless --branch or --ref says otherwise (docs/edge-exit.md). It publishes 80/tcp, 443/tcp, the
                       edge network's WireGuard port, the relay ports 41000-41015/udp and the remote devices' port, if given,
                       and 53 for --exit-nameserver
  --exit-token-file FILE
                       with --exit: the enrolment token the edge controller made for it (Tokens), in a file of yours or
                       root's with mode 0600. Needed the first time; it is copied to DIR/secrets/edge-exit.token (0600)
  --exit-wg-port N     with --exit: the edge network's WireGuard port (the controller's Network tab). Needed the first time
  --exit-devices-port N
                       with --exit: the remote devices' WireGuard port, when the exit has some (the Devices tab)
  --exit-nameserver    with --exit: the exit is a nameserver of a domain the exits host (docs/edge-dns.md): it publishes
                       53/udp and 53/tcp too. A re-run keeps it; --no-exit-nameserver takes it away
  --tailscale-authkey-file FILE
                       join your tailnet with the Tailscale auth key in FILE (yours or root's, mode 0600), or with the
                       key in $STORAGEFORGE_TS_AUTHKEY (which wins over an answers file's tailscale_authkey_file). It is
                       copied to DIR/secrets/ts-authkey (0600), never into .env
  --tailscale-hostname NAME
                       the name on the tailnet (default storageforge): https://NAME.<tailnet>.ts.net. It needs a key,
                       unless the installation joined before. People sign in there too, once it has joined
  --no-tailscale       do not join a tailnet, and do not ask. An installation that joined one stays on it
  --answers FILE       take the answers from FILE, KEY=VALUE lines (also $STORAGEFORGE_INSTALL_ANSWERS). In a terminal
                       it asks with them as the answers already chosen; with --non-interactive it installs straight
                       through. Options given as well win over the file. docs/install.md, "An answers file"
  --interactive        ask, with your options as the answers already chosen (needs a terminal)
  --non-interactive    ask nothing, even in a terminal
  --plain              ask in plain numbered questions, not whiptail or dialog (good with a screen reader)
  -h, --help           show this help

On a Proxmox VE host (run as root), it installs into a new LXC container by default: unprivileged, with nesting and keyctl
for Docker, started at boot, from the newest Debian template. These set it up (each also an answers-file key: lxc_id, ...):
  --no-lxc             install on the Proxmox VE host itself instead (lxc=no). An installation already on the host is
                       always updated there, never moved
  --lxc                install into a container even when the questions would have asked (lxc=yes)
  --lxc-id N           the container's ID (default: the next free one). A re-run finds the container it made before
                       (/etc/storageforge-lxc) and installs into it again: it never makes a second one
  --lxc-storage NAME   where its disk goes (default: local-lvm, else local-zfs, else the first storage for containers)
  --lxc-bridge NAME    the bridge its network is on (default vmbr0)
  --lxc-ip CIDR        its address, such as 192.168.1.50/24 (default: DHCP)
  --lxc-gw ADDR        its gateway, with --lxc-ip
  --lxc-cores N        CPU cores (default 2)
  --lxc-memory MB      memory in MB (default 4096; 2048 for SF Edge's parts)
  --lxc-disk GB        disk size in GB (default 16)
  --lxc-hostname NAME  its host name (default storageforge)
  --lxc-private        put it on a private bridge of its own behind this host (a new vmbrN with 10.89.0.1/24, and NAT out
                       of the interface of the default route) instead of on vmbr0
  --lxc-private-net CIDR
                       the private bridge's address on this host (default 10.89.0.1/24); the container takes the next one

With no options, in a terminal, it asks for each of these and shows the command that installs the same way, and can write
the answers to a file for --answers. Passwords and keys are never in either.
Run it again at any time to upgrade to the newest release, or the newest commit of the branch.
EOF
}

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# q VALUE: VALUE quoted for a shell command line, only when it needs it
q() {
    case $1 in
        '' | *[!A-Za-z0-9_./:,@%+=-]*) printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
        *) printf '%s' "$1" ;;
    esac
}

prune_build_cache() {
    [ "$prune_cache" = 1 ] || return 0
    say "Removing dangling build cache on this Docker host"
    $DOCKER builder prune -f || warn "Docker could not prune the build cache"
}

main() {
    prune_cache=${STORAGEFORGE_PRUNE_BUILD_CACHE:-1}
    case $prune_cache in 0|1) ;; *) die "STORAGEFORGE_PRUNE_BUILD_CACHE must be 0 or 1" ;; esac
    dir=''; branch=''; ref=''; postgres=0; localhost=0; port=''; start=1; auto=0; update_window=''
    features=''; display_name=''; logo=''; site_name=''; admin_user=''; admin_email=''; admin_pw=''; auth_domain=''; auth_domains=''
    edge=0; bind=''; domain=''; edge_public=0
    exit_node=0; exit_token=''; exit_tokenfile=''; exit_wg=''; exit_dev=''      # --exit: the token is read into exit_token, never argv
    exit_ns=''                                                                   # --exit-nameserver: '' not said, yes or no
    ts=''; ts_host=''; ts_key=''; ts_keyfile=''; ts_yes=0   # ts: '' not said, no, join (with a key) or kept (joined before)
    ts_from=''; ts_keyfile_from=''; ts_unowned=0              # answers or option: where ts=no and ts_keyfile came from
    interactive=''; plain=0; nopts=0; answers=${STORAGEFORGE_INSTALL_ANSWERS:-}; answers_out=''
    dir_given=0; lxc=''; lxc_mode=0; lxc_private=''; lxc_net=''      # lxc: '' not said, yes or no; lxc_private: '' not said, yes or no
    lxc_id=''; lxc_storage=''; lxc_bridge=''; lxc_ip=''; lxc_gw=''; lxc_cores=''; lxc_memory=''; lxc_disk=''; lxc_hostname=''
    # The answers file first, so that the options given as well win over it
    prev=''
    for a in "$@"; do
        [ "$prev" != --answers ] || answers=$a
        prev=$a
    done
    [ -z "$answers" ] || read_answers "$answers"
    while [ $# -gt 0 ]; do
        case $1 in
            --interactive) interactive=1; shift; continue ;;
            --non-interactive) interactive=0; shift; continue ;;
            --plain) plain=1; shift; continue ;;
            --answers) [ $# -ge 2 ] || die "--answers needs a value"; shift 2; continue ;;
        esac
        nopts=$((nopts + 1))
        case $1 in
            --dir) [ $# -ge 2 ] || die "--dir needs a value"; dir=$2; dir_given=1; shift 2 ;;
            --branch) [ $# -ge 2 ] || die "--branch needs a value"; branch=$2; shift 2 ;;
            --ref) [ $# -ge 2 ] || die "--ref needs a value"; ref=$2; shift 2 ;;
            --postgres) postgres=1; shift ;;
            --localhost) localhost=1; shift ;;
            --port) [ $# -ge 2 ] || die "--port needs a value"; port=$2; shift 2 ;;
            --auth-domain) [ $# -ge 2 ] || die "--auth-domain needs a value"; auth_domain=$(domain_check "$2") || exit 1; shift 2 ;;
            --auth-domains) [ $# -ge 2 ] || die "--auth-domains needs a value"; auth_domains=$(domains_check "$2") || exit 1; shift 2 ;;
            --no-start) start=0; shift ;;
            --auto-update) auto=1; shift ;;
            --update-window) [ $# -ge 2 ] || die "--update-window needs a value"; update_window=$2; shift 2 ;;
            --features) [ $# -ge 2 ] || die "--features needs a value"; features=$(features_check "$2") || exit 1; shift 2 ;;
            --display-name) [ $# -ge 2 ] || die "--display-name needs a value"; display_name=$2; shift 2 ;;
            --logo) [ $# -ge 2 ] || die "--logo needs a value"; logo=$2; shift 2 ;;
            --site-name) [ $# -ge 2 ] || die "--site-name needs a value"; site_name=$2; shift 2 ;;
            --admin-user) [ $# -ge 2 ] || die "--admin-user needs a value"; admin_user=$2; shift 2 ;;
            --admin-email) [ $# -ge 2 ] || die "--admin-email needs a value"; admin_email=$2; shift 2 ;;
            --edge) edge=1; shift ;;
            --bind) [ $# -ge 2 ] || die "--bind needs a value"; bind=$2; shift 2 ;;
            --domain) [ $# -ge 2 ] || die "--domain needs a value"; domain=$2; shift 2 ;;
            --edge-public) edge_public=1; shift ;;
            --exit) exit_node=1; shift ;;
            --exit-token-file) [ $# -ge 2 ] || die "--exit-token-file needs a value"; exit_tokenfile=$2; shift 2 ;;
            --exit-wg-port) [ $# -ge 2 ] || die "--exit-wg-port needs a value"; exit_wg=$2; shift 2 ;;
            --exit-devices-port) [ $# -ge 2 ] || die "--exit-devices-port needs a value"; exit_dev=$2; shift 2 ;;
            --exit-nameserver) exit_ns=yes; shift ;;
            --no-exit-nameserver) exit_ns=no; shift ;;
            --tailscale-authkey-file) [ $# -ge 2 ] || die "--tailscale-authkey-file needs a value"
                ts_keyfile=$2; ts_keyfile_from=option; ts_key=''; ts_unsay; shift 2 ;;
            --tailscale-hostname) [ $# -ge 2 ] || die "--tailscale-hostname needs a value"; ts_host=$2; ts_unsay; shift 2 ;;
            --no-tailscale) ts=no; ts_from=option; ts_key=''; ts_keyfile=''; ts_host=''; shift ;;
            --lxc) lxc=yes; shift ;;
            --no-lxc) lxc=no; shift ;;
            --lxc-private) lxc_private=yes; shift ;;
            --lxc-*)
                [ $# -ge 2 ] || die "$1 needs a value"
                lxc_option "${1#--}" "$2" || die "$1: $aerr"
                shift 2 ;;
            -h|--help) usage; exit 0 ;;
            *) usage >&2; die "unknown option: $1" ;;
        esac
    done
    [ -n "$branch" ] && [ -n "$ref" ] && die "give --branch or --ref, not both"
    if [ -n "$update_window" ]; then
        [ "$auto" -eq 1 ] || die "--update-window is for --auto-update"
        window_check "$update_window" || die "$aerr"
    fi
    lxc_validate
    case $branch in ''|main|mcp|proxy|mcp-proxy|sf-files) ;; *) die "unknown branch '$branch': main, mcp, proxy, mcp-proxy or sf-files" ;; esac
    case $port in ''|*[!0-9]*) [ -z "$port" ] || die "--port takes a number" ;; esac
    if [ -n "$port" ] && { [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; }; then die "--port takes a number from 1 to 65535"; fi
    if [ "$edge" -eq 1 ]; then
        [ "$postgres" -eq 0 ] || die "--postgres is for the StorageForge stack: SF Edge keeps its own SQLite database"
        [ "$localhost" -eq 0 ] || [ -z "$bind" ] || die "give --localhost or --bind, not both"
        [ -z "$features$display_name$logo$site_name" ] || \
            die "--features, --display-name, --logo and --site-name are for the StorageForge stack"
        [ -z "$ts_keyfile$ts_host" ] && [ "$ts_yes" -eq 0 ] || \
            die "SF Edge's own stack has no Tailscale container: publish its page on this machine's Tailscale address instead, with --bind 100.x.y.z"
        ts=no
        [ -z "$domain" ] || domain=$(domain_check "$domain") || exit 1
        if [ -n "$bind" ]; then
            bind_check "$bind" || exit 1
            if why=$(bind_public "$bind"); then
                [ "$edge_public" -eq 1 ] || die "--bind $bind is $why: SF Edge's page is never on the internet by default. Give a LAN address, or add --edge-public if you mean it"
                warn "--edge-public: SF Edge's page is published on $bind, $why, guarded only by its sign-in. Keep a firewall in front of it (docs/edge-standalone.md)"
            fi
        fi
        [ -n "$branch" ] || [ -n "$ref" ] || branch=proxy
    elif [ "$exit_node" -eq 0 ]; then
        [ -z "$bind" ] || die "--bind is for --edge; the StorageForge stack takes --localhost"
        [ -z "$domain" ] || die "--domain is for --edge"
        [ "$edge_public" -eq 0 ] || die "--edge-public is for --edge --bind"
    fi
    exit_validate
    [ -z "$logo" ] || logo_check "$logo" || exit 1
    [ -z "$admin_user" ] || name_check "$admin_user" || exit 1
    [ -z "$admin_email" ] || email_check "$admin_email" || exit 1
    case ${#display_name} in 6[5-9]|[7-9][0-9]|[1-9][0-9][0-9]*) die "--display-name is at most 64 characters" ;; esac
    [ -z "${STORAGEFORGE_ADMIN_PASSWORD:-}" ] || admin_pw=$STORAGEFORGE_ADMIN_PASSWORD
    # Tailscale: --tailscale-authkey-file, else the key in the environment, else the answers file's key file. Neither stays in the
    # environment: docker compose would hand STORAGEFORGE_TS_AUTHKEY to the container over the file, and no child needs the
    # admin's password from it
    [ -z "$ts_host" ] || ts_host_check "$ts_host" || exit 1
    if [ -n "$ts_keyfile" ] && { [ "$ts_keyfile_from" = option ] || [ -z "${STORAGEFORGE_TS_AUTHKEY:-}" ]; }; then
        [ "$ts" != no ] || die "give --no-tailscale or a Tailscale key, not both"
        secret_read "$ts_keyfile" 'the Tailscale key file' || die "$aerr"
        ts_key=$secret; secret=''
    elif [ -z "$ts_key" ] && [ -n "${STORAGEFORGE_TS_AUTHKEY:-}" ] && [ "$ts" != no ] && [ "$edge" -eq 0 ]; then
        ts_key=$STORAGEFORGE_TS_AUTHKEY
        ts_keyfile=''                                  # not the answers file's: the command to do it again names neither
    fi
    if [ -n "$ts_key" ]; then
        ts_key_check "$ts_key" || exit 1
        ts='join'
    fi
    [ "$ts" != no ] || [ -z "$ts_host" ] || die "give --no-tailscale or --tailscale-hostname, not both"
    unset STORAGEFORGE_TS_AUTHKEY STORAGEFORGE_ADMIN_PASSWORD

    [ "$(uname -s)" = Linux ] || die "StorageForge runs on Linux. This is $(uname -s)."
    if [ -z "$dir" ]; then
        if [ "$(id -u)" -eq 0 ]; then dir=/opt/storageforge; else dir=$HOME/storageforge; fi
    fi

    # ── ask, or not ──────────────────────────────────────────────────────────────────────────────────────────────────────
    # With no options, in a terminal: ask. Options mean a script, which runs as it always has.
    if [ -z "$interactive" ]; then
        interactive=0
        # an answers file is answers already chosen, like --interactive, when there is a terminal to confirm them on
        { [ "$nopts" -eq 0 ] || [ -n "$answers" ]; } && [ -t 1 ] && tty_ok && interactive=1
    fi
    if [ "$interactive" -eq 1 ]; then
        tty_ok || die "--interactive needs a terminal to ask in; give the options instead (install.sh --help)"
    fi

    # ── a Proxmox VE host: into a container of its own ───────────────────────────────────────────────────────────────────
    # Before anything about Docker, which the host itself does not need then
    lxc_decide
    if [ "$lxc_mode" -eq 1 ]; then
        DOCKER=docker; sudo_prefix=''
        [ "$interactive" -eq 0 ] || wizard
        lxc_main
        exit 0
    fi

    # ── what it needs ────────────────────────────────────────────────────────────────────────────────────────────────────
    command -v git >/dev/null 2>&1 || die "git is missing. Install it with your package manager (apt, dnf, zypper, pacman), then run this again."
    command -v docker >/dev/null 2>&1 || die "Docker is missing. Install Docker Engine and the Compose plugin (https://docs.docker.com/engine/install/), then run this again."
    DOCKER=docker
    if ! docker info >/dev/null 2>&1; then
        if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo docker info >/dev/null 2>&1; then
            DOCKER='sudo docker'
            warn "your account can't reach Docker, so Docker commands run through sudo. Add yourself to the docker group to avoid that."
        else
            die "Docker is installed but not reachable. Start it (systemctl start docker) and check your account may use it."
        fi
    fi
    $DOCKER compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing. Install the docker-compose-plugin package, then run this again."
    sudo_prefix=''; [ "$DOCKER" = docker ] || sudo_prefix='sudo '    # in the commands it prints

    if [ "$interactive" -eq 1 ]; then
        wizard
    else
        location_check "$dir"
        case $loc_state in
            foreign) die "$dir exists and is not a StorageForge checkout. Pick another folder with --dir." ;;
            unwritable) die "$loc_why" ;;
        esac
        [ -z "$loc_low" ] || warn "$loc_low"
        [ -n "$admin_user" ] && [ -z "$admin_pw" ] && warn "--admin-user without STORAGEFORGE_ADMIN_PASSWORD: the last steps give an invite link where the admin sets one (or, on a version without invites, say how to make the admin)"
        if [ "$ts_yes" -eq 1 ] && [ "$ts" != join ] && ! ts_joined "$dir/storageforge-indexer/.env"; then
            die "tailscale=yes needs the key: tailscale_authkey_file=FILE in the answers, --tailscale-authkey-file FILE or STORAGEFORGE_TS_AUTHKEY"
        fi
        # a name alone joins nothing: the container waits for a key
        if [ -n "$ts_host" ] && [ "$ts" != join ] && ! ts_joined "$dir/storageforge-indexer/.env"; then
            die "a tailnet name needs the key to join with: --tailscale-authkey-file FILE or STORAGEFORGE_TS_AUTHKEY (tailscale_authkey_file=FILE in the answers)"
        fi
        [ -z "$admin_pw" ] || password_check "$admin_pw" || exit 1
    fi

    # ── the code ─────────────────────────────────────────────────────────────────────────────────────────────────────────
    upgrading=0; [ ! -d "$dir/.git" ] || upgrading=1       # an installation already there
    if [ -d "$dir/.git" ]; then
        say "Updating $dir"
        git -C "$dir" fetch --tags --prune origin
    elif [ -e "$dir" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
        die "$dir exists and is not a StorageForge checkout. Pick another folder with --dir."
    else
        say "Cloning StorageForge into $dir"
        mkdir -p "$(dirname "$dir")"
        git clone --quiet "$REPO_URL" "$dir"
    fi
    if [ -n "$branch" ]; then
        target=$branch
        git -C "$dir" checkout --quiet "$branch" 2>/dev/null || git -C "$dir" checkout --quiet -b "$branch" "origin/$branch"
        git -C "$dir" merge --quiet --ff-only "origin/$branch" || die "the local $branch has changes of its own; update it by hand"
    else
        # main's releases only: vX.Y.Z or vX.Y.Z.N, not another branch's vX.Y.Z-mcp
        target=${ref:-$(git -C "$dir" tag -l 'v[0-9]*' --sort=-v:refname | grep -Ex 'v[0-9]+(\.[0-9]+){2,3}' | head -n 1)}
        [ -n "$target" ] || die "no release tag found; use --branch main"
        git -C "$dir" checkout --quiet "$target"
    fi
    say "Using $target ($(git -C "$dir" rev-parse --short HEAD))"
    # The branch whose releases this installation follows: the --branch, the branch of a --ref release tag, or main
    channel=main
    if [ -n "$branch" ]; then
        channel=$branch
    else
        case $target in v*-mcp-proxy) channel=mcp-proxy ;; v*-mcp) channel=mcp ;; v*-proxy) channel=proxy ;; v*-sf-files) channel=sf-files ;; esac
    fi

    if [ "$edge" -eq 1 ]; then
        install_edge
        exit 0
    fi
    if [ "$exit_node" -eq 1 ]; then
        install_exit
        exit 0
    fi

    # ── settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
    app=$dir/storageforge-indexer
    env=$app/.env
    [ -f "$env" ] || : > "$env"
    chmod 600 "$env"
    set_env() {    # set_env KEY VALUE: add or replace one line of .env
        if grep -q "^$1=" "$env"; then
            tmp=$(mktemp) && grep -v "^$1=" "$env" > "$tmp" && cat "$tmp" > "$env" && rm -f "$tmp"
        fi
        printf '%s=%s\n' "$1" "$2" >> "$env"
    }
    [ "$localhost" -eq 1 ] && set_env STORAGEFORGE_HTTPS_BIND 127.0.0.1
    [ -n "$port" ] && set_env STORAGEFORGE_HTTPS_PORT "$port"
    set_env STORAGEFORGE_UPDATE_CHANNEL "$channel"     # which releases the server tells you about
    if [ "$postgres" -eq 1 ]; then
        grep -q '^POSTGRES_PASSWORD=' "$env" || set_env POSTGRES_PASSWORD "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
        set_env COMPOSE_FILE docker-compose.yml:docker-compose.postgres.yml    # every later `docker compose` here takes both
    fi
    # the features that are on until an admin changes them in the web UI (features.py reads it while nothing is saved)
    [ -z "$features" ] || set_env STORAGEFORGE_FEATURES "$(features_csv "$features")"

    # ── the tailnet ──────────────────────────────────────────────────────────────────────────────────────────────────────
    # The stack's tailscale container joins with the key in the file STORAGEFORGE_TS_AUTHKEY_FILE names, and keeps the node in its
    # volume: an installation that joined before stays joined with no key, and is not asked again
    ts_ready=0; grep -q '^  tailscale:' "$app/docker-compose.yml" 2>/dev/null && ts_ready=1
    if [ "$ts" = join ]; then
        [ "$ts_ready" -eq 1 ] || \
            die "$target has no Tailscale container (docker-compose.yml, service tailscale): use a newer release or --no-tailscale. Nothing was started."
        ts_write_key
        set_env STORAGEFORGE_TS_AUTHKEY_FILE "$keyfile"
        set_env STORAGEFORGE_TS_HOSTNAME "${ts_host:-storageforge}"
    elif [ -n "$ts_host" ]; then
        set_env STORAGEFORGE_TS_HOSTNAME "$ts_host"
    fi
    # joined before: it stays joined, also with --no-tailscale (only a new key joins it anew)
    if [ "$ts" != join ] && ts_joined "$env"; then
        [ "$ts" != no ] || say "This installation joined a tailnet before and stays on it (to leave it: docs/install.md, Tailscale)"
        ts=kept
    fi

    # ── the sign-in name ─────────────────────────────────────────────────────────────────────────────────────────────────
    # A version that signs in at the sign-in service (Authelia) does not start without STORAGEFORGE_AUTH_DOMAIN: the name given, or
    # the one .env has, or this machine's full name when it has a dot. It goes into the certificate's names too.
    needs_auth=0
    auth_in "$app/docker-compose.yml" && needs_auth=1
    auth_given=$auth_domain
    [ -n "$auth_domain" ] || auth_domain=$(env_get STORAGEFORGE_AUTH_DOMAIN "$env")
    [ -n "$auth_domain" ] || auth_domain=$(default_domain)
    if [ "$needs_auth" -eq 1 ] && [ -z "$auth_domain" ]; then
        die "$target signs in at a sign-in service, which needs the name browsers open the web UI by, with a dot in it (such as sf.home.lan), and this machine's own name has none. Run this again with --auth-domain NAME. Nothing was started."
    fi
    # More names people sign in by (STORAGEFORGE_AUTH_DOMAINS): the ones given, else the ones .env has. The tailnet's name is not
    # among them: it is read from the tailscale container once it has joined, below, and kept in STORAGEFORGE_TS_DOMAIN. Checked with
    # the main name, wherever either comes from, before anything is written: a pair that clashes would stop the deploy half way
    many=0; names_in "$app/docker-compose.yml" && many=1
    extra_given=$auth_domains
    extra_before=$(env_get STORAGEFORGE_AUTH_DOMAINS "$env"),$(env_get STORAGEFORGE_TLS_NAMES "$env")   # what the certificate may name already
    extra_had=$(env_get STORAGEFORGE_AUTH_DOMAINS "$env")
    if [ "$auth_domains" = none ]; then
        auth_domains=''
    elif [ -n "$auth_domains" ]; then
        if [ "$needs_auth" -eq 0 ] || [ "$many" -eq 0 ]; then
            die "$target signs people in at one name only: --auth-domains needs a newer release or branch. Nothing was started."
        fi
        why=$(names_clash "$auth_domain" "$auth_domains")
        [ -z "$why" ] || die "--auth-domains: $why. Nothing was started."
        auth_domains=$(names_without "$(env_get STORAGEFORGE_TS_DOMAIN "$env" | tr '[:upper:]' '[:lower:]')" "$auth_domains")   # the tailnet's already
    elif [ "$needs_auth" -eq 1 ] && [ "$many" -eq 1 ]; then
        auth_domains=$(env_extra "$env")
        if [ -n "$auth_domains" ]; then
            got=$(domains_check "$auth_domains" 2>&1) || die "STORAGEFORGE_AUTH_DOMAINS in $env: ${got#error: }. Change it there, or run this again with --auth-domains. Nothing was started."
            auth_domains=$got
            why=$(names_clash "$auth_domain" "$auth_domains")
            [ -z "$why" ] || die "STORAGEFORGE_AUTH_DOMAINS in $env: $why. Change it there, or run this again with --auth-domains. Nothing was started."
        fi
    else
        auth_domains=''                                # a version that signs in at one name: the extra ones mean nothing to it
    fi

    if [ -n "$auth_domain" ] && { [ "$needs_auth" -eq 1 ] || [ -n "$auth_given" ]; }; then
        set_env STORAGEFORGE_AUTH_DOMAIN "$auth_domain"
        names=$(env_get STORAGEFORGE_TLS_NAMES "$env")
        case ",$(printf '%s' "$names" | tr ' ' ','),"  in
            *",$auth_domain,"*) ;;
            *) set_env STORAGEFORGE_TLS_NAMES "${names:+$names,}$auth_domain" ;;
        esac
        [ "$needs_auth" -eq 0 ] || say "People sign in at https://$auth_domain (STORAGEFORGE_AUTH_DOMAIN)"
    fi
    if [ "$extra_given" = none ]; then
        [ -z "$extra_had" ] || set_env STORAGEFORGE_AUTH_DOMAINS ''
    elif [ -n "$extra_given" ]; then
        set_env STORAGEFORGE_AUTH_DOMAINS "$auth_domains"
        [ -z "$auth_domains" ] || say "People also sign in at: $(printf '%s' "$auth_domains" | sed 's/,/, /g') (STORAGEFORGE_AUTH_DOMAINS)"
    elif [ "$many" -eq 1 ] && [ "$needs_auth" -eq 1 ] && [ "$auth_domains" != "$extra_had" ]; then
        set_env STORAGEFORGE_AUTH_DOMAINS "$auth_domains"              # as checked: lower case, each once, not the tailnet's
    fi

    auto_note=''
    [ "$auto" -eq 0 ] || auto_update

    if [ "$start" -eq 0 ]; then
        say "Ready in $app. Start it with: cd $app && ${sudo_prefix}docker compose up -d --build"
        [ "$auto" -eq 0 ] || say "Then turn on automatic updates with: ${SUDO:+$SUDO }systemctl enable --now storageforge-update.timer"
        exit 0
    fi

    # ── build and start ──────────────────────────────────────────────────────────────────────────────────────────────────
    say "Building and starting (the first build takes several minutes)"
    cd "$app"
    $DOCKER compose up -d --build

    say "Waiting for StorageForge to be healthy"
    i=0
    until $DOCKER compose exec -T storageforge storageforge-index healthcheck >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -le 60 ] || die "it did not become healthy within 5 minutes. See: cd $app && ${sudo_prefix}docker compose logs"
        sleep 5
    done

    ts_url=''
    { [ "$ts" = join ] || [ "$ts" = kept ]; } && [ "$ts_ready" -eq 1 ] && ts_wait
    # The name the tailnet gave this stack, as its own tailscale container reports it (never worked out from the name asked for:
    # the tailnet may have given another). Kept in .env, so the sign-in service and the proxy are set up for it at every start;
    # they are started again once, now, to take it. A name from before that is no longer this node's is replaced the same way.
    ts_signin=0
    if [ "$needs_auth" -eq 1 ] && [ "$many" -eq 1 ] && [ -n "$ts_url" ]; then
        ts_name=${ts_url#https://}
        case $ts_name in
            *.*.ts.net)
                if [ "$ts_name" = "$auth_domain" ]; then
                    warn "the tailnet name $ts_name is the sign-in name too (STORAGEFORGE_AUTH_DOMAIN), which is for the LAN port: it is not set up as the tailnet's. Give STORAGEFORGE_AUTH_DOMAIN the name browsers on your LAN open"
                    ts_name=''
                else
                    # a name among the extra ones is the tailnet's from now on, served by tailscale on 443, never on the published port:
                    # given in both, the deploy would stop on it
                    rest=$(names_without "$ts_name" "$auth_domains")
                    if [ "$rest" != "$auth_domains" ]; then
                        auth_domains=$rest
                        set_env STORAGEFORGE_AUTH_DOMAINS "$auth_domains"
                    fi
                fi
                if [ -n "$ts_name" ] && [ "$(env_get STORAGEFORGE_TS_DOMAIN "$env")" != "$ts_name" ]; then
                    set_env STORAGEFORGE_TS_DOMAIN "$ts_name"
                    say "Setting up the sign-in for $ts_name too (STORAGEFORGE_TS_DOMAIN), and starting again to take it"
                    $DOCKER compose up -d
                    i=0
                    until $DOCKER compose exec -T storageforge storageforge-index healthcheck >/dev/null 2>&1; do
                        i=$((i + 1))
                        [ "$i" -le 60 ] || die "it did not become healthy again within 5 minutes. See: cd $app && ${sudo_prefix}docker compose logs"
                        sleep 5
                    done
                fi
                [ -z "$ts_name" ] || ts_signin=1 ;;
            *) warn "the tailnet name $ts_name is not a ts.net name, so nobody signs in there: the sign-in is set up for names of a tailnet's own (MagicDNS)" ;;
        esac
    fi

    addr=$(hostname -I 2>/dev/null | awk '{print $1}')
    [ "$localhost" -eq 1 ] && addr=127.0.0.1
    https_port=$(env_get STORAGEFORGE_HTTPS_PORT "$env"); https_port=${https_port:-8443}
    url="https://${addr:-<this machine>}:$https_port"
    # An upgrade into the sign-in service: while it has no accounts, the web UI's are moved in (and a run that stopped half way
    # is caught up, whatever the version checked out before)
    moved_in=0
    if [ "$needs_auth" -eq 1 ] && [ "$upgrading" -eq 1 ] && [ "$(sfx authelia user list --json 2>/dev/null | tr -d ' \n')" = '[]' ]; then
        moved_in=1
    fi
    open_step="3. Open $url"
    wizard=0; ca_fp=''; invited=0
    if [ "$needs_auth" -eq 1 ]; then
        suffix=''; [ "$https_port" = 443 ] || suffix=":$https_port"
        url="https://$auth_domain$suffix"
        also=''; also_names=''
        for one in $(printf '%s' "$auth_domains" | tr ',' ' '); do
            also="$also
           or $(printf 'https://%s%s' "$one" "$suffix")"
            also_names="$also_names, $one"
        done
        [ "$ts_signin" -eq 0 ] || also="$also
           or $ts_url   (on your tailnet, with a certificate browsers trust)"
        [ -z "$also" ] || also="$also
   Each address has its own sign-in session, with the same accounts: signing in at one does not sign you in at another."
        open_step="3. Open $url$also
   Your DNS, or the hosts file of each computer you browse from, must point $auth_domain$also_names at this machine${addr:+ ($addr)}."
        # the web authority's state (tlssigner.py), on a version with the setup wizard: its fingerprint, and invites for the admin
        tls_state=$(sfx tls state 2>/dev/null || true)
        case $tls_state in '{'*) wizard=1 ;; esac
        ca_fp=$(printf '%s\n' "$tls_state" | sed -n 's/^ *"ca_fingerprint": *"\([0-9A-F:]*\)".*/\1/p' | head -n 1)
        # names the certificate lacks: on a move into the sign-in service every one (it was made before any), else the extra names
        # given now that .env did not have before (init-secrets names the ones it had when it made the certificate, and says at each
        # deploy which ones it lacks)
        cert_names=''
        if [ "$moved_in" -eq 1 ]; then
            cert_names=$auth_domain${auth_domains:+,$auth_domains}
        elif [ "$upgrading" -eq 1 ] && [ -n "$extra_given" ] && [ "$extra_given" != none ]; then
            for one in $(printf '%s' "$auth_domains" | tr ',' ' '); do
                case ",$(printf '%s' "$extra_before" | tr -d ' ' | tr '[:upper:]' '[:lower:]')," in
                    *",$one,"*) ;;
                    *) cert_names="${cert_names:+$cert_names,}$one" ;;
                esac
            done
        fi
        cert_note=''
        if [ -n "$cert_names" ]; then
            cert_names=$(printf '%s' "$cert_names" | sed 's/,/, /g')
            cert_note="
   The certificate was made before and does not name $cert_names, so browsers warn about the name. For one that
   does, ask for a web authority that covers it (Setup does the same); each device then installs the authority once
   (docs/operations.md, Certificates):

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index tls request new-authority
"
        fi
    fi

    # ── what was chosen that the running app has to be told ──────────────────────────────────────────────────────────────
    if [ "$needs_auth" -eq 0 ]; then
        admin_step="2. Make the first admin:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index user add admin"
    elif [ "$upgrading" -eq 1 ] && [ "$moved_in" -eq 0 ]; then
        admin_step="2. The accounts in the sign-in service are kept."
    elif [ "$wizard" -eq 1 ] && [ "$upgrading" -eq 0 ]; then
        invite_step admin
    else
        admin_step="2. Make the first admin, in the sign-in service:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia user add admin --role admin --email you@example.org"
    fi
    first_run
    [ "$moved_in" -eq 0 ] || move_accounts
    if [ "$needs_auth" -eq 1 ]; then
        # the second factor: on the invite page for an admin made by invite, else the code the portal asks for is on /account/code
        if [ "$invited" -eq 1 ]; then
            open_step="$open_step
   Once the invite is done, sign in there as ${admin_user:-admin}.
"
        elif [ "$wizard" -eq 1 ]; then
            open_step="$open_step
   Sign in, then register a second factor: an authenticator app or a security key. The portal asks for a one-time code
   to confirm it is you, shown at $url/account/code (open it in another tab).
   Or read it on this machine with:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia codes
"
        else
            open_step="$open_step
   Sign in, then register a second factor: an authenticator app or a security key. The portal asks for a one-time code
   to confirm it is you, which it writes on this machine. Read it with:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia codes
"
        fi
        open_step="$open_step$cert_note"
    fi
    tailnet_step=''
    if [ "$ts_signin" -eq 1 ]; then
        tailnet_step="

   On your tailnet people sign in at $ts_url, with a certificate browsers trust and nothing to compare.
   Over the tailnet, StorageForge reaches your hosts by their 100.x address."
    elif [ -n "$ts_url" ] && [ "$needs_auth" -eq 1 ]; then
        # a version whose sign-in is for one name, or a tailnet name that is not a ts.net one
        tailnet_step="

   It is on your tailnet as $ts_url, but nobody can sign in at that address yet: $target
   signs in at $auth_domain only, which a computer on the tailnet alone cannot reach. Sign in from your LAN
   at $url (docs/install.md, Tailscale). Over the tailnet, StorageForge reaches your hosts by their 100.x address."
    elif [ -n "$ts_url" ]; then
        tailnet_step="

   On your tailnet it is also at $ts_url (a certificate browsers trust)."
    elif [ "$ts_unowned" -eq 1 ]; then
        tailnet_step="

   It is not on your tailnet yet: the Tailscale container cannot read the key file while it is yours. Run:

     sudo chown root:root $keyfile
     cd $app && ${sudo_prefix}docker compose up -d"
    elif [ "$ts" = join ] || [ "$ts" = kept ]; then
        tailnet_step="

   It is not on your tailnet yet. The reason is in: cd $app && ${sudo_prefix}docker compose logs tailscale"
    fi

    if [ -n "$ca_fp" ]; then
        cert_step="   Browsers warn until they trust the certificate, which this server's own web authority signs. Install the authority
   on each device once, from the invite page, from Setup, or from (docs/operations.md, Certificates):

     $url/ca

   Before you trust it, check that its fingerprint is:

     SHA-256 $ca_fp$tailnet_step"
    else
        cert_step="   Browsers warn until they trust the certificate: a new install's is signed by a web authority of its own, which each
   device installs once (docs/operations.md, Certificates). Before you install or accept either, compare its fingerprint with:

     cd $app && ${sudo_prefix}docker compose logs init-secrets | grep -i fingerprint$tailnet_step"
    fi
    prune_build_cache
    cat <<EOF

StorageForge $target is running in $app. From here to the first working connection:

1. Copy the vault secret somewhere that is not this machine, such as a password manager.
   Without it the vault's SSH keys can't be read, and backups never hold it:

     cd $app && ${sudo_prefix}docker compose exec storageforge cat /run/sf-secrets/vault_secret

$admin_step

$open_step
$cert_step

4. Add your first host: put a key on it (Keys, Install on a host), then scan it (Scans). Add a host on your tailnet
   by its Tailscale (100.x) address: tailnet names are not looked up inside the stack. docs/install.md, section 3.
$(next_steps)
To upgrade later, run this installer again.$auto_note
StorageForge comes with no warranty (Apache License 2.0, sections 7 and 8). Keep it on your LAN, not on the internet.
EOF
}

# ── SF Edge's controller alone (--edge) ──────────────────────────────────────────────────────────────────────────────────
install_edge() {
    app=$dir/storageforge-indexer
    [ -f "$app/docker-compose.edge.yml" ] || die "$target has no SF Edge (docker-compose.edge.yml): use --branch proxy"
    env=$app/.env
    [ -f "$env" ] || : > "$env"
    chmod 600 "$env"
    set_env() {    # set_env KEY VALUE: add or replace one line of .env
        if grep -q "^$1=" "$env"; then
            tmp=$(mktemp) && grep -v "^$1=" "$env" > "$tmp" && cat "$tmp" > "$env" && rm -f "$tmp"
        fi
        printf '%s=%s\n' "$1" "$2" >> "$env"
    }
    [ "$localhost" -eq 1 ] && bind=127.0.0.1
    [ -n "$bind" ] && set_env STORAGEFORGE_EDGE_BIND "$bind"
    [ -n "$port" ] && set_env STORAGEFORGE_EDGE_PORT "$port"
    [ -n "$domain" ] && set_env STORAGEFORGE_EDGE_DOMAIN "$domain"
    bind=$(grep '^STORAGEFORGE_EDGE_BIND=' "$env" | tail -n 1 | cut -d= -f2)
    port=$(grep '^STORAGEFORGE_EDGE_PORT=' "$env" | tail -n 1 | cut -d= -f2)
    domain=$(grep '^STORAGEFORGE_EDGE_DOMAIN=' "$env" | tail -n 1 | cut -d= -f2)
    if [ -z "$domain" ]; then
        domain=$(hostname -f 2>/dev/null || true)
        case $domain in *.*) set_env STORAGEFORGE_EDGE_DOMAIN "$domain" ;;
            *) die "give --domain NAME: the name browsers reach SF Edge by (the sign-in cookie is for it)" ;; esac
    fi
    bind=${bind:-127.0.0.1}; port=${port:-8470}
    lan=$(hostname -I 2>/dev/null | awk '{print $1}')
    case $bind in
        127.0.0.1|::1) addr=127.0.0.1 ;;
        0.0.0.0|::) addr=${lan:-127.0.0.1} ;;
        *) addr=$bind ;;
    esac
    # other names the self-signed certificate is made for (the domain always is), read at the first start only
    if ! grep -q '^STORAGEFORGE_EDGE_TLS_NAMES=' "$env"; then
        names=$(hostname 2>/dev/null || true)
        for n in "$lan" "$addr"; do
            case " $names " in *" $n "*) ;; *) [ -z "$n" ] || names="$names $n" ;; esac
        done
        set_env STORAGEFORGE_EDGE_TLS_NAMES "$(echo "$names" | sed 's/^ *//')"
    fi
    url="https://$domain:$port/"

    compose="$DOCKER compose -f docker-compose.edge.yml"
    sudo_prefix=''; [ "$DOCKER" = docker ] || sudo_prefix='sudo '
    auto_note=''
    [ "${auto:-0}" -eq 0 ] || auto_update edge

    if [ "$start" -eq 0 ]; then
        say "Ready in $app. Start it with: cd $app && ${sudo_prefix}docker compose -f docker-compose.edge.yml up -d --build"
        [ -z "${admin_user:-}" ] || say "Then make its first admin: cd $app && ${sudo_prefix}docker compose -f docker-compose.edge.yml exec edge storageforge-edge authelia user add $admin_user --role admin"
        [ "${auto:-0}" -eq 0 ] || say "Then turn on automatic updates with: ${SUDO:+$SUDO }systemctl enable --now storageforge-edge-update.timer"
        return 0
    fi

    say "Building and starting SF Edge's controller (the first build takes a few minutes)"
    cd "$app"
    $compose up -d --build

    say "Waiting for it to be healthy"
    i=0
    until $compose exec -T edge storageforge-edge healthcheck >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -le 60 ] || die "it did not become healthy within 5 minutes. See: cd $app && ${sudo_prefix}docker compose -f docker-compose.edge.yml logs"
        sleep 5
    done

    fingerprint=$($compose exec -T edge storageforge-edge tls show | sed -n 's/^SHA-256 *//p' | tr -d '\r')
    exec_edge="cd $app && ${sudo_prefix}docker compose -f docker-compose.edge.yml exec edge storageforge-edge"
    second="   At the first sign-in, register a second factor (an authenticator app or a security key): every page asks for
   one. The one-time code the portal asks for at registration is written on this machine, not mailed:

     $exec_edge authelia codes"
    if [ -n "$($compose exec -T edge storageforge-edge authelia user list --json 2>/dev/null | tr -d '[:space:][]')" ]; then
        admin="2. There is a user already: sign in with that account."
        [ -z "${admin_user:-}" ] || warn "SF Edge has users already, so $admin_user was not made"
    elif [ -n "${admin_user:-}" ] && [ -n "${admin_pw:-}" ] && edge_admin; then
        admin="2. Sign in as $admin_user, with the password you chose.
$second"
    else
        admin="2. Make the first admin, a user of the sign-in service (Authelia), in the edge-admins group. It asks for the password:

     $exec_edge authelia user add ${admin_user:-NAME} --role admin${admin_email:+ --email $admin_email}

   Until that user exists the sign-in service restarts over and over; it comes up by itself after it.
$second"
    fi
    admin_pw=''
    reach=''
    [ "$addr" = 127.0.0.1 ] && reach="
   Its page is published on this machine only. For a browser elsewhere, run this installer again with
   --edge --bind <this machine's LAN or Tailscale address>."

    upgrade=${auto_note#?}         # the note starts with a new line
    [ -n "$upgrade" ] || upgrade="To upgrade later, run this installer again with --edge, or with --edge --auto-update to have it done each
hour. Update the controller first, then its exits and sites: they never take a release newer than the controller runs."
    prune_build_cache
    cat <<EOF

SF Edge's controller ($target) is running in $app, published on $addr:$port

1. Open $url$reach
   $domain has to lead to $addr: a DNS record, or a line in the hosts file of each machine that opens it.
   The certificate is self-signed. Before you accept it, compare its SHA-256 fingerprint with:

     $fingerprint

$admin

3. Once you have signed in, make a backup and keep it off this machine (docs/edge-standalone.md, "Backup").

4. Enrol an exit: a token for it with its public address (the Tokens tab), then its container on that machine
   (docs/edge-exit.md, "Install"). On the exit's public address open 80/tcp, 443/tcp and the edge network's WireGuard
   port (UDP, the Network tab), and the remote devices' port if you use them. Never 22, and never this page's port.

5. Enrol each site the same way (a token, then its container on the site), then publish a resource (Resources).

$upgrade

SF Edge is built, not lab-tested yet. StorageForge comes with no warranty (Apache License 2.0, sections 7 and 8).
EOF
}
# ── an SF Edge exit (--exit): docs/edge-exit.md, "Install" ───────────────────────────────────────────────────────────────
# What the edge-exit step does on a managed host (storageforge_index/steps_edgeexit.py), from this checkout: the token in a file only
# root reads and on no command line, CrowdSec's bouncer key made here once, then docker/edge-exit/compose.yml up, built from source.
EXIT_NEVER='22 8006 8470 8471'     # management ports: never published by an exit nor forwarded to one (storageforge_edge/composefiles.py NEVER)
EXIT_RELAY_FIRST=41000             # the relay ports docker/edge-exit/compose.yml publishes (STORAGEFORGE_EDGE_RELAY_PORTS there)
EXIT_RELAY_PORTS=16

# port_check N KEY: an exit's UDP port, 1024 to 65535, not a management port nor a relay port (why not in $aerr)
port_check() {
    aerr=''
    if ! num_in "$1" 1024 65535; then aerr="$2 is a port from 1024 to 65535, not $1"; return 1; fi
    case " $EXIT_NEVER " in *" $1 "*) aerr="$2: $1 is a management port, never published by an exit"; return 1 ;; esac
    if [ "$1" -ge "$EXIT_RELAY_FIRST" ] && [ "$1" -lt $((EXIT_RELAY_FIRST + EXIT_RELAY_PORTS)) ]; then
        aerr="$2: $1 is one of the relay ports ($EXIT_RELAY_FIRST-$((EXIT_RELAY_FIRST + EXIT_RELAY_PORTS - 1))), which the exit publishes for themselves"; return 1
    fi
}
# exit_token_check TOKEN: the shape of an SF Edge enrolment token (the token itself is never in the message)
exit_token_check() {
    case $1 in
        sfe1.?*|sfe2.?*) case $1 in *[!A-Za-z0-9._-]*) ;; *) [ ${#1} -gt 3000 ] || return 0 ;; esac ;;
    esac
    printf 'error: that is not an SF Edge enrolment token (sfe1.<secret>.<fingerprint>, or sfe2...), as the edge controller shows it once\n' >&2
    return 1
}

# exit_validate: --exit and its options, before anything is done; the token read into exit_token
exit_validate() {
    if [ "$exit_node" -eq 0 ]; then
        [ -z "$exit_tokenfile$exit_wg$exit_dev$exit_ns" ] || die "--exit-token-file, --exit-wg-port, --exit-devices-port and --exit-nameserver are for --exit"
        return 0
    fi
    [ "$edge" -eq 0 ] || die "give --edge or --exit, not both: each is installed on its own"
    [ "$postgres$localhost" = 00 ] || die "--postgres and --localhost are for the StorageForge stack, not an exit"
    [ -z "$port" ] || die "--port is for the StorageForge stack: an exit publishes 80 and 443"
    [ -z "$features$display_name$logo$site_name$admin_user$admin_email$auth_domain$auth_domains" ] || \
        die "--features, --display-name, --logo, --site-name, --admin-user, --admin-email and --auth-domain are for the StorageForge stack, not an exit"
    [ -z "$ts_keyfile$ts_host" ] && [ "$ts_yes" -eq 0 ] || die "an exit has no Tailscale container: it reaches its controller over the edge network"
    ts=no
    if [ -n "$exit_wg" ]; then port_check "$exit_wg" --exit-wg-port || die "$aerr"; fi
    if [ -n "$exit_dev" ]; then
        port_check "$exit_dev" --exit-devices-port || die "$aerr"
        [ "$exit_dev" != "$exit_wg" ] || die "--exit-devices-port is the remote devices' port, not the edge network's"
    fi
    if [ -n "$exit_tokenfile" ]; then
        secret_read "$exit_tokenfile" 'the exit token file' || die "$aerr"
        exit_token_check "$secret" || { secret=''; exit 1; }
        exit_token=$secret; secret=''
    fi
    [ -n "$branch" ] || [ -n "$ref" ] || branch=proxy
}

# kv_set FILE KEY VALUE: add or replace one line of an env file
kv_set() {
    if grep -q "^$2=" "$1" 2>/dev/null; then
        tmp=$(mktemp) && grep -v "^$2=" "$1" > "$tmp" && cat "$tmp" > "$1" && rm -f "$tmp"
    fi
    printf '%s=%s\n' "$2" "$3" >> "$1"
}

install_exit() {
    app=$dir/storageforge-indexer
    ed=$app/docker/edge-exit
    [ -f "$ed/compose.yml" ] || die "$target has no SF Edge exit (docker/edge-exit/compose.yml): use --branch proxy"
    envf=$ed/.env
    [ -f "$envf" ] || : > "$envf"
    chmod 600 "$envf"
    [ -n "$exit_wg" ] || exit_wg=$(env_get STORAGEFORGE_EDGE_WG_PORT "$envf")
    [ -n "$exit_wg" ] || die "--exit-wg-port N is needed: the edge network's WireGuard port (the edge controller's Network tab, or net show there)"
    [ -n "$exit_dev" ] || exit_dev=$(env_get STORAGEFORGE_EDGE_DEVICES_PORT "$envf")
    [ -n "$exit_ns" ] || exit_ns=$(env_get STORAGEFORGE_EDGE_NAMESERVER "$envf")
    tokf=$dir/secrets/edge-exit.token
    mkdir -p "$dir/secrets"; chmod 700 "$dir/secrets"
    if [ -n "$exit_token" ]; then
        rm -f "$tokf"
        ( umask 077 && printf '%s\n' "$exit_token" > "$tokf" )
        exit_token=''
    elif [ ! -s "$tokf" ]; then
        die "--exit-token-file FILE is needed the first time: the token the edge controller made for this exit (Tokens, or token new --kind exit)"
    fi
    kv_set "$envf" STORAGEFORGE_EDGE_WG_PORT "$exit_wg"
    kv_set "$envf" STORAGEFORGE_EDGE_TOKEN_FILE "$tokf"
    if [ -z "$(env_get STORAGEFORGE_EDGE_CROWDSEC_KEY "$envf")" ]; then       # made here once, and never leaves this machine
        kv_set "$envf" STORAGEFORGE_EDGE_CROWDSEC_KEY "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
    fi
    # the CrowdSec key as a file too: Docker Compose takes no secret but a file for a read-only service such as the exit (compose.yml
    # names it from the environment, which Compose 5 refuses there), and the crowdsec service still reads it from .env
    keyf=$dir/secrets/edge-exit.crowdsec-key
    ( umask 077 && env_get STORAGEFORGE_EDGE_CROWDSEC_KEY "$envf" > "$keyf" )
    printf '%s\n' '# the CrowdSec key as a file, written by install.sh: Compose takes no other kind of secret for a read-only service' \
        'secrets:' '  crowdsec-bouncer-key: !override' "    file: $keyf" > "$ed/compose.secrets.yml"
    set -- -f compose.yml -f compose.secrets.yml
    if [ -n "$exit_dev" ]; then
        kv_set "$envf" STORAGEFORGE_EDGE_DEVICES_PORT "$exit_dev"
        printf '%s\n' '# the remote devices'"'"' port, written by install.sh --exit-devices-port' 'services:' '  exit:' "    ports: [\"$exit_dev:$exit_dev/udp\"]" > "$ed/compose.devices.yml"
        set -- "$@" -f compose.devices.yml
    fi
    # a nameserver exit: NSD listens on 5300 in the container (storageforge_edge/exitdns.py), published as 53. Kept in .env, so a
    # re-run keeps it until --no-exit-nameserver
    [ -z "$exit_ns" ] || kv_set "$envf" STORAGEFORGE_EDGE_NAMESERVER "$exit_ns"
    if [ "$exit_ns" = yes ]; then
        printf '%s\n' '# the exit is a nameserver: written by install.sh --exit-nameserver' 'services:' '  exit:' \
            '    ports: ["53:5300/udp", "53:5300/tcp"]' > "$ed/compose.nameserver.yml"
        set -- "$@" -f compose.nameserver.yml
    else
        rm -f "$ed/compose.nameserver.yml"
    fi
    sudo_prefix=''; [ "$DOCKER" = docker ] || sudo_prefix='sudo '
    run="cd $ed && ${sudo_prefix}docker compose $* --env-file .env"
    auto_note=''
    [ "${auto:-0}" -eq 0 ] || auto_update exit
    if [ "$start" -eq 0 ]; then
        say "Ready in $ed. Start it with: $run up -d --build"
        [ "${auto:-0}" -eq 0 ] || say "Then turn on automatic updates with: ${SUDO:+$SUDO }systemctl enable --now storageforge-exit-update.timer"
        return 0
    fi
    say "Building and starting the exit (the first build takes a while: nginx, ModSecurity and the rest are built from source)"
    cd "$ed"
    $DOCKER compose "$@" --env-file .env up -d --build
    say "Checking that it stays running"
    i=0
    while [ "$i" -lt 6 ]; do
        sleep 5
        [ -n "$($DOCKER compose "$@" --env-file .env ps --status running -q exit 2>/dev/null)" ] || \
            die "the exit did not stay running: $run logs exit says why (a token used up or out of date, a controller it cannot reach yet, or no WireGuard in this kernel)"
        i=$((i + 1))
    done
    udp="$exit_wg/udp${exit_dev:+, $exit_dev/udp}, $EXIT_RELAY_FIRST-$((EXIT_RELAY_FIRST + EXIT_RELAY_PORTS - 1))/udp"
    tcp='80/tcp, 443/tcp'; [ "$exit_ns" != yes ] || tcp='80/tcp, 443/tcp, 53/tcp, 53/udp'
    upgrade=${auto_note#?}
    [ -n "$upgrade" ] || upgrade="To upgrade later, run this installer again with --exit, or with --exit --auto-update to have it done in its
quiet hours (03:00-05:00, or --update-window)."
    prune_build_cache
    cat <<EOF

The SF Edge exit ($target) runs in $ed: deny by default, behind its WAF. It publishes $tcp and $udp,
and nothing else. Its token is in $tokf, which only root reads, and on no command line.

1. On this machine's public address, open $tcp and $udp: forward them to this machine when it is
   behind a router. Never 22, and never the edge controller's ports (8470, 8471).
2. The edge controller calls the exit on $exit_wg/udp and enrols it over that tunnel: the Exits tab shows it once it has.
   Its status: $run exec exit storageforge-edge-exit status
3. Publish a resource on the controller (Resources) and give it this exit (docs/edge-exit.md).

$upgrade
SF Edge's exit is not lab-tested on the internet yet. StorageForge comes with no warranty (Apache License 2.0, sections 7 and 8).
EOF
}

# ── an exit in a container on a Proxmox VE host: the host's firewall ─────────────────────────────────────────────────────────
# exit_lxc_ports: the exit's ports for the host's side: given, else the ones a re-run recorded; needed before anything changes
exit_lxc_ports() {
    [ -n "$exit_wg" ] || exit_wg=$(rec_get exit_wg_port "$record")
    [ -n "$exit_dev" ] || exit_dev=$(rec_get exit_devices_port "$record")
    [ -n "$exit_ns" ] || exit_ns=$(rec_get exit_nameserver "$record")
    [ -n "$exit_wg" ] || die "--exit-wg-port N is needed: the edge network's WireGuard port (the edge controller's Network tab, or net show there)"
    if [ ! -r "$record" ] && [ -z "$exit_token" ]; then
        die "--exit-token-file FILE is needed the first time: the token the edge controller made for this exit (Tokens, or token new --kind exit)"
    fi
}
# exit_udp: the exit's WireGuard ports, the edge network's and the remote devices', in order, one a line
exit_udp() { printf '%s\n' "$exit_wg" ${exit_dev:+"$exit_dev"} | sort -n -u; }
# exit_said_ports: the exit's ports, for a person
exit_said_ports() {
    tcp='80/tcp, 443/tcp'; [ "$exit_ns" != yes ] || tcp='80/tcp, 443/tcp, 53/tcp, 53/udp'
    printf '%s and %s %s-%s/udp' "$tcp" "$(exit_udp | sed 's|$|/udp|' | paste -sd' ' -)" "$EXIT_RELAY_FIRST" "$((EXIT_RELAY_FIRST + EXIT_RELAY_PORTS - 1))"
}

# edgednat_ruleset IFACE EXIT PUBLIC: the table ip storageforge_edge_dnat, word for word as the edge-dnat step's generator writes it
# (storageforge_edge/composefiles.py dnat_ruleset, with the relay ports the exit publishes, and dns for --exit-nameserver), so that
# step can take it over later
edgednat_ruleset() {
    m="iifname \"$1\"${3:+ ip daddr $3}"
    dns=''; [ "$exit_ns" != yes ] || dns=' and DNS'
    printf '%s\n' "# the edge exit's forwards: written by StorageForge (edge-dnat step). 80, 443, the WireGuard port(s)$dns, nothing else." \
        'table ip storageforge_edge_dnat {' '	counter forwarded { comment "sent to the exit" }' '	chain prerouting {' \
        '		type nat hook prerouting priority dstnat; policy accept;'
    for p in 80 443; do printf '\t\t%s tcp dport %s counter name "forwarded" dnat to %s:%s\n' "$m" "$p" "$2" "$p"; done
    for p in $(exit_udp); do
        printf '\t\t%s udp dport %s counter name "forwarded" dnat to %s:%s comment "the edge network'"'"'s WireGuard"\n' "$m" "$p" "$2" "$p"
    done
    if [ -n "$dns" ]; then
        for p in udp tcp; do printf '\t\t%s %s dport 53 counter name "forwarded" dnat to %s:53 comment "the exit'"'"'s nameserver"\n' "$m" "$p" "$2"; done
    fi
    printf '\t\t%s udp dport %s-%s counter name "forwarded" dnat to %s comment "the edge network'"'"'s relay ports"\n' \
        "$m" "$EXIT_RELAY_FIRST" "$((EXIT_RELAY_FIRST + EXIT_RELAY_PORTS - 1))" "$2"
    printf '%s\n' '	}' '}'
}

# lxc_forward_rules: in the private bridge's forward chain, what is forwarded to the exit, and nothing else
lxc_forward_rules() {
    [ "$exit_node" -eq 1 ] || return 0
    exit_lxc_ports
    printf '\t\tiifname "%s" oifname "%s" ip daddr %s tcp dport { 80, 443 } ct status dnat counter accept\n' "$pub_if" "$priv_br" "$ct_ip"
    printf '\t\tiifname "%s" oifname "%s" ip daddr %s udp dport { %s, %s-%s } ct status dnat counter accept\n' "$pub_if" "$priv_br" "$ct_ip" \
        "$(exit_udp | paste -sd, - | sed 's/,/, /g')" "$EXIT_RELAY_FIRST" "$((EXIT_RELAY_FIRST + EXIT_RELAY_PORTS - 1))"
    [ "$exit_ns" = yes ] || return 0
    printf '\t\tiifname "%s" oifname "%s" ip daddr %s meta l4proto { tcp, udp } th dport 53 ct status dnat counter accept comment "the exit'"'"'s nameserver"\n' \
        "$pub_if" "$priv_br" "$ct_ip"
}

# lxc_firewall: an exit's ports from this host's public address to its container (on the private bridge, the table ip
# storageforge_edge_dnat), and the matching rules of the Proxmox VE firewall when it is on. Never 22, 8006, 8470 or 8471
lxc_firewall() {
    [ "$exit_node" -eq 1 ] || return 0
    exit_lxc_ports
    rec_set exit_wg_port "$exit_wg"
    rec_set exit_devices_port "$exit_dev"
    rec_set exit_nameserver "$exit_ns"
    if [ "$lxc_priv" -eq 1 ]; then
        dn=$PVE_ROOT/etc/storageforge/firewall
        mkdir -p "$dn"
        edgednat_ruleset "$pub_if" "$ct_ip" "$pub_addr" > "$dn/edgednat.nft.new"
        # the same last word as the step's and storageforge-fwrules': a management port is never forwarded
        if grep -Eq 'dport (22|8006|8470|8471)([^0-9]|$)|:(22|8006|8470|8471)([^0-9]|$)' "$dn/edgednat.nft.new"; then
            rm -f "$dn/edgednat.nft.new"; die "these forwards would name a management port (22, 8006, 8470 or 8471), which is never forwarded to an exit"
        fi
        nft_take ip storageforge_edge_dnat "$dn/edgednat.nft.new" "$dn/edgednat.nft" \
            "forwards $(exit_said_ports) from $pub_addr on $pub_if to the exit at $ct_ip, and nothing else (nft table ip storageforge_edge_dnat, /etc/storageforge/firewall/edgednat.nft, which the edge-dnat step can take over)"
    fi
    pve_fw_rules
}

# rec_set KEY VALUE: one value of the container's record
rec_set() {
    [ -f "$record" ] || return 0
    tmp=$(mktemp) && grep -v "^$1=" "$record" > "$tmp"; printf '%s=%s\n' "$1" "$2" >> "$tmp"; cat "$tmp" > "$record"; rm -f "$tmp"
}

# pve_fw_rules: when the Proxmox VE firewall is on (the datacenter's, or the container's), the exit's ports as IN rules of the
# container (/etc/pve/firewall/ID.fw), marked as the installer's. The firewall itself is never turned on or off
pve_fw_rules() {
    fw=$PVE_ROOT/etc/pve/firewall
    on=0
    for f in "$fw/cluster.fw" "$fw/$ct_id.fw"; do
        grep -Eq '^[[:space:]]*enable:[[:space:]]*1' "$f" 2>/dev/null && on=1
    done
    [ "$on" -eq 1 ] || return 0
    mark='# storageforge-lxc: the SF Edge exit'
    rules=$(printf 'IN ACCEPT -p tcp -dport 80 -log nolog %s\nIN ACCEPT -p tcp -dport 443 -log nolog %s\n' "$mark" "$mark"
            for p in $(exit_udp); do printf 'IN ACCEPT -p udp -dport %s -log nolog %s\n' "$p" "$mark"; done
            [ "$exit_ns" != yes ] || printf 'IN ACCEPT -p udp -dport 53 -log nolog %s\nIN ACCEPT -p tcp -dport 53 -log nolog %s\n' "$mark" "$mark"
            printf 'IN ACCEPT -p udp -dport %s:%s -log nolog %s\n' "$EXIT_RELAY_FIRST" "$((EXIT_RELAY_FIRST + EXIT_RELAY_PORTS - 1))" "$mark")
    old=$(grep -vF "$mark" "$fw/$ct_id.fw" 2>/dev/null || true)
    if printf '%s\n' "$old" | grep -q '^\[RULES\]'; then
        new=$(printf '%s\n' "$old" | R=$rules awk '{ print } /^\[RULES\]/ { print ENVIRON["R"] }')
    else
        new=$(printf '%s\n\n[RULES]\n%s\n' "$old" "$rules" | sed '/./,$!d')
    fi
    # /etc/pve is Proxmox's cluster file system: written in place, not renamed into
    if [ "$(cat "$fw/$ct_id.fw" 2>/dev/null)" != "$new" ]; then
        mkdir -p "$fw"
        printf '%s\n' "$new" > "$fw/$ct_id.fw"
        host_did "the Proxmox VE firewall is on: added IN rules for the exit's ports to the container's (/etc/pve/firewall/$ct_id.fw)"
    fi
}

# lxc_end_role: an exit's ports, forwarded by this host or to be forwarded by the router in front
lxc_end_role() {
    [ "$exit_node" -eq 1 ] || return 0
    if [ "$lxc_priv" -eq 1 ]; then
        printf '\nThis host forwards %s from %s (%s) to the exit at %s.\n22, 8006 and the edge controller'"'"'s ports stay this host'"'"'s, or nobody'"'"'s.\n' "$(exit_said_ports)" "$pub_addr" "$pub_if" "$ct_ip"
    else
        printf '\nThe exit has its own address, %s: forward %s to it on the router in front of it.\n' "$ct_ip" "$(exit_said_ports)"
    fi
}

# next_steps: what a branch adds to the last steps, after the first host: on the proxy branch, SF Edge (docs/edge.md)
next_steps() {
    cat <<EOF

5. SF Edge: add the exit host the same way, by its Tailscale (100.x) address when it is on your tailnet, and scan it.
   Then run the wizard: Infrastructure, Edge, Set up (docs/edge.md). It offers only hosts that can be an exit.

6. On the exit's public address open 80/tcp, 443/tcp and the edge network's WireGuard port (UDP; the wizard shows it),
   and the remote devices' port if you use them. Never 22: StorageForge reaches the exit over your tailnet or LAN
   (docs/edge-exit.md).
EOF
}

# edge_admin: SF Edge's first admin, in its sign-in service's group for admin, with the password on stdin (never on a command line)
edge_admin() {
    set -- "$admin_user" --role admin
    [ -z "${admin_email:-}" ] || set -- "$@" --email "$admin_email"
    say "Making SF Edge's first admin, $admin_user"
    if printf '%s\n' "$admin_pw" | $compose exec -T edge storageforge-edge authelia user add "$@" --password-stdin >/dev/null; then
        return 0
    fi
    warn "SF Edge's first admin $admin_user could not be made: the last steps say how to make it"
    return 1
}

# window_check HH:MM-HH:MM: an --update-window (why not in $aerr)
window_check() {
    aerr=''
    printf '%s' "$1" | grep -Eqx '([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]' && return 0
    aerr="--update-window is HH:MM-HH:MM, such as 03:00-05:00, not $1"
    return 1
}

# --auto-update: docker/update/storageforge-update as a systemd service and hourly timer, for this folder and channel. It installs
# only a newer release tag of the channel, signed by a key in docker/update/release_signers (docs/operations.md, "Updates").
# auto_update [ROLE]: stack (storageforge-update.*), edge (SF Edge's controller, storageforge-edge-update.*) or exit
# (storageforge-exit-update.*): each its own units, so one host can hold more than one. An exit's window is 03:00-05:00 by default.
auto_update() {
    role=${1:-stack}
    case $role in stack) uname=storageforge-update ;; *) uname=storageforge-$role-update ;; esac
    update_window=${update_window:-}
    [ "$role" != exit ] || [ -n "$update_window" ] || update_window=03:00-05:00
    units=${STORAGEFORGE_UNIT_DIR:-/etc/systemd/system}
    command -v systemctl >/dev/null 2>&1 || die "--auto-update needs systemd (systemctl is missing)"
    [ "$DOCKER" = docker ] || die "--auto-update runs Docker as the account that installed it, and yours reaches Docker only through sudo. Add it to the docker group, or run this as root."
    signers=$app/docker/update/release_signers
    [ -r "$signers" ] || die "$signers is missing: $target has no release signers, so no update could be checked. Use a newer release or branch."
    SUDO=''
    if [ ! -w "$units" ]; then
        if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO=sudo; else die "cannot write to $units: run this as root"; fi
    fi
    grep -q STORAGEFORGE_UPDATE_ROLE "$app/docker/update/storageforge-update" || [ "$role" = stack ] || \
        die "$target's updater cannot update SF Edge's parts: --auto-update with --edge or --exit needs a newer release or branch"
    label=$channel; [ "$role" = stack ] || label="$channel, SF Edge $role"
    say "Installing automatic updates of the $channel releases ($units/$uname.timer)"
    unit=$(mktemp)
    cat > "$unit" <<UNIT
# Installs the newest signed $channel release in $app (install.sh --auto-update). docs/operations.md "Updates".
[Unit]
Description=Install the newest release ($label)
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
User=$(id -un)
Environment=STORAGEFORGE_DIR=$app
Environment=STORAGEFORGE_UPDATE_CHANNEL=$channel
Environment=STORAGEFORGE_UPDATE_SIGNERS=$signers
Environment=STORAGEFORGE_PRUNE_BUILD_CACHE=$prune_cache
UNIT
    [ "$role" = stack ] || printf 'Environment=STORAGEFORGE_UPDATE_ROLE=%s\n' "$role" >> "$unit"
    [ -z "$update_window" ] || printf 'Environment=STORAGEFORGE_UPDATE_WINDOW=%s\n' "$update_window" >> "$unit"
    printf 'ExecStart=%s/docker/update/storageforge-update apply\n' "$app" >> "$unit"
    $SUDO install -m 644 "$unit" "$units/$uname.service"
    rm -f "$unit"
    timer=$app/docker/update/storageforge-update.timer
    # SF Edge's parts wait longer at random (an older release has only the stack's timer)
    [ "$role" = stack ] || [ ! -r "$app/docker/update/storageforge-edge-update.timer" ] || timer=$app/docker/update/storageforge-edge-update.timer
    $SUDO install -m 644 "$timer" "$units/$uname.timer"
    $SUDO systemctl daemon-reload
    when='each hour'
    [ -z "$update_window" ] || when="each hour between ${update_window%-*} and ${update_window#*-}"
    [ "$role" != exit ] || [ -z "$update_window" ] || when="$when, at this exit's own place in that window (give each exit its own --update-window to keep them further apart)"
    case $role in
        edge) what="SF Edge's controller takes each newer signed $channel release; its exits and sites follow it, never ahead" ;;
        exit) what="this exit takes each newer signed $channel release its edge controller runs already, and goes back if it is not healthy" ;;
        *) what="a newer signed $channel release is installed" ;;
    esac
    if [ "$start" -eq 1 ]; then
        $SUDO systemctl enable --now "$uname.timer"
        auto_note="
Automatic updates are on: $when, $what. Turn them off with:
  ${SUDO:+$SUDO }systemctl disable --now $uname.timer"
    fi
}

# ── a Proxmox VE host: StorageForge in an LXC container (docs/install.md, "On a Proxmox VE host") ──────────────────────────
# The container is unprivileged, with nesting and keyctl so Docker runs in it, from the newest Debian template. This script is pushed
# into it with every secret as a file of mode 0600 (never on a command line), and run there with the same answers, --no-lxc and
# --non-interactive. A re-run finds the container in /etc/storageforge-lxc and installs into it again. What it changes on the host
# itself is said as it goes, and listed in /etc/storageforge-lxc/host-changes.

LXC_INBOX=/root/.storageforge-install     # in the container: what is pushed in. The secrets are removed after the run
LXC_NET_DEFAULT=10.89.0.1/24

# What a branch with more to install changes, and nothing else. On this branch: SF Edge's controller (--edge, the role edge) and an exit (--exit, the role exit) each have a container of their own
lxc_role() { if [ "$exit_node" -eq 1 ]; then echo exit; elif [ "$edge" -eq 1 ]; then echo edge; else echo storageforge; fi; }
lxc_role_defaults() {
    case $(lxc_role) in
        exit) lxc_def_host=sf-exit; lxc_def_memory=2048; exit_lxc_ports ;;
        edge) lxc_def_host=sf-edge; lxc_def_memory=2048 ;;
        *) lxc_def_host=storageforge; lxc_def_memory=4096 ;;
    esac
}
lxc_role_private() { [ "$exit_node" -eq 1 ]; }
# lxc_firewall, lxc_forward_rules and lxc_end_role: with the exit's, after install_exit
lxc_role_words() {
    if [ "$exit_node" -eq 1 ]; then
        echo --exit
        [ -z "$exit_wg" ] || echo "--exit-wg-port $exit_wg"
        [ -z "$exit_dev" ] || echo "--exit-devices-port $exit_dev"
        case $exit_ns in yes) echo --exit-nameserver ;; no) echo --no-exit-nameserver ;; esac
    elif [ "$edge" -eq 1 ]; then
        echo --edge
        [ -z "$domain" ] || echo "--domain $domain"
        # its page on the container's own address, unless said otherwise: 127.0.0.1 there would reach nobody
        if [ -n "$bind" ]; then echo "--bind $bind"; elif [ "$localhost" -eq 0 ]; then echo "--bind $ct_ip"; fi
        [ "$edge_public" -eq 0 ] || echo --edge-public
    fi
}
lxc_role_secrets() {
    [ "$exit_node" -eq 1 ] && [ -n "$exit_token" ] || return 0
    printf '%s\n' "$exit_token" | lxc_push_secret exit-token
    pushed="$pushed $LXC_INBOX/exit-token"
    echo "exit_token_file=$LXC_INBOX/exit-token" >> "$1"
}
lxc_loader_lines() {
    echo 'load ip storageforge_lxc /etc/storageforge-lxc/lxc.nft'
    echo 'load ip storageforge_edge_dnat /etc/storageforge/firewall/edgednat.nft'
}
lxc_self_url() {
    if [ "$exit_node" -eq 1 ] || [ "$edge" -eq 1 ]; then echo "${INSTALL_URL%/main/install.sh}/proxy/install.sh"; else echo "$INSTALL_URL"; fi
}

# lxc_option NAME VALUE: one --lxc-NAME option, checked (why not in $aerr)
lxc_option() {
    aerr=''
    case $1 in
        lxc-id) case $2 in ''|0*|*[!0-9]*) aerr="the container ID is a number from 100 to 999999999, not $2"; return 1 ;; esac
            if [ ${#2} -gt 9 ] || [ "$2" -lt 100 ]; then aerr="the container ID is a number from 100 to 999999999, not $2"; return 1; fi
            lxc_id=$2 ;;
        lxc-storage) printf '%s\n' "$2" | grep -Eqx '[A-Za-z][A-Za-z0-9_.-]{0,63}' || { aerr="a storage is named such as local-lvm, not $2"; return 1; }
            lxc_storage=$2 ;;
        lxc-bridge) printf '%s\n' "$2" | grep -Eqx '[A-Za-z][A-Za-z0-9_.-]{0,14}' || { aerr="a bridge is named such as vmbr0, not $2"; return 1; }
            lxc_bridge=$2 ;;
        lxc-ip) case $2 in dhcp) lxc_ip=dhcp; return 0 ;; esac
            cidr_ok "$2" 8 32 || { aerr="the container's address is an IPv4 address with its prefix, such as 192.168.1.50/24, or dhcp: not $2"; return 1; }
            lxc_ip=$2 ;;
        lxc-gw) v4_int "$2" >/dev/null || { aerr="the gateway is an IPv4 address, not $2"; return 1; }
            lxc_gw=$2 ;;
        lxc-cores) num_in "$2" 1 128 || { aerr="the cores are 1 to 128, not $2"; return 1; }; lxc_cores=$2 ;;
        lxc-memory) num_in "$2" 512 1048576 || { aerr="the memory is 512 to 1048576 MB, not $2"; return 1; }; lxc_memory=$2 ;;
        lxc-disk) num_in "$2" 4 65536 || { aerr="the disk is 4 to 65536 GB, not $2"; return 1; }; lxc_disk=$2 ;;
        lxc-hostname)
            printf '%s\n' "$2" | grep -Eqx '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?' || { aerr="a host name is lower-case letters, digits and hyphens, at most 63, not $2"; return 1; }
            lxc_hostname=$2 ;;
        lxc-private-net)
            { cidr_ok "$2" 16 30 && v4_private "${2%/*}"; } || { aerr="the private bridge's address is a private IPv4 address of this host with its prefix (16 to 30), such as 10.89.0.1/24, not $2"; return 1; }
            v4_split "$2"
            { [ "$c_host" != "$c_net" ] && [ "$c_host" != "$c_last" ]; } || { aerr="$2 is its network's own or broadcast address: give the address of this host on it, such as 10.89.0.1/24"; return 1; }
            lxc_net=$2 ;;
        *) aerr="unknown option --$1"; return 1 ;;
    esac
}

# lxc_validate: the --lxc options together, before anything is done
lxc_validate() {
    lxc_set=$lxc_id$lxc_storage$lxc_bridge$lxc_ip$lxc_gw$lxc_cores$lxc_memory$lxc_disk$lxc_hostname$lxc_net
    [ "$lxc_private" != yes ] || lxc_set="${lxc_set}private"
    if [ "$lxc" = no ] && [ -n "$lxc_set" ]; then die "give --no-lxc or the --lxc-* options, not both"; fi
    [ -z "$lxc_gw" ] || case $lxc_ip in ''|dhcp) die "--lxc-gw goes with --lxc-ip ADDRESS/PREFIX" ;; esac
    [ -z "$lxc_net" ] || [ "$lxc_private" != no ] || die "--lxc-private-net is for --lxc-private"
    [ -z "$lxc_net" ] || lxc_private=yes
    if [ "$lxc_private" = yes ]; then
        [ -z "$lxc_bridge" ] || die "give --lxc-private or --lxc-bridge, not both: the private bridge is made for it"
        [ -z "$lxc_gw" ] || die "give --lxc-private or --lxc-gw, not both: on the private bridge the gateway is this host"
        [ "$lxc_ip" != dhcp ] || die "on the private bridge the container's address is fixed: give --lxc-ip ADDRESS/PREFIX in it, or nothing"
        v4_split "${lxc_net:-$LXC_NET_DEFAULT}"
        if [ -n "$lxc_ip" ]; then
            n=$c_net; m=$c_mask; h=$c_host
            v4_split "$lxc_ip"
            { [ "$c_net" = "$n" ] && [ "$c_mask" = "$m" ]; } || die "--lxc-ip $lxc_ip is not on the private bridge's network ${lxc_net:-$LXC_NET_DEFAULT}"
            { [ "$c_host" != "$h" ] && [ "$c_host" != "$c_net" ] && [ "$c_host" != "$c_last" ]; } || \
                die "--lxc-ip $lxc_ip is the bridge's own address, or its network's or broadcast address"
        fi
    fi
    return 0
}

# num_in N LOW HIGH: N is a whole number from LOW to HIGH
num_in() {
    case $1 in ''|*[!0-9]*) return 1 ;; esac
    [ ${#1} -le 9 ] && [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]
}
# v4_int ADDR: a dotted IPv4 address as a number, on stdout; false for anything else
v4_int() {
    case $1 in *[!0-9.]*|*..*|.*|*.|'') return 1 ;; esac
    old_ifs=$IFS; IFS=.
    # shellcheck disable=SC2086  # split on the dots; nothing else is in it
    set -- $1
    IFS=$old_ifs
    [ $# -eq 4 ] || return 1
    for o in "$@"; do
        case $o in [0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) ;; *) return 1 ;; esac
    done
    echo $(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 ))
}
int_v4() { echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"; }
# cidr_ok A.B.C.D/N LOW HIGH: an IPv4 address with a prefix from LOW to HIGH
cidr_ok() {
    case $1 in */*) ;; *) return 1 ;; esac
    v4_int "${1%/*}" >/dev/null && num_in "${1#*/}" "$2" "$3"
}
# v4_split A.B.C.D/N: c_host, c_net, c_last (its broadcast address) and c_mask as numbers, and c_bits, the prefix
v4_split() {
    c_bits=${1#*/}; c_host=$(v4_int "${1%/*}")
    c_mask=$(( (0xffffffff << (32 - c_bits)) & 0xffffffff ))
    c_net=$(( c_host & c_mask )); c_last=$(( c_net | (~c_mask & 0xffffffff) ))
}
# v4_private ADDR: true for an address of a private network (RFC 1918), loopback, link-local or CGNAT (100.64.0.0/10)
v4_private() {
    a=$(v4_int "$1") || return 1
    for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16 100.64.0.0/10; do
        v4_split "$r"
        [ $(( a & c_mask )) -ne "$c_net" ] || return 0
    done
    return 1
}

# pve_host: true on a Proxmox VE host, as root, and not inside a container itself: /etc/pve mounted, pveversion and pct there
pve_host() {
    [ "$(id -u)" -eq 0 ] || [ -n "$PVE_ROOT" ] || return 1
    [ -d "$PVE_ROOT/etc/pve" ] || return 1
    { command -v pveversion && command -v pct; } >/dev/null 2>&1 || return 1
    mountpoint -q "$PVE_ROOT/etc/pve" 2>/dev/null || return 1
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        if systemd-detect-virt --container --quiet >/dev/null 2>&1; then return 1; fi
    else
        [ ! -e /run/.containerenv ] && [ ! -e /.dockerenv ]
    fi
}

lxc_record_file() { echo "$PVE_ROOT/etc/storageforge-lxc/$(lxc_role).conf"; }
# rec_get KEY FILE: one value of a record
rec_get() { [ -r "$2" ] || return 0; grep "^$1=" "$2" 2>/dev/null | tail -n 1 | cut -d= -f2- || true; }

# lxc_decide: whether to install into a container (lxc_mode=1): on a Proxmox VE host, unless --no-lxc, or the answer to the question,
# or an installation already on the host says otherwise
lxc_decide() {
    lxc_mode=0
    [ "$lxc" != no ] || return 0
    if ! pve_host; then
        [ "$lxc" != yes ] && [ -z "$lxc_set" ] && return 0
        die "--lxc and the --lxc-* options are for a Proxmox VE host, run as root: this is not one, or not as root"
    fi
    record=$(lxc_record_file)
    if [ -d "$dir/.git" ] && [ ! -r "$record" ]; then
        if [ "$lxc" = yes ] || [ -n "$lxc_set" ]; then
            die "StorageForge is installed on this host already, in $dir: it stays there and is updated there, never moved into a container. Run this again with --no-lxc"
        fi
        say "StorageForge is installed on this host already, in $dir: updating it there, not in a container"
        return 0
    fi
    if [ ! -r "$record" ] && [ "$interactive" -eq 1 ] && [ "$lxc" != yes ] && [ -z "$lxc_set" ]; then
        ui_pick
        ask_menu 'Proxmox VE' 'This is a Proxmox VE host. Install into a new LXC container (recommended: the host keeps nothing but the container), or on the host itself, with Docker on it?' lxc \
            lxc 'Into a new LXC container (unprivileged, Debian, Docker inside)' \
            host 'On this host itself'
        if [ "$ans" = host ]; then lxc=no; return 0; fi
        lxc=yes
    fi
    lxc_mode=1
}

# host_did TEXT: one change made on the host, said now, listed at the end and kept in /etc/storageforge-lxc/host-changes
host_did() {
    say "On this host: $1"
    host_changes="$host_changes
  - $1"
    mkdir -p "$PVE_ROOT/etc/storageforge-lxc"
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >> "$PVE_ROOT/etc/storageforge-lxc/host-changes"
}
# put_file PATH MODE: stdin into PATH when it differs from what is there; true when it was written
put_file() {
    new=$(mktemp)
    cat > "$new"
    if [ -f "$1" ] && cmp -s "$new" "$1"; then rm -f "$new"; return 1; fi
    mkdir -p "$(dirname "$1")"
    cat "$new" > "$1"; rm -f "$new"
    chmod "$2" "$1"
}

# lxc_self: this installer as a file to push, in $self (fetched again when it was piped to sh, which leaves no file)
lxc_self() {
    self=''
    if [ -f "$SELF" ] && grep -q '^lxc_main()' "$SELF" 2>/dev/null; then self=$SELF; return 0; fi
    url=$(lxc_self_url)
    self=$(mktemp)
    say "Fetching this installer again from $url, to run it inside the container"
    curl -fsSL "$url" -o "$self" || die "could not download $url: download install.sh, then run it with sh install.sh"
    grep -q -- '--no-lxc' "$self" || die "$url cannot install into a container: download this installer, then run it with sh install.sh"
}

lxc_main() {
    role=$(lxc_role); record=$(lxc_record_file); host_changes=''; priv_br=''
    [ -z "$admin_pw" ] || password_check "$admin_pw" || exit 1
    say "This is a Proxmox VE host ($(pveversion 2>/dev/null | head -n 1)): installing into an LXC container, not onto the host"
    lxc_self
    lxc_role_defaults
    lxc_plan
    lxc_modules
    [ "$lxc_priv" -eq 0 ] || lxc_private_bridge
    [ "$lxc_priv" -eq 0 ] || lxc_nat            # before the container starts: it needs its way out for its packages
    lxc_container
    lxc_address
    lxc_firewall
    lxc_bootstrap
    lxc_run_inside
    lxc_end
}

# lxc_plan: the public interface and address (the default route's), whether the container goes on a private bridge, and its
# address when that is known before it starts: from the record of a re-run, else the options, else the defaults
lxc_plan() {
    pub_if=$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
    pub_addr=''
    [ -z "$pub_if" ] || pub_addr=$(ip -4 -o addr show dev "$pub_if" 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4; exit }')
    ct_id=$(rec_get id "$record")
    if [ -n "$ct_id" ] && ! pct status "$ct_id" >/dev/null 2>&1; then
        warn "the container $ct_id this installer made before is gone: making a new one"
        rm -f "$record"; ct_id=''
    fi
    if [ -n "$ct_id" ]; then
        [ -z "$lxc_id" ] || [ "$lxc_id" = "$ct_id" ] || die "this host has its container for $role already, $ct_id ($record): give --lxc-id $ct_id, or nothing"
        [ -z "$lxc_set" ] || warn "the container $ct_id is there already: the --lxc options do not change it (pct set does)"
        lxc_priv=0; [ "$(rec_get private "$record")" != yes ] || lxc_priv=1
        ct_ip=$(rec_get ip "$record"); priv_br=$(rec_get bridge "$record"); lxc_net=$(rec_get private_net "$record")
        return 0
    fi
    lxc_priv=0
    if [ "$lxc_private" = yes ]; then
        lxc_priv=1
    elif [ "$lxc_private" != no ] && [ -z "$lxc_ip$lxc_bridge" ] && lxc_role_private && [ -n "$pub_addr" ] && ! v4_private "$pub_addr"; then
        lxc_priv=1
        say "This host's address $pub_addr (on $pub_if) is public: the container goes on a private bridge behind it (as --lxc-private; --lxc-ip or --lxc-bridge puts it beside the host instead)"
    fi
    ct_ip=''
    if [ "$lxc_priv" -eq 1 ]; then
        [ -n "$pub_if" ] || die "this host has no default route: there is no interface for the private bridge's way out"
        lxc_net=${lxc_net:-$LXC_NET_DEFAULT}
        v4_split "$lxc_net"
        if [ -n "$lxc_ip" ]; then ct_ip=${lxc_ip%/*}; else ct_ip=$(int_v4 $((c_host + 1))); fi
        [ "$(v4_int "$ct_ip")" -lt "$c_last" ] || die "the private network $lxc_net has no address left after this host's: give --lxc-ip"
    elif [ -n "$lxc_ip" ] && [ "$lxc_ip" != dhcp ]; then
        ct_ip=${lxc_ip%/*}
    fi
}

# lxc_modules: the kernel modules Docker, WireGuard and nftables need in the container, which cannot load one itself
lxc_modules() {
    mods='wireguard nf_tables nft_chain_nat nft_compat xt_conntrack xt_MASQUERADE xt_addrtype overlay'
    [ "$ts" != join ] || mods="$mods tun"
    for m in $mods; do
        modprobe "$m" 2>/dev/null || warn "the kernel module $m could not be loaded: what needs it in the container will not work"
    done
    # shellcheck disable=SC2086  # one module a line
    if { echo '# kernel modules for the StorageForge container (install.sh): a container cannot load them itself'; printf '%s\n' $mods; } \
            | put_file "$PVE_ROOT/etc/modules-load.d/storageforge.conf" 644; then
        host_did "loads the kernel modules $mods, now and at boot (/etc/modules-load.d/storageforge.conf)"
    fi
}

# lxc_private_bridge: a bridge of its own (vmbrN, the first free N from 1) with this host's private address on it and no port, in
# /etc/network/interfaces.d/storageforge, applied with ifreload. vmbr0 and the host's own addresses are never changed
lxc_private_bridge() {
    ifs=$PVE_ROOT/etc/network/interfaces
    mine=$PVE_ROOT/etc/network/interfaces.d/storageforge
    [ -n "$priv_br" ] || priv_br=$(awk '/^iface / { print $2; exit }' "$mine" 2>/dev/null || true)
    v4_split "$lxc_net"
    priv_cidr=$(int_v4 "$c_net")/$c_bits
    if [ -z "$priv_br" ]; then
        n=1
        while ip -o link show dev "vmbr$n" >/dev/null 2>&1 || cat "$ifs" "$PVE_ROOT"/etc/network/interfaces.d/* 2>/dev/null | grep -Eq "^iface vmbr$n( |\$)"; do
            n=$((n + 1))
        done
        priv_br=vmbr$n
    fi
    # the network is no one else's on this host
    used=$(ip -4 route show "$priv_cidr" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }' | grep -vx "$priv_br" || true)
    [ -z "$used" ] || die "$priv_cidr is in use on this host already (on $used): give another with --lxc-private-net"
    if ! grep -Eqs '^[[:space:]]*source(-directory)?[[:space:]]+/etc/network/interfaces\.d' "$ifs"; then
        printf '\nsource /etc/network/interfaces.d/*\n' >> "$ifs"
        host_did "added 'source /etc/network/interfaces.d/*' to /etc/network/interfaces, which had no such line"
    fi
    if printf '%s\n' "# a private bridge for the StorageForge container, behind this host (install.sh --lxc-private): NAT out of $pub_if" \
            "auto $priv_br" "iface $priv_br inet static" "	address $lxc_net" '	bridge-ports none' '	bridge-stp off' '	bridge-fd 0' \
            | put_file "$mine" 644; then
        host_did "made the bridge $priv_br with $lxc_net and no port (/etc/network/interfaces.d/storageforge), applied with ifreload -a"
        ifreload -a || die "ifreload -a failed: see /etc/network/interfaces.d/storageforge"
    fi
}

# lxc_nat: the private bridge's way out (masquerade out of the public interface), the forwards into it, and IPv4 forwarding, in the
# table ip storageforge_lxc: checked with nft -c before it is loaded, and loaded again at each boot
lxc_nat() {
    v4_split "$lxc_net"
    priv_cidr=$(int_v4 "$c_net")/$c_bits
    mkdir -p "$PVE_ROOT/etc/storageforge-lxc"
    {
        echo "# the StorageForge container's private bridge ($priv_br, $priv_cidr), written by install.sh: its way out, and what may come in"
        printf '%s\n' 'table ip storageforge_lxc {' '	chain postrouting {' '		type nat hook postrouting priority srcnat; policy accept;' \
            "		ip saddr $priv_cidr oifname \"$pub_if\" counter masquerade" '	}' \
            '	chain forward {' '		type filter hook forward priority filter; policy accept;' \
            "		iifname \"$priv_br\" oifname \"$pub_if\" ip saddr $priv_cidr counter accept" \
            "		iifname \"$pub_if\" oifname \"$priv_br\" ct state established,related counter accept"
        lxc_forward_rules
        printf '%s\n' "		iifname \"$pub_if\" oifname \"$priv_br\" counter drop comment \"nothing else from outside reaches the private bridge\"" '	}' '}'
    } > "$PVE_ROOT/etc/storageforge-lxc/lxc.nft.new"
    nft_take ip storageforge_lxc "$PVE_ROOT/etc/storageforge-lxc/lxc.nft.new" "$PVE_ROOT/etc/storageforge-lxc/lxc.nft" \
        "NAT for $priv_cidr out of $pub_if; from $pub_if into $priv_br only replies and what is forwarded on purpose (nft table ip storageforge_lxc, /etc/storageforge-lxc/lxc.nft)"
    if printf '# IPv4 forwarding, for the StorageForge container behind this host (install.sh)\nnet.ipv4.ip_forward = 1\n' \
            | put_file "$PVE_ROOT/etc/sysctl.d/90-storageforge-lxc.conf" 644; then
        host_did "turned IPv4 forwarding on, now and at boot (/etc/sysctl.d/90-storageforge-lxc.conf)"
    fi
    sysctl -q -w net.ipv4.ip_forward=1 >/dev/null || die "could not turn IPv4 forwarding on"
}

# nft_take FAMILY TABLE NEW SAVED WHAT: the table in the file NEW checked with nft -c, then saved as SAVED and loaded, unless it is
# what is saved and loaded already; and the unit that loads it at boot
nft_take() {
    if [ -f "$4" ] && cmp -s "$3" "$4" && nft list table "$1" "$2" >/dev/null 2>&1; then
        rm -f "$3"
    else
        { echo "table $1 $2 {}"; echo "delete table $1 $2"; cat "$3"; } | nft -c -f - || { rm -f "$3"; die "nft refused the table $1 $2: nothing was changed"; }
        mkdir -p "$(dirname "$4")"
        mv -f "$3" "$4"; chmod 644 "$4"
        { echo "table $1 $2 {}"; echo "delete table $1 $2"; cat "$4"; } | nft -f - || die "nft could not load the table $1 $2"
        host_did "$5"
    fi
    lxc_boot_unit
}

# lxc_boot_unit: storageforge-lxc-firewall.service, which loads the tables above at boot, before the network comes up. It touches no
# other table, so it does not get in the way of pve-firewall
lxc_boot_unit() {
    units=${STORAGEFORGE_UNIT_DIR:-$PVE_ROOT/etc/systemd/system}
    loader=$PVE_ROOT/usr/local/sbin/storageforge-lxc-firewall
    {
        # shellcheck disable=SC2016  # the loader's own $1, $2 and $3
        printf '%s\n' '#!/bin/sh' '# Written by the StorageForge installer (install.sh on a Proxmox VE host): loads the nftables tables it set up, at boot.' \
            'rc=0' 'load() { [ -r "$3" ] || return 0; { echo "table $1 $2 {}"; echo "delete table $1 $2"; cat "$3"; } | nft -f - || rc=1; }'
        lxc_loader_lines
        echo "exit \$rc"
    } | put_file "$loader" 755 || true
    if printf '%s\n' '[Unit]' 'Description=Load the nftables tables of the StorageForge container (install.sh)' 'DefaultDependencies=no' \
            'Wants=network-pre.target' 'Before=network-pre.target shutdown.target' 'Conflicts=shutdown.target' '' \
            '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' 'ExecStart=/usr/local/sbin/storageforge-lxc-firewall' '' \
            '[Install]' 'WantedBy=sysinit.target' | put_file "$units/storageforge-lxc-firewall.service" 644; then
        systemctl daemon-reload
        systemctl enable storageforge-lxc-firewall.service >/dev/null 2>&1 || die "could not enable storageforge-lxc-firewall.service"
        host_did "the unit storageforge-lxc-firewall.service loads those tables at each boot (/usr/local/sbin/storageforge-lxc-firewall)"
    fi
}

# lxc_container: the container, made once (ct_id): the newest Debian template, a storage for its disk, pct create; then started
lxc_container() {
    mkdir -p "$PVE_ROOT/etc/storageforge-lxc"
    if [ -z "$ct_id" ]; then
        if [ -n "$lxc_id" ]; then
            ! pct status "$lxc_id" >/dev/null 2>&1 || die "there is a guest $lxc_id already, which this installer did not make: give another --lxc-id"
            ct_id=$lxc_id
        else
            ct_id=$(pvesh get /cluster/nextid 2>/dev/null | tr -dc 0-9)
            [ -n "$ct_id" ] || die "pvesh get /cluster/nextid gave no free ID: give --lxc-id"
        fi
        lxc_template
        st=$lxc_storage
        roots=$(pvesm status --content rootdir 2>/dev/null | awk 'NR > 1 && $3 == "active" { print $1 }')
        if [ -n "$st" ]; then
            printf '%s\n' "$roots" | grep -qx "$st" || die "--lxc-storage $st is not an active storage for containers here: $(printf '%s' "$roots" | tr '\n' ' ')"
        else
            for s in local-lvm local-zfs; do printf '%s\n' "$roots" | grep -qx "$s" && { st=$s; break; }; done
            [ -n "$st" ] || st=$(printf '%s\n' "$roots" | head -n 1)
            [ -n "$st" ] || die "no active storage here holds containers (content rootdir): give --lxc-storage"
        fi
        if [ "$lxc_priv" -eq 1 ]; then
            v4_split "$lxc_net"
            br=$priv_br
            net0="name=eth0,bridge=$br,ip=$ct_ip/$c_bits,gw=${lxc_net%/*}"
        else
            br=${lxc_bridge:-vmbr0}
            ip -o link show dev "$br" >/dev/null 2>&1 || die "there is no bridge $br on this host: give --lxc-bridge"
            net0="name=eth0,bridge=$br,ip=${lxc_ip:-dhcp}${lxc_gw:+,gw=$lxc_gw}"
        fi
        hn=${lxc_hostname:-$lxc_def_host}
        say "Making the container $ct_id ($hn): $tmpl, ${lxc_cores:-2} cores, ${lxc_memory:-$lxc_def_memory} MB, ${lxc_disk:-16} GB on $st, on $br"
        pct create "$ct_id" "$tmpl_st:vztmpl/$tmpl" --hostname "$hn" --unprivileged 1 --features nesting=1,keyctl=1 --onboot 1 \
            --cores "${lxc_cores:-2}" --memory "${lxc_memory:-$lxc_def_memory}" --swap 512 --rootfs "$st:${lxc_disk:-16}" \
            --net0 "$net0" --ostype debian --tags storageforge \
            --description "StorageForge ($role), made by install.sh. Running the installer again installs into it again." \
            || die "pct create failed"
        priv_yes=no; [ "$lxc_priv" -eq 0 ] || priv_yes=yes
        printf '%s\n' "# the container the StorageForge installer made on this host: running it again installs into this one" "id=$ct_id" "hostname=$hn" \
            "private=$priv_yes" "bridge=$br" "ip=$ct_ip" "private_net=$( [ "$lxc_priv" -eq 0 ] || echo "$lxc_net")" > "$record"
        host_did "made the container $ct_id ($hn: unprivileged, nesting and keyctl, started at boot), recorded in /etc/storageforge-lxc/$role.conf"
    else
        say "Installing into the container $ct_id, which this installer made before ($record)"
    fi
    lxc_tun
    if ! pct status "$ct_id" 2>/dev/null | grep -q running; then
        pct start "$ct_id" || die "pct start $ct_id failed"
    fi
}

# lxc_template: the newest debian-13-standard template (else 12) in $tmpl, on a storage for templates ($tmpl_st), downloaded once
lxc_template() {
    tmpls=$(pvesm status --content vztmpl 2>/dev/null | awk 'NR > 1 && $3 == "active" { print $1 }')
    tmpl_st=$(printf '%s\n' "$tmpls" | grep -x local || printf '%s\n' "$tmpls" | head -n 1)
    [ -n "$tmpl_st" ] || die "no active storage here holds container templates (content vztmpl)"
    arch=$(dpkg --print-architecture 2>/dev/null || echo amd64)      # the list has other architectures' templates too
    tmpl=$(pveam list "$tmpl_st" 2>/dev/null | awk '{ sub(/.*\//, "", $1); print $1 }' | grep -E "^debian-1[23]-standard_.*_$arch\\." | sort -V | tail -n 1 || true)
    case $tmpl in debian-13-*) return 0 ;; esac
    pveam update >/dev/null 2>&1 || warn "pveam update failed: using the list of templates there is"
    new=$(pveam available --section system 2>/dev/null | awk '{ print $2 }' | grep -E "^debian-13-standard_.*_$arch\\." | sort -V | tail -n 1 || true)
    [ -n "$new" ] || new=$(pveam available --section system 2>/dev/null | awk '{ print $2 }' | grep -E "^debian-12-standard_.*_$arch\\." | sort -V | tail -n 1 || true)
    if [ -n "$new" ] && [ "$new" != "$tmpl" ]; then
        say "Downloading the template $new to $tmpl_st"
        pveam download "$tmpl_st" "$new" || die "pveam download $tmpl_st $new failed"
        tmpl=$new
    fi
    [ -n "$tmpl" ] || die "no Debian 13 or 12 template could be found or downloaded (pveam available --section system)"
}

# lxc_tun: /dev/net/tun in the container, for the stack's Tailscale container: the device allowed and bound in, in /etc/pve/lxc/ID.conf
lxc_tun() {
    [ "$ts" = join ] || return 0
    conf=$PVE_ROOT/etc/pve/lxc/$ct_id.conf
    grep -q '^lxc.cgroup2.devices.allow: c 10:200 rwm' "$conf" 2>/dev/null && return 0
    printf '%s\n' 'lxc.cgroup2.devices.allow: c 10:200 rwm' 'lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file' >> "$conf"
    host_did "gave the container $ct_id /dev/net/tun, for Tailscale (/etc/pve/lxc/$ct_id.conf)"
    if pct status "$ct_id" 2>/dev/null | grep -q running; then
        pct reboot "$ct_id" || die "pct reboot $ct_id failed"
    fi
}

# lxc_address: the container's IPv4 address (two minutes at most, for DHCP), in $ct_ip
lxc_address() {
    i=0
    while :; do
        got=$(pct exec "$ct_id" -- ip -4 -o addr show dev eth0 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4; exit }')
        [ -z "$got" ] || break
        i=$((i + 1))
        [ "$i" -le 60 ] || die "the container $ct_id has no IPv4 address after two minutes: is there DHCP on its bridge? Or give --lxc-ip"
        sleep 2
    done
    ct_ip=$got
}

# lxc_bootstrap: curl, git and Docker with its compose plugin in the container (from Docker's own Debian repository), once
lxc_bootstrap() {
    say "Getting the container ready: git, curl, and Docker from Docker's Debian repository"
    b=$(mktemp)
    cat > "$b" <<'BOOT'
set -eu
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C.UTF-8     # the locale of the shell pct exec came from is seldom in a new container: perl and apt would warn of it at length
i=0
until getent hosts deb.debian.org >/dev/null 2>&1 && getent hosts download.docker.com >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -le 60 ] || { echo "error: the container cannot reach the internet (deb.debian.org, download.docker.com), which it needs for its packages" >&2; exit 1; }
    sleep 2
done
if ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    apt-get update -q >/dev/null
    apt-get install -y -q --no-install-recommends ca-certificates curl git >/dev/null
fi
if ! docker compose version >/dev/null 2>&1; then
    . /etc/os-release
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian %s stable\n' \
        "$(dpkg --print-architecture)" "$VERSION_CODENAME" > /etc/apt/sources.list.d/docker.list
    apt-get update -q >/dev/null
    apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker info >/dev/null
BOOT
    pct exec "$ct_id" -- install -d -m 0700 "$LXC_INBOX" || die "could not make $LXC_INBOX in the container"
    lxc_push "$b" bootstrap.sh
    rm -f "$b"
    pct exec "$ct_id" -- sh "$LXC_INBOX/bootstrap.sh" || die "the container could not be made ready (above). Run this again once that is fixed"
}

# lxc_push LOCAL NAME: a file into the container's inbox, mode 0600 and root's
lxc_push() { pct push "$ct_id" "$1" "$LXC_INBOX/$2" --perms 0600 --user 0 --group 0 || die "could not push $2 into the container"; }
# lxc_push_secret NAME: stdin into the container's inbox as a file only root reads, through a file of mode 0600 here: never on argv.
# The caller adds it to $pushed, which are removed after the run
lxc_push_secret() {
    stmp=$(umask 077 && mktemp)
    cat > "$stmp"
    lxc_push "$stmp" "$1"
    rm -f "$stmp"
}

# lxc_run_inside: this installer, pushed in, run with the same answers (the secrets as files, named in an answers file), --no-lxc and
# --non-interactive. Its output is this run's
lxc_run_inside() {
    pushed=''
    lxc_push "$self" install.sh
    [ "$self" = "$SELF" ] || rm -f "$self"
    a=$(umask 077 && mktemp)
    echo '# written by install.sh on the Proxmox VE host: the secrets, as files only root reads' > "$a"
    if [ -n "$admin_pw" ]; then
        printf '%s\n' "$admin_pw" | lxc_push_secret admin-password
        pushed="$pushed $LXC_INBOX/admin-password"
        echo "admin_password_file=$LXC_INBOX/admin-password" >> "$a"
    fi
    if [ "$ts" = join ] && [ -n "$ts_key" ]; then
        printf '%s\n' "$ts_key" | lxc_push_secret ts-authkey
        pushed="$pushed $LXC_INBOX/ts-authkey"
        echo "tailscale_authkey_file=$LXC_INBOX/ts-authkey" >> "$a"
    fi
    [ "$prune_cache" = 1 ] || echo "prune_build_cache=no" >> "$a"
    lxc_role_secrets "$a"                      # adds to $pushed too
    lxc_push "$a" answers
    rm -f "$a"
    set -- --non-interactive --no-lxc --answers "$LXC_INBOX/answers"
    [ "$dir_given" -eq 0 ] || set -- "$@" --dir "$dir"
    [ -z "$branch" ] || set -- "$@" --branch "$branch"
    [ -z "$ref" ] || set -- "$@" --ref "$ref"
    [ "$postgres" -eq 0 ] || set -- "$@" --postgres
    [ "$localhost" -eq 0 ] || set -- "$@" --localhost
    [ -z "$port" ] || set -- "$@" --port "$port"
    [ -z "$auth_domain" ] || set -- "$@" --auth-domain "$auth_domain"
    case ${auth_domains:-} in '') ;; *) set -- "$@" --auth-domains "$auth_domains" ;; esac
    [ "$start" -eq 1 ] || set -- "$@" --no-start
    [ "$auto" -eq 0 ] || set -- "$@" --auto-update
    [ -z "${update_window:-}" ] || set -- "$@" --update-window "$update_window"
    [ -z "$features" ] || set -- "$@" --features "$(features_csv "$features")"
    [ -z "$display_name" ] || set -- "$@" --display-name "$display_name"
    if [ -n "$logo" ]; then
        lxc_push "$logo" "logo.${logo##*.}"
        set -- "$@" --logo "$LXC_INBOX/logo.${logo##*.}"
    fi
    [ -z "$site_name" ] || set -- "$@" --site-name "$site_name"
    [ -z "$admin_user" ] || set -- "$@" --admin-user "$admin_user"
    [ -z "$admin_email" ] || set -- "$@" --admin-email "$admin_email"
    [ -z "$ts_host" ] || set -- "$@" --tailscale-hostname "$ts_host"
    [ "$ts" != no ] || set -- "$@" --no-tailscale
    for w in $(lxc_role_words); do set -- "$@" "$w"; done
    # a local repository (a git bundle) named by STORAGEFORGE_REPO goes in too
    repo=${STORAGEFORGE_REPO:-}
    if [ -n "$repo" ] && [ -f "$repo" ]; then
        lxc_push "$repo" repo.bundle
        repo=$LXC_INBOX/repo.bundle
    fi
    say "Running the installer in the container $ct_id"
    rc=0
    if [ -n "$repo" ]; then
        pct exec "$ct_id" -- env "STORAGEFORGE_REPO=$repo" sh "$LXC_INBOX/install.sh" "$@" || rc=$?
    else
        pct exec "$ct_id" -- sh "$LXC_INBOX/install.sh" "$@" || rc=$?
    fi
    # the secrets were taken where they belong, or not at all: none stays in the inbox
    # shellcheck disable=SC2086  # the paths have no spaces
    pct exec "$ct_id" -- rm -f $pushed "$LXC_INBOX/answers" || warn "could not remove the secrets from $LXC_INBOX in the container: remove them yourself"
    [ "$rc" -eq 0 ] || die "the installer in the container $ct_id stopped (above). Open a shell there with: pct enter $ct_id"
}

# lxc_end: how to reach it, and what changed on the host
lxc_end() {
    on_br=''; [ "$lxc_priv" -eq 0 ] || on_br=", on the private bridge $priv_br behind this host"
    cat <<EOF

It runs in the LXC container $ct_id, at $ct_ip$on_br. The commands above are run inside it:
open a shell there with

  pct enter $ct_id
EOF
    lxc_end_role
    if [ "$lxc_priv" -eq 1 ] && [ "$role" = storageforge ]; then
        cat <<EOF

On the private bridge it is reached from this host only. From your computer, through this host:
  ssh -L ${port:-8443}:$ct_ip:${port:-8443} root@${pub_addr:-<this host>}
then point ${auth_domain:-its sign-in name} at 127.0.0.1 in your computer's hosts file and open
https://${auth_domain:-<its sign-in name>}:${port:-8443} (the certificate names the sign-in names, never localhost)
EOF
    fi
    if [ -n "$host_changes" ]; then
        printf '\nWhat this run changed on the Proxmox VE host itself (also kept in /etc/storageforge-lxc/host-changes):%s\n' "$host_changes"
    else
        printf '\nNothing was changed on the Proxmox VE host itself this time.\n'
    fi
}

# ── checks of what was given ─────────────────────────────────────────────────────────────────────────────────────────────

# features_check LIST: LIST (commas or spaces, or all, or none) as known feature names separated by spaces, on stdout. "none" is
# the word itself, so that nothing on stays different from nothing said. A feature without one it needs is refused.
features_check() {
    list=$(printf '%s' "$1" | tr ',' ' ')
    case $(printf '%s' "$list" | tr -d ' ') in
        all) echo "$FEATURES"; return 0 ;;
        none|'') echo none; return 0 ;;
    esac
    out=''
    for f in $list; do
        case " $FEATURES " in *" $f "*) ;; *) printf 'error: unknown feature %s: they are %s\n' "$f" "$(echo "$FEATURES" | tr ' ' ',')" >&2; return 1 ;; esac
        case " $out " in *" $f "*) ;; *) out="${out:+$out }$f" ;; esac
    done
    for f in $out; do
        need=$(feature_needs "$f")
        for n in $need; do
            case " $out " in *" $n "*) ;; *) printf 'error: %s needs %s: add it to --features\n' "$f" "$n" >&2; return 1 ;; esac
        done
    done
    echo "$out"
}
# features_csv "a b c": a,b,c in the order of FEATURES; none stays none
features_csv() {
    [ "$1" = none ] && { echo none; return; }
    out=''
    for f in $FEATURES; do
        case " $1 " in *" $f "*) out="${out:+$out,}$f" ;; esac
    done
    echo "$out"
}
logo_check() {
    case $1 in *.svg|*.SVG|*.png|*.PNG) ;; *) printf 'error: --logo is an .svg or .png file\n' >&2; return 1 ;; esac
    [ -f "$1" ] && [ -r "$1" ] || { printf 'error: cannot read the logo %s\n' "$1" >&2; return 1; }
    [ "$(wc -c < "$1")" -le 262144 ] || { printf 'error: the logo is larger than 256 KiB\n' >&2; return 1; }
}
name_check() {
    case $1 in
        *[!A-Za-z0-9._-]*|''|[._-]*) printf 'error: an account name is letters, digits, dot, dash and underscore: %s\n' "$1" >&2; return 1 ;;
    esac
}
email_check() {
    case $1 in
        *[[:space:]]*|*@*@*) printf 'error: not an email address: %s\n' "$1" >&2; return 1 ;;
        ?*@?*.?*) ;;
        *) printf 'error: not an email address: %s\n' "$1" >&2; return 1 ;;
    esac
}
password_check() {
    [ ${#1} -ge 12 ] || { printf 'error: the admin password needs 12 characters or more\n' >&2; return 1; }
}
# domain_check NAME: NAME in lower case without a final dot, on stdout, when it is a domain name with a dot in it (the sign-in
# cookie's domain: storageforge_index/authelia.py DOMAIN), not an address
domain_check() {
    d=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')
    if [ ${#d} -le 253 ] && printf '%s\n' "$d" | grep -Eqx '([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?'; then
        printf '%s\n' "$d"
        return 0
    fi
    printf 'error: %s is not a name with a dot in it, such as sf.home.lan (an address will not do: the sign-in is for a name)\n' "${1:-an empty name}" >&2
    return 1
}
# domains_check LIST: more sign-in names, separated by commas or spaces, each checked as domain_check does and given once, on stdout
# with commas between them; "none" (take away the ones set before) stays as it is. No name on a tailnet's own suffix alone
# (tail1234.ts.net): the sign-in cookie would go to every machine there. A machine's full tailnet name is taken (this machine's own
# tailscale reaching the published port); the stack's own, which its tailscale container serves on 443, is added by itself once it
# has joined (STORAGEFORGE_TS_DOMAIN) and taken out of these then. Always run in $(...), so set -f stays here: a name such as
# *.example.org is refused, never matched against the files of this folder
domains_check() {
    set -f
    case $1 in none) printf 'none\n'; return 0 ;; esac
    out=''
    for one in $(printf '%s' "$1" | tr ',' ' '); do
        one=$(domain_check "$one") || return 1
        case $one in
            ts.net|*.ts.net)
                case $one in
                    *.*.*.*) ;;
                    *) printf 'error: %s is a whole tailnet, not one machine on it: give a machine'"'"'s full name\n' "$one" >&2; return 1 ;;
                esac ;;
        esac
        case ",$out," in *",$one,"*) ;; *) out="${out:+$out,}$one" ;; esac
    done
    [ -n "$out" ] || { printf 'error: no name was given: names with a dot in them, separated by commas, or none\n' >&2; return 1; }
    printf '%s\n' "$out"
}
# names_clash MAIN LIST: why the sign-in names cannot be used together, on stdout, or nothing: a name given twice, or one inside
# another (a.sf.home.lan beside sf.home.lan), whose sign-in cookie would be sent to both
names_clash() {
    all=$(printf '%s' "$1,$2" | tr ',' ' ')
    for a in $(printf '%s' "$2" | tr ',' ' '); do
        [ "$a" != "$1" ] || { printf '%s is the sign-in name already: give it once' "$a"; return 0; }
    done
    for a in $all; do
        for b in $all; do
            case $a in *".$b") printf '%s is inside %s: the sign-in cookie of %s would be sent to it too. Give one of them' "$a" "$b" "$b"; return 0 ;; esac
        done
    done
}
# names_without NAME LIST: LIST (names with commas between them) without NAME
names_without() {
    printf '%s' "$2" | tr ',' '\n' | awk -v t="${1%.}" 'NF && $0 != t' | paste -sd, -
}
# env_extra ENV: the extra sign-in names ENV has (STORAGEFORGE_AUTH_DOMAINS), without its tailnet name (STORAGEFORGE_TS_DOMAIN):
# one typed there by hand is the tailnet's, which the stack takes from STORAGEFORGE_TS_DOMAIN alone
env_extra() {
    _tail=$(env_get STORAGEFORGE_TS_DOMAIN "$1" | tr -d ' ' | tr '[:upper:]' '[:lower:]')
    env_get STORAGEFORGE_AUTH_DOMAINS "$1" | tr -d ' ' | tr ',' '\n' | awk -v t="$_tail" 'NF { n = tolower($0); sub(/\.$/, "", n); if (n != t) print }' | paste -sd, -
}
# default_domain: this machine's full name, when it is one domain_check takes; else nothing
default_domain() {
    domain_check "$(hostname -f 2>/dev/null || true)" 2>/dev/null || true
}
# secret_read FILE WHAT: the first line of FILE in $secret, when it is a file of yours or root's that no one else may read or
# write; else why not in $aerr. Read with the shell's own read, so the secret is on no command line
secret_read() {
    secret=''; aerr=''
    if [ ! -f "$1" ] || [ ! -r "$1" ]; then aerr="cannot read $2 $1"; return 1; fi
    # shellcheck disable=SC2012  # ls -n is the portable way to read a file's mode and owner
    set -- "$1" "$2" "$(ls -ln -- "$1" 2>/dev/null)"
    case $3 in
        -??-------*) ;;
        *) aerr="$2 $1 may be read or written by others: chmod 600 it"; return 1 ;;
    esac
    owner=$(printf '%s\n' "$3" | awk '{print $3}')
    [ "$owner" = "$(id -u)" ] || [ "$owner" = 0 ] || { aerr="$2 $1 is not yours or root's"; return 1; }
    IFS= read -r secret < "$1" || :
    secret=${secret%"$(printf '\r')"}
    [ -n "$secret" ] || { aerr="$2 $1 is empty"; return 1; }
}
# ts_key_check KEY: a Tailscale auth key's shape (the key itself is never in the message)
ts_key_check() {
    case $1 in
        tskey-auth-?*) case ${1#tskey-auth-} in *[!A-Za-z0-9-]*) ;; *) return 0 ;; esac ;;
    esac
    printf 'error: that is not a Tailscale auth key, which starts with tskey-auth- (Tailscale admin console, Settings, Keys)\n' >&2
    return 1
}
# ts_host_check NAME: a name on the tailnet, as docker/tailscale/entrypoint.sh takes it
ts_host_check() {
    case $1 in
        ''|-*|*-|*[!A-Za-z0-9-]*) ;;
        *) [ ${#1} -gt 63 ] || return 0 ;;
    esac
    printf 'error: a tailnet name is letters, digits and hyphens, at most 63, not starting or ending with a hyphen: %s\n' "$1" >&2
    return 1
}
# ts_joined ENV: true when an installation's .env gives the tailscale container a key, so it joined (or was told to). A name
# alone joins nothing
ts_joined() {
    [ -n "$(env_get STORAGEFORGE_TS_AUTHKEY_FILE "$1")$(env_get STORAGEFORGE_TS_AUTHKEY "$1")" ]
}
# ts_unsay: an option about Tailscale wins over the answers file's tailscale=no
ts_unsay() { [ "$ts_from" != answers ] || [ "$ts" != no ] || { ts=''; ts_from=''; }; }
# env_get KEY FILE: the last value of KEY in an .env file, or nothing
env_get() {
    [ -f "$2" ] || return 0
    grep "^$1=" "$2" 2>/dev/null | tail -n 1 | cut -d= -f2- || true
}
# auth_in COMPOSE_FILE: true when that version of the stack signs in at the sign-in service (it needs STORAGEFORGE_AUTH_DOMAIN)
auth_in() {
    grep -q 'STORAGEFORGE_AUTH_DOMAIN' "$1" 2>/dev/null
}
# ipv4_ok ADDR: true for a dotted IPv4 address, each part 0 to 255
ipv4_ok() {
    case $1 in *[!0-9.]*|*..*|.*|*.) return 1 ;; esac
    old_ifs=$IFS; IFS=.
    # shellcheck disable=SC2086  # split on the dots; there is nothing else in it to expand
    set -- $1
    IFS=$old_ifs
    [ $# -eq 4 ] || return 1
    for o in "$@"; do
        case $o in [0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) ;; *) return 1 ;; esac
    done
}
# bind_check ADDR: SF Edge's bind address is an IPv4 or IPv6 address
bind_check() {
    case $1 in
        *:*) case $1 in *[!0-9a-fA-F:.]*) ;; *) return 0 ;; esac ;;
        *) if ipv4_ok "$1"; then return 0; fi ;;
    esac
    printf 'error: --bind takes an IP address of this machine (such as 192.168.1.10 or 127.0.0.1): %s\n' "$1" >&2
    return 1
}
# tailnet_addr: this machine's IPv4 address on a tailnet (its tailscale0), or nothing
tailnet_addr() {
    ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4; exit }' || true
}
# bind_public ADDR: true, with what it is on stdout, when ADDR is not one of a private network: RFC 1918, loopback, CGNAT
# (100.64.0.0/10), link-local, an IPv6 ULA (fc00::/7), or 0.0.0.0 and ::, which are every address of the machine, a public one too
bind_public() {
    a=$1
    case $a in ::[fF][fF][fF][fF]:*.*) a=${a#::????:} ;; esac       # an IPv4 address as IPv6
    case $a in
        0.0.0.0|::|0:0:0:0:0:0:0:0) echo 'every address of this machine, a public one too if it has one'; return 0 ;;
        ::1|0:0:0:0:0:0:0:1) return 1 ;;
        *:*)
            g=${a%%:*}
            if [ ${#g} -eq 4 ]; then
                case $g in [fF][cdCD]*|[fF][eE][89abAB]*) return 1 ;; esac
            fi ;;
        *)
            old_ifs=$IFS; IFS=.
            # shellcheck disable=SC2086  # split on the dots
            set -- $a
            IFS=$old_ifs
            if [ "$1" = 10 ] || [ "$1" = 127 ]; then return 1; fi
            if [ "$1" = 192 ] && [ "$2" = 168 ]; then return 1; fi
            if [ "$1" = 169 ] && [ "$2" = 254 ]; then return 1; fi
            if [ "$1" = 172 ] && [ "$2" -ge 16 ] && [ "$2" -le 31 ]; then return 1; fi
            if [ "$1" = 100 ] && [ "$2" -ge 64 ] && [ "$2" -le 127 ]; then return 1; fi ;;
    esac
    echo 'a public address'
}
# names_in COMPOSE_FILE: true when that version signs people in at more names than one (STORAGEFORGE_AUTH_DOMAINS, and the tailnet's
# STORAGEFORGE_TS_DOMAIN)
names_in() {
    grep -q 'STORAGEFORGE_TS_DOMAIN' "$1" 2>/dev/null
}

# location_check DIR: what is there, in loc_state (new, upgrade, foreign or unwritable, with loc_why), and loc_low, a warning when
# little disk space is left where it goes or where Docker keeps its images
location_check() {
    loc_state=new; loc_why=''; loc_low=''
    if [ -d "$1/.git" ]; then
        loc_state=upgrade
    elif [ -e "$1" ] && [ ! -d "$1" ]; then
        loc_state=foreign
    elif [ -d "$1" ] && [ -n "$(ls -A "$1" 2>/dev/null)" ]; then
        loc_state=foreign
    fi
    # the nearest folder that exists: where the clone is made
    p=$1
    while [ ! -d "$p" ]; do
        p=$(dirname "$p")
    done
    if [ "$loc_state" != upgrade ] && [ "$loc_state" != foreign ] && [ ! -w "$p" ]; then
        loc_state=unwritable
        if [ "$(id -u)" -eq 0 ]; then loc_why="cannot write to $p"
        else loc_why="cannot write to $p: run this as root (sudo), or pick a folder of your own such as $HOME/storageforge"; fi
    fi
    [ "$loc_state" != upgrade ] || [ -w "$1" ] || { loc_state=unwritable; loc_why="cannot write to $1, the installation there: run this as its owner or root"; }
    free=$(df -Pk "$p" 2>/dev/null | awk 'NR == 2 {print $4}' 2>/dev/null || true)
    case $free in ''|*[!0-9]*) ;; *)
        [ "$free" -ge 1048576 ] || loc_low="only $((free / 1024)) MiB free at $p: the code and settings need about 1 GiB" ;;
    esac
    root=$($DOCKER info --format '{{.DockerRootDir}}' 2>/dev/null || true)
    if [ -n "$root" ] && [ -d "$root" ]; then
        free=$(df -Pk "$root" 2>/dev/null | awk 'NR == 2 {print $4}' 2>/dev/null || true)
        case $free in ''|*[!0-9]*) ;; *)
            [ "$free" -ge 5242880 ] || loc_low="${loc_low:+$loc_low; }only $((free / 1024)) MiB free for Docker at $root: the images and data need 5 GiB or more" ;;
        esac
    fi
}

# ── after the start: features, name and logo, the first admin ────────────────────────────────────────────────────────────

sfx() { $DOCKER compose exec -T storageforge storageforge-index "$@"; }

first_run() {
    if [ -n "$features" ]; then
        if sfx features --help >/dev/null 2>&1; then
            sfx features set "$(features_csv "$features")" >/dev/null || warn "the features could not be set: set them in Admin → Features"
        else
            warn "$target has no feature switches yet; --features is ignored"
        fi
    fi
    [ -z "$display_name$logo" ] || brand_site
    [ -z "$admin_user" ] && return 0
    invited=0                                  # the steps' own invite for "admin" is replaced by this admin's
    if [ -z "$admin_pw" ]; then
        # a new installation with the setup wizard: an invite link (an upgrade keeps its accounts and gets the steps as before)
        [ "$needs_auth" -eq 0 ] || [ "$wizard" -eq 0 ] || [ "$upgrading" -eq 1 ] || ! admin_invite || return 0
        if [ "$needs_auth" -eq 1 ] && [ "$wizard" -eq 1 ] && [ "$upgrading" -eq 0 ]; then
            invite_step "$admin_user"
        elif [ "$needs_auth" -eq 1 ]; then
            admin_step="2. Make the first admin, in the sign-in service:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia user add $admin_user --role admin${admin_email:+ --email $admin_email}"
        else
            admin_step="2. Make the first admin:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index user add $admin_user"
        fi
        return 0
    fi
    if [ "$needs_auth" -eq 1 ]; then
        authelia_hook
    else
        say "Making the first admin, $admin_user"
        if printf '%s\n' "$admin_pw" | sfx user add "$admin_user" --role admin >/dev/null; then
            admin_step="2. Sign in as $admin_user, with the password you chose."
        else
            warn "the admin $admin_user could not be made (is there one already?)"
        fi
    fi
    admin_pw=''
}

# ── HOOK: Authelia sign-in ───────────────────────────────────────────────────────────────────────────────────────────────
# A version that signs in at the sign-in service (its docker-compose.yml needs STORAGEFORGE_AUTH_DOMAIN: auth_in) has no other
# sign-in, so the first admin is made there and nowhere else. The container's entrypoint runs `authelia init` at each start, so by
# the time the app is healthy the service's files are written. The password goes in on stdin, never on a command line.
authelia_hook() {
    set -- "$admin_user" --role admin
    [ -z "$admin_email" ] || set -- "$@" --email "$admin_email"
    say "Making the first admin, $admin_user, in the sign-in service"
    if printf '%s\n' "$admin_pw" | sfx authelia user add "$@" --password-stdin >/dev/null; then
        admin_step="2. Sign in as $admin_user, with the password you chose."
    else
        warn "the admin $admin_user could not be made in the sign-in service (is there one already?)"
    fi
}

# admin_invite: the first admin without a password starts from a one-time invite link (setup invite, invites.py): an account in the
# sign-in service's users file that cannot sign in until the password is set through the link, made here where `authelia user add`
# would make the admin, so the service's first start finds an account. The link sets the password, then shows the confirmation code
# the portal asks for when the admin adds a second factor: nothing to read on this machine. The link and its QR code are shown here
# only; the app keeps a hash of it. False when no link was made (the steps then say how to make the admin by hand).
admin_invite() {
    set -- "$admin_user" --role admin --days 7
    [ -z "$admin_email" ] || set -- "$@" --email "$admin_email"
    say "Making the first admin, $admin_user, with an invite link"
    errf=$(mktemp)
    if ! got=$(sfx setup invite "$@" --qr 2>"$errf"); then
        warn "no invite link could be made for $admin_user: $(tail -n 1 "$errf")"
        rm -f "$errf"
        return 1
    fi
    rm -f "$errf"
    invite_url=$(printf '%s\n' "$got" | sed -n '/^https:\/\/[^ ]*\/invite\//{p;q;}')
    if [ -n "$invite_url" ]; then
        invite_qr=$(printf '%s\n' "$got" | sed '1,/^https:\/\/[^ ]*\/invite\//d; s/^/     /')
    else
        # the account and its link were made, but the app named no address: the path it gave, on the sign-in name
        invite_path=$(printf '%s\n' "$got" | sed -n '/^\/invite\//{p;q;}')
        if [ -z "$invite_path" ]; then
            warn "no invite link could be made for $admin_user: the app gave no link"
            return 1
        fi
        warn "the app named no address for the invite link of $admin_user: it is shown on the sign-in name, without a QR code"
        invite_url=$url$invite_path
        invite_qr="     (no QR code: for one, get a new link with the --renew command below)"
    fi
    admin_step="2. Make yourself the first admin, $admin_user, with this invite link. It works once, for 7 days, and is shown only now:

     $invite_url

$invite_qr

   Open it on this computer, or scan the code with your phone, once the name in step 3 reaches this machine. The page
   has you trust this server's authority (step 3 has its fingerprint), choose your password, then sign in and add a
   second factor (an authenticator app or a security key).
   The confirmation code the portal asks for is shown on the invite page: nothing to read on this machine.
   Lost the link, or it ran out before you used it? A new one (the old one stops working):

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index setup invite $admin_user --renew --qr"
    invited=1
}

# invite_step NAME: step 2 on a version with invites when the installer made none: the command that makes the admin's link, and the
# one that gives a new link to an account an invite made before (a link lost, or run out before it was used)
invite_step() {
    admin_step="2. Make the first admin from an invite link: it prints a link (and a QR code for your phone) that works once, for
   7 days, where you choose your password:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index setup invite $1 --role admin --qr

   If $1 is there already from an invite whose link was lost or ran out, get a new link instead:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index setup invite $1 --renew --qr

   The page has you trust this server's authority (step 3 has its fingerprint), choose your password, then sign in and add
   a second factor: the confirmation code the portal asks for is shown on the invite page."
    invited=1
}

# move_accounts: an upgrade from a version with the web UI's own sign-in moves its accounts into the sign-in service (authelia
# migrate), then restarts the service. The web UI kept scrypt hashes, which the sign-in service cannot read: those accounts get a
# password nothing matches until an admin sets one, and they are listed with the command for it. Security keys cannot move.
move_accounts() {
    say "Moving the accounts into the sign-in service (authelia migrate)"
    if ! got=$(sfx authelia migrate --json); then
        warn "the accounts could not be moved. Move them yourself: cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia migrate"
        return 0
    fi
    moved=$(printf '%s\n' "$got" | json_list moved)
    relock=$(printf '%s\n' "$got" | json_list needs_password)
    nogroup=$(printf '%s\n' "$got" | awk '/"no_group":/ { on = 1 } on && /"username":/ { gsub(/[ ",]/, ""); sub(/username:/, ""); print } on && /^  \]/ { exit }' | tr '\n' ' ' | sed 's/ $//; s/ /, /g')
    $DOCKER compose restart authelia >/dev/null || warn "the sign-in service could not be restarted: cd $app && ${sudo_prefix}docker compose restart authelia"
    admin_step="2. The accounts moved into the sign-in service: ${moved:-none}."
    if [ -n "$relock" ]; then
        admin_step="$admin_step
   Their passwords could not carry over (the web UI kept scrypt hashes, which the sign-in service cannot read):
   $relock
   Give each a new one; until then they cannot sign in:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia user passwd NAME
"
    fi
    [ -z "$nogroup" ] || admin_step="$admin_step
   Not moved, as no group gives their role: $nogroup. Map one (authelia groups --set GROUP=ROLE), then run authelia migrate again.
"
    admin_step="$admin_step
   Security keys registered with the old sign-in cannot move: everyone registers a second factor again at their first
   sign-in (an authenticator app or a security key)."
}

# json_list KEY: the strings of the list KEY in `--json` output (indented, one item a line), separated by a comma and a space
json_list() {
    awk -v k="\"$1\":" 'index($0, k) { if ($0 ~ /\[\]/) exit; on = 1; next } on && /\]/ { exit } on { gsub(/[ ",]/, ""); if ($0 != "") print }' \
        | tr '\n' ' ' | sed 's/ $//; s/ /, /g'
}

# site init with the display name and logo. The logo goes into the container's /tmp (a tmpfs) through stdin, as it is read-only.
brand_site() {
    shown=$(sfx site show 2>/dev/null || true)
    case $shown in
        '(no name)'*) ;;
        *) warn "the site is named already: change its display name and logo in Preferences → Name and logo"; return 0 ;;
    esac
    name=${site_name:-${display_name:-$(hostname -s 2>/dev/null || echo home)}}
    set -- --name "$name"
    [ -z "$display_name" ] || set -- "$@" --display-name "$display_name"
    if [ -n "$logo" ]; then
        in=/tmp/sf-logo.$(echo "${logo##*.}" | tr '[:upper:]' '[:lower:]')
        # shellcheck disable=SC2016  # $1 is the container's shell's
        $DOCKER compose exec -T storageforge sh -c 'cat > "$1"' sh "$in" < "$logo" || { warn "the logo could not be copied in"; return 0; }
        set -- "$@" --logo "$in"
    fi
    say "Naming the site $name"
    sfx site init "$@" >/dev/null || warn "the name and logo could not be set: set them in Preferences → Name and logo"
}

# ── the tailnet ──────────────────────────────────────────────────────────────────────────────────────────────────────────

# ts_write_key: the key into DIR/secrets/ts-authkey (0600, in a folder of 0700), named in $keyfile. The tailscale container reads it
# as root with every capability dropped, so only through the file's own mode: it has to be root's, which sudo makes it when this
# runs as someone else (ts_ready=0, and the last steps say what to do, when it cannot)
ts_write_key() {
    keyfile=$dir/secrets/ts-authkey
    mkdir -p "$dir/secrets"
    chmod 700 "$dir/secrets"
    rm -f "$keyfile"
    ( umask 077 && printf '%s\n' "$ts_key" > "$keyfile" )
    ts_key=''
    chmod 600 "$keyfile"
    [ "$(id -u)" -ne 0 ] || return 0
    say "Giving $keyfile to root, as the Tailscale container reads it as root (sudo)"
    command -v sudo >/dev/null 2>&1 && sudo chown 0:0 "$keyfile" && return 0
    ts_ready=0; ts_unowned=1
    warn "the Tailscale container cannot read $keyfile while it is yours: sudo chown root:root $keyfile, then cd $app && ${sudo_prefix}docker compose up -d"
}

# ts_wait: until the tailscale container has joined and serves the web UI (two minutes at most), then its address there in $ts_url
ts_wait() {
    tsx="$DOCKER compose exec -T tailscale tailscale --socket=/tmp/tailscaled.sock"    # the socket of docker/tailscale/entrypoint.sh
    say "Waiting for StorageForge to join your tailnet"
    i=0; st=''; served=''
    while :; do
        st=$($tsx status --json --peers=false 2>/dev/null || true)
        case $st in
            *'"BackendState": "Running"'*|*'"BackendState":"Running"'*)
                served=$($tsx serve status --json 2>/dev/null || true)
                case $served in *'"Web"'*) break ;; esac
                # the container serves nothing while .env names another node (docker/tailscale/entrypoint.sh): the name it has is
                # what is wanted here, to put in .env
                name=$(printf '%s\n' "$st" | sed -n 's/.*"DNSName": *"\([^"]*\)".*/\1/p' | head -n 1 | tr '[:upper:]' '[:lower:]')
                had=$(env_get STORAGEFORGE_TS_DOMAIN "$env" | tr '[:upper:]' '[:lower:]')
                [ -z "${name%.}" ] || [ -z "$had" ] || [ "${had%.}" = "${name%.}" ] || break ;;
        esac
        i=$((i + 1))
        if [ "$i" -gt 24 ]; then
            case $st in
                *Running*) warn "StorageForge is on your tailnet, but the web UI is not served there: turn on MagicDNS and HTTPS certificates in the Tailscale admin console, then: cd $app && ${sudo_prefix}docker compose restart tailscale" ;;
                *) warn "StorageForge did not join your tailnet within 2 minutes. The reason is in: cd $app && ${sudo_prefix}docker compose logs tailscale" ;;
            esac
            return 0
        fi
        sleep 5
    done
    name=$(printf '%s\n' "$st" | sed -n 's/.*"DNSName": *"\([^"]*\)".*/\1/p' | head -n 1 | tr '[:upper:]' '[:lower:]')
    name=${name%.}
    [ -z "$name" ] || ts_url="https://$name"
}

# ── the answers file (--answers) ─────────────────────────────────────────────────────────────────────────────────────────

# read_answers FILE: its KEY=VALUE lines as the answers. Read as text, never run: blank lines and lines starting with # are
# skipped, a value may be put in quotes, and an unknown key, a key given twice or a value its option would refuse stops it, with
# the line. No password or key is taken in it, only a file of yours that holds one (mode 0600)
read_answers() {
    [ -f "$1" ] && [ -r "$1" ] || die "cannot read the answers file $1"
    n=0; seen=' '
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        line=${line%"$(printf '\r')"}
        line=${line#"${line%%[! 	]*}"}
        case $line in ''|'#'*) continue ;; esac
        case $line in [a-z_]*=*) ;; *) die "$1, line $n: not KEY=VALUE" ;; esac
        k=${line%%=*}; v=${line#*=}
        case $k in *[!a-z_]*) die "$1, line $n: not KEY=VALUE" ;; esac
        case $v in \"*\"|\'*\') v=${v#?}; v=${v%?} ;; esac          # "a value" or 'a value': the quotes are not part of it
        case $seen in *" $k "*) die "$1, line $n: $k is given twice" ;; esac
        seen="$seen$k "
        answer "$k" "$v" || die "$1, line $n: $aerr"
    done < "$1"
}

# answer KEY VALUE: one answer, checked as its option is (why not in $aerr)
answer() {
    k=$1 v=$2 aerr=''
    case $k in
        *_file) ;;
        *) case $v in tskey-*) aerr="$k looks like a Tailscale key, which is never put in the answers file: give tailscale_authkey_file=FILE"; return 1 ;; esac ;;
    esac
    case $k in
        dir)
            # shellcheck disable=SC2088  # a ~ in the file, which no shell has expanded
            case $v in /*) dir=$v ;; "~/"*) dir=$HOME/${v#"~/"} ;; *) aerr="dir is a full path, such as /opt/storageforge"; return 1 ;; esac
            dir_given=1 ;;
        branch) case $v in release) branch='' ;; main|mcp|proxy|mcp-proxy|sf-files) branch=$v ;;
                    *) aerr="branch is release, main, mcp, proxy, mcp-proxy or sf-files, not $v"; return 1 ;; esac ;;
        ref) case $v in ''|-*|*[!A-Za-z0-9._/-]*) aerr="ref is a tag or a commit, not $v"; return 1 ;; esac; ref=$v ;;
        postgres) yes_no "$v" || return 1; postgres=$yn ;;
        localhost) yes_no "$v" || return 1; localhost=$yn ;;
        prune_build_cache) yes_no "$v" || return 1; prune_cache=$yn ;;
        auto_update) yes_no "$v" || return 1; auto=$yn ;;
        update_window) window_check "$v" || return 1; update_window=$v ;;
        port)
            case $v in ''|*[!0-9]*) aerr="port is a number from 1 to 65535, not $v"; return 1 ;; esac
            if [ "$v" -lt 1 ] || [ "$v" -gt 65535 ]; then aerr="port is a number from 1 to 65535, not $v"; return 1; fi
            port=$v ;;
        auth_domain) got=$(domain_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; auth_domain=$got ;;
        auth_domains) got=$(domains_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; auth_domains=$got ;;
        display_name) [ ${#v} -le 64 ] || { aerr='display_name is at most 64 characters'; return 1; }; display_name=$v ;;
        site_name) site_name=$v ;;
        logo) got=$(logo_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; logo=$v ;;
        admin_user) got=$(name_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; admin_user=$v ;;
        admin_email) got=$(email_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; admin_email=$v ;;
        admin_password_file)
            secret_read "$v" "the admin's password file" || return 1
            got=$(password_check "$secret" 2>&1) || { secret=''; aerr=${got#error: }; return 1; }
            admin_pw=$secret; secret='' ;;
        features) got=$(features_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; features=$got ;;
        tailscale) yes_no "$v" || return 1; if [ "$yn" -eq 1 ]; then ts_yes=1; else ts=no; ts_from=answers; fi ;;
        tailscale_hostname) got=$(ts_host_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; ts_host=$v ;;
        tailscale_authkey_file)
            secret_read "$v" 'the Tailscale key file' || return 1
            got=$(ts_key_check "$secret" 2>&1) || { secret=''; aerr="$v: ${got#error: }"; return 1; }
            secret=''; ts_keyfile=$v; ts_keyfile_from=answers ;;
        edge) yes_no "$v" || return 1; edge=$yn ;;
        exit) yes_no "$v" || return 1; exit_node=$yn ;;
        exit_token_file)
            secret_read "$v" 'the exit token file' || return 1
            got=$(exit_token_check "$secret" 2>&1) || { secret=''; aerr="$v: ${got#error: }"; return 1; }
            secret=''; exit_tokenfile=$v ;;
        exit_wg_port) port_check "$v" 'exit_wg_port' || return 1; exit_wg=$v ;;
        exit_devices_port) port_check "$v" 'exit_devices_port' || return 1; exit_dev=$v ;;
        exit_nameserver) yes_no "$v" || return 1; if [ "$yn" -eq 1 ]; then exit_ns=yes; else exit_ns=no; fi ;;
        edge_public) yes_no "$v" || return 1; edge_public=$yn ;;
        domain) got=$(domain_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; domain=$got ;;
        bind) got=$(bind_check "$v" 2>&1) || { aerr=${got#error: }; return 1; }; bind=$v ;;
        lxc) yes_no "$v" || return 1; if [ "$yn" -eq 1 ]; then lxc=yes; else lxc=no; fi ;;
        lxc_private) yes_no "$v" || return 1; if [ "$yn" -eq 1 ]; then lxc_private=yes; else lxc_private=no; fi ;;
        lxc_*) lxc_option "$(echo "$k" | tr _ -)" "$v" || return 1 ;;
        *password*|*authkey*|*secret*|*token*)
            aerr="$k: a password or key is never put in the answers file. Give admin_password_file= or tailscale_authkey_file=, a file of yours with mode 0600, or STORAGEFORGE_ADMIN_PASSWORD and STORAGEFORGE_TS_AUTHKEY"
            return 1 ;;
        *) aerr="unknown key $k"; return 1 ;;
    esac
}
# yes_no VALUE: 1 or 0 in $yn
yes_no() {
    case $1 in
        yes|true|on|1) yn=1 ;;
        no|false|off|0) yn=0 ;;
        *) aerr="$k is yes or no, not $1"; return 1 ;;
    esac
}

# write_answers FILE: the answers as an answers file for --answers, with no password or key in it
write_answers() {
    word() { if [ "$1" -eq 1 ]; then echo yes; else echo no; fi; }
    ( umask 077
      {
        printf '%s\n' '# install.sh --answers FILE (docs/install.md, "An answers file"). No password or key is in it: give those as files of' \
            '# yours with mode 0600 (admin_password_file=, tailscale_authkey_file=), or in STORAGEFORGE_ADMIN_PASSWORD and STORAGEFORGE_TS_AUTHKEY.'
        printf 'dir=%s\n' "$dir"
        if [ -n "$ref" ]; then printf 'ref=%s\n' "$ref"; else printf 'branch=%s\n' "${branch:-release}"; fi
        if [ "$edge" -eq 1 ]; then
            printf 'edge=yes\n'
            [ -z "$domain" ] || printf 'domain=%s\n' "$domain"
            [ -z "$bind" ] || printf 'bind=%s\n' "$bind"
            [ "$edge_public" -eq 0 ] || printf 'edge_public=yes\n'
            [ -z "$port" ] || printf 'port=%s\n' "$port"
            if [ -n "$admin_user" ]; then
                printf 'admin_user=%s\n' "$admin_user"
                [ -z "$admin_email" ] || printf 'admin_email=%s\n' "$admin_email"
                printf '#admin_password_file=/root/storageforge-admin-password\n'
            fi
            exit 0
        fi
        printf 'postgres=%s\nlocalhost=%s\n' "$(word "$postgres")" "$(word "$localhost")"
        [ -z "$port" ] || printf 'port=%s\n' "$port"
        [ -z "$auth_domain" ] || printf 'auth_domain=%s\n' "$auth_domain"
        [ -z "${auth_domains:-}" ] || printf 'auth_domains=%s\n' "$auth_domains"
        [ -z "$display_name" ] || printf 'display_name=%s\n' "$display_name"
        [ -z "$logo" ] || printf 'logo=%s\n' "$logo"
        [ -z "$site_name" ] || printf 'site_name=%s\n' "$site_name"
        if [ -n "$admin_user" ]; then
            printf 'admin_user=%s\n' "$admin_user"
            [ -z "$admin_email" ] || printf 'admin_email=%s\n' "$admin_email"
            printf '#admin_password_file=/root/storageforge-admin-password\n'
        fi
        [ -z "$features" ] || printf 'features=%s\n' "$(features_csv "$features")"
        printf 'prune_build_cache=%s\n' "$(word "${prune_cache:-1}")"
        printf 'auto_update=%s\n' "$(word "$auto")"
        [ -z "${update_window:-}" ] || printf 'update_window=%s\n' "$update_window"
        case $ts in
            join)
                printf 'tailscale=yes\n'
                [ -z "$ts_host" ] || printf 'tailscale_hostname=%s\n' "$ts_host"
                if [ -n "$ts_keyfile" ]; then printf 'tailscale_authkey_file=%s\n' "$ts_keyfile"
                else printf '#tailscale_authkey_file=/root/ts-authkey\n'; fi ;;
            no) printf 'tailscale=no\n' ;;
        esac
        if [ "${lxc_mode:-0}" -eq 1 ]; then
            printf 'lxc=yes\n'
            for kv in "id=${lxc_id:-}" "storage=${lxc_storage:-}" "bridge=${lxc_bridge:-}" "ip=${lxc_ip:-}" "gw=${lxc_gw:-}" "cores=${lxc_cores:-}" "memory=${lxc_memory:-}" \
                    "disk=${lxc_disk:-}" "hostname=${lxc_hostname:-}" "private=${lxc_private:-}" "private_net=${lxc_net:-}"; do
                [ -z "${kv#*=}" ] || printf 'lxc_%s\n' "$kv"
            done
        elif [ "${lxc:-}" = no ]; then
            printf 'lxc=no\n'
        fi
      } > "$1" )
}

# ── the questions ────────────────────────────────────────────────────────────────────────────────────────────────────────
# Each step is a function step_NAME, asked in the order of WIZARD_STEPS. A branch with more to ask (the proxy branch's --edge)
# adds its step to the list and a function, and nothing else changes. When the edition is the edge controller alone, step_edge asks
# its domain and address, step_network only its port, and the steps of the StorageForge stack ask nothing.
WIZARD_STEPS='location edition edge database network tailscale brand signin updates features'

tty_ok() { ( : <"$TTY" ) 2>/dev/null && ( : >"$TTY" ) 2>/dev/null; }

# out TEXT...: a line on the terminal the questions are asked on
out() { printf '%s\n' "$@" >"$TTY"; }

ui_pick() {
    UI=plain
    [ "$plain" -eq 1 ] && return 0
    case ${TERM:-dumb} in dumb|'') return 0 ;; esac
    if command -v whiptail >/dev/null 2>&1; then UI=whiptail
    elif command -v dialog >/dev/null 2>&1; then UI=dialog; fi
}

# tui ARGS: whiptail or dialog on the terminal, with its answer (written to stderr) on stdout. Cancel or Escape stops.
tui() {
    set +e
    # shellcheck disable=SC2094  # the terminal: drawn on and read from, as whiptail and dialog are meant to be
    ans=$("$UI" --backtitle 'Install' "$@" 2>&1 >"$TTY" <"$TTY")
    rc=$?
    set -e
    return $rc
}
cancelled() { [ "$UI" = plain ] || clear >"$TTY" 2>/dev/null || true; die "stopped: nothing was installed or changed"; }

# ask_menu TITLE TEXT DEFAULT TAG LABEL...: one of the tags, in $ans
ask_menu() {
    title=$1 text=$2 def=$3; shift 3
    if [ "$UI" != plain ]; then
        tui --title "$title" --default-item "$def" --menu "$text" 20 78 8 "$@" || cancelled
        return 0
    fi
    while :; do
        out '' "== $title ==" "$text"
        n=0; defn=1; tag=''; label=''
        i=1
        while [ $i -lt $# ]; do
            eval "tag=\${$i}; label=\${$((i + 1))}"
            n=$((n + 1))
            [ "$tag" = "$def" ] && defn=$n
            out "  $n) $label"
            i=$((i + 2))
        done
        printf 'Choose 1 to %s (Enter for %s): ' "$n" "$defn" >"$TTY"
        read -r reply <"$TTY" || die "no answer: the terminal closed"
        [ -n "$reply" ] || reply=$defn
        case $reply in *[!0-9]*) reply=0 ;; esac
        if [ "$reply" -ge 1 ] && [ "$reply" -le "$n" ]; then
            eval "ans=\${$((reply * 2 - 1))}"
            return 0
        fi
        out "Not one of the choices: type a number from 1 to $n."
    done
}

# ask_features TITLE TEXT ON: the features switched on, separated by spaces, in $ans (ON is the ones on at the start)
ask_features() {
    title=$1 text=$2 sel=$3
    if [ "$UI" != plain ]; then
        set --
        for f in $FEATURES; do
            st=off; case " $sel " in *" $f "*) st=on ;; esac
            [ "$UI" = dialog ] || st=$(echo "$st" | tr '[:lower:]' '[:upper:]')
            set -- "$@" "$f" "$(feature_label "$f"): $(feature_about "$f")" "$st"
        done
        tui --title "$title" --separate-output --checklist "$text" 22 78 10 "$@" || cancelled
        ans=$(printf '%s\n' "$ans" | tr -d '"' | tr '\n' ' ' | sed 's/^ *//; s/ *$//')
        return 0
    fi
    while :; do
        out '' "== $title ==" "$text"
        n=0
        for f in $FEATURES; do
            n=$((n + 1))
            st='off'; case " $sel " in *" $f "*) st='on ' ;; esac
            out "  $n) [$st] $(feature_label "$f"): $(feature_about "$f")"
        done
        printf 'Type the numbers to switch on or off, separated by spaces, or press Enter to keep these: ' >"$TTY"
        read -r reply <"$TTY" || die "no answer: the terminal closed"
        if [ -z "$reply" ]; then
            ans=$sel
            return 0
        fi
        for k in $reply; do
            case $k in *[!0-9]*) out "Not a number: $k"; continue ;; esac
            if [ "$k" -lt 1 ] || [ "$k" -gt "$n" ]; then out "Not one of the choices: $k"; continue; fi
            tag=$(echo "$FEATURES" | cut -d' ' -f"$k")
            case " $sel " in
                *" $tag "*) sel=$(echo " $sel " | sed "s/ $tag / /; s/^ *//; s/ *$//") ;;
                *) sel="${sel:+$sel }$tag" ;;
            esac
        done
    done
}

# ask_input TITLE TEXT DEFAULT [optional]: the answer in $ans (Enter keeps the default; for an optional answer, a dash clears it)
ask_input() {
    if [ "$UI" != plain ]; then
        tui --title "$1" --inputbox "$2" 12 78 "$3" || cancelled
        return 0
    fi
    out '' "== $1 ==" "$2"
    if [ -z "$3" ] && [ "${4:-}" = required ]; then printf 'Answer: ' >"$TTY"
    elif [ -z "$3" ]; then printf 'Answer (Enter for none): ' >"$TTY"
    elif [ "${4:-}" = optional ]; then printf 'Answer (Enter for %s, a dash for none): ' "$3" >"$TTY"
    else printf 'Answer (Enter for %s): ' "$3" >"$TTY"; fi
    read -r ans <"$TTY" || die "no answer: the terminal closed"
    [ -n "$ans" ] || ans=$3
    [ "$ans" != - ] || [ "${4:-}" != optional ] || ans=''
}

# ask_secret TITLE TEXT [WHAT]: typed without being shown, in $ans (WHAT names it in the plain question: Password by default)
ask_secret() {
    if [ "$UI" != plain ]; then
        tui --title "$1" --passwordbox "$2" 12 78 || cancelled
        return 0
    fi
    out '' "== $1 ==" "$2"
    trap 'stty echo <"$TTY" 2>/dev/null; exit 130' INT TERM
    stty -echo <"$TTY" 2>/dev/null || true     # before the question, so that nothing typed is shown
    printf '%s (not shown as you type): ' "${3:-Password}" >"$TTY"
    read -r ans <"$TTY" || ans=''
    stty echo <"$TTY" 2>/dev/null || true
    trap - INT TERM
    out ''
}

# ask_yes TITLE TEXT: true for yes (Enter is yes in the plain questions)
ask_yes() {
    if [ "$UI" != plain ]; then
        set +e
        # shellcheck disable=SC2094
        "$UI" --backtitle 'Install' --title "$1" --yesno "$2" 20 78 >"$TTY" <"$TTY" 2>&1
        rc=$?
        set -e
        [ $rc -eq 255 ] && cancelled
        return $rc
    fi
    while :; do
        out '' "== $1 ==" "$2"
        printf 'Yes or no (Enter for yes): ' >"$TTY"
        read -r reply <"$TTY" || die "no answer: the terminal closed"
        case $reply in ''|y|Y|yes|Yes|YES) return 0 ;; n|N|no|No|NO) return 1 ;; esac
        out 'Type y or n.'
    done
}

# tell TITLE TEXT: something to read, then on
tell() {
    if [ "$UI" != plain ]; then
        tui --title "$1" --msgbox "$2" 20 78 || true
        return 0
    fi
    out '' "== $1 ==" "$2"
}

step_location() {
    [ "${lxc_mode:-0}" -eq 0 ] || return 0                 # in a container: its own /opt/storageforge, or --dir
    while :; do
        ask_input 'Install location' "The folder to install into. It holds the code and the settings (.env); the data and images live in Docker's own volumes.${upgrade_dir:+ The installation found there is upgraded.}" "$dir"
        d=${ans:-$dir}
        # shellcheck disable=SC2088  # a ~ typed in the answer, which the shell has not expanded
        case $d in "~") d=$HOME ;; "~/"*) d=$HOME/${d#"~/"} ;; /*) ;; *) d=$(pwd)/$d ;; esac
        location_check "$d"
        case $loc_state in
            foreign) tell 'Install location' "$d is not empty and holds no installation. Pick an empty or new folder."; continue ;;
            unwritable) tell 'Install location' "$loc_why"; continue ;;
        esac
        if [ -n "$loc_low" ] && ! ask_yes 'Disk space' "$loc_low. Go on anyway?"; then continue; fi
        if [ "$loc_state" = upgrade ]; then
            ask_menu 'Install location' "$d already holds an installation." upgrade \
                upgrade 'Upgrade it, keeping its data and settings' other 'Pick another folder'
            [ "$ans" = upgrade ] || continue
            [ "$upgrade_dir" = "$d" ] || prefill "$d"
        else
            upgrade_dir=''
        fi
        dir=$d
        return 0
    done
}

# prefill DIR: the answers an installation already has, as the defaults
prefill() {
    upgrade_dir=$1
    e=$1/storageforge-indexer/.env
    [ -f "$e" ] || return 0
    v=$(grep '^STORAGEFORGE_HTTPS_PORT=' "$e" | tail -n 1 | cut -d= -f2); [ -z "$v" ] || port=$v
    grep -q '^STORAGEFORGE_HTTPS_BIND=127.0.0.1$' "$e" && localhost=1
    grep -q '^COMPOSE_FILE=.*postgres' "$e" && postgres=1
    v=$(env_get STORAGEFORGE_AUTH_DOMAIN "$e"); [ -z "$v" ] || [ -n "$auth_domain" ] || auth_domain=$v
    v=$(env_extra "$e"); [ -z "$v" ] || [ -n "$auth_domains" ] || auth_domains=$(domains_check "$v" 2>/dev/null || true)
    v=$(grep '^STORAGEFORGE_FEATURES=' "$e" | tail -n 1 | cut -d= -f2); [ -z "$v" ] || features=$(features_check "$v" 2>/dev/null || true)
    v=$(git -C "$1" symbolic-ref --short -q HEAD 2>/dev/null || true)
    case $v in main|mcp|proxy|mcp-proxy|sf-files) branch=$v ;; esac
    v=$(grep '^STORAGEFORGE_EDGE_DOMAIN=' "$e" | tail -n 1 | cut -d= -f2)
    if [ -n "$v" ]; then          # SF Edge's controller alone (--edge)
        edge=1; domain=$v
        v=$(grep '^STORAGEFORGE_EDGE_BIND=' "$e" | tail -n 1 | cut -d= -f2); [ -z "$v" ] || bind=$v
        v=$(grep '^STORAGEFORGE_EDGE_PORT=' "$e" | tail -n 1 | cut -d= -f2); [ -z "$v" ] || port=$v
    fi
    { [ "$ts" != join ] && ts_joined "$e"; } && ts=kept          # also over --no-tailscale: it stays joined
    return 0
}

step_edition() {
    if [ -n "$ref" ]; then return 0; fi
    def=release; [ -z "$branch" ] || def=$branch
    [ "$edge" -eq 0 ] || def=edge
    ask_menu 'Branch' 'Which edition to run. Each branch is main plus more; the release is the tested choice.' "$def" \
        release 'main, latest release: storage, network, backups, workloads, security' \
        main 'main, newest commit: the same, as it is being developed' \
        mcp 'mcp: main plus an MCP server for AI assistants (read-only)' \
        proxy 'proxy: main plus SF Edge, publishing services via an exit node' \
        mcp-proxy 'mcp-proxy: both the MCP server and SF Edge' \
        sf-files 'sf-files: main plus a file browser and editor for every managed host' \
        edge 'Edge controller only (standalone): SF Edge without StorageForge'
    edge=0
    case $ans in
        release) branch='' ;;
        edge) edge=1; [ "$branch" = mcp-proxy ] || branch=proxy ;;
        *) branch=$ans ;;
    esac
}

# SF Edge's controller alone: its domain and the address its page is published on (the port is step_network's)
step_edge() {
    [ "$edge" -eq 1 ] || return 0
    # what only the StorageForge stack takes, which an earlier pass through the questions may have set
    postgres=0; localhost=0; auto=0; features=''; display_name=''; logo=''; site_name=''; ts=''; ts_key=''; ts_keyfile=''; ts_host=''
    def=$domain
    if [ -z "$def" ]; then
        def=$(hostname -f 2>/dev/null || true)
        case $def in *.*) ;; *) def='' ;; esac
    fi
    while :; do
        ask_input 'Edge domain' "The name browsers reach SF Edge's page by, such as edge.example.net: a DNS record or a line in the hosts file has to lead it to this machine. The sign-in cookie is for it, so it is a name, not an address." "$def"
        if [ -z "$ans" ]; then tell 'Edge domain' 'SF Edge needs a name with a dot in it, such as edge.example.net.'; continue; fi
        if err=$(domain_check "$ans" 2>&1); then domain=$err; def=$err; break; fi
        tell 'Edge domain' "${err#error: }"
    done
    lan=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
    # SF Edge's own stack has no Tailscale container, but this machine may be on a tailnet: its address there (100.64.0.0/10)
    # is private, so its page can be published on it, for browsers on the tailnet only. Offered only when it is private: a
    # coordination server such as Headscale may give any range, a public one too, which the question below refuses
    tsa=$(tailnet_addr)
    [ -z "$tsa" ] || ! bind_public "$tsa" >/dev/null || tsa=''
    if [ -n "$tsa" ]; then
        def=local
        case ${bind:-127.0.0.1} in 127.0.0.1) ;; "$tsa") def=tailnet ;; *) def=other ;; esac
        ask_menu 'Edge address' "Where SF Edge's page is published. Its nodes never use it. A public address is refused: the page is never on the internet by default." "$def" \
            local '127.0.0.1: this machine only' \
            tailnet "$tsa: this machine's Tailscale address, for browsers on your tailnet" \
            other 'Another address of this machine, such as its LAN address'
        case $ans in
            local) bind=''; return 0 ;;
            tailnet) bind=$tsa; return 0 ;;
        esac
    fi
    while :; do
        ask_input 'Edge address' "The address of this machine SF Edge's page is published on. 127.0.0.1 is this machine only; for a browser elsewhere on your LAN, give this machine's LAN address${lan:+, such as $lan}; for your tailnet, its Tailscale (100.x) address. Its nodes never use it. A public address is refused: the page is never on the internet by default." "${bind:-127.0.0.1}"
        if ! err=$(bind_check "$ans" 2>&1); then tell 'Edge address' "${err#error: }"; continue; fi
        if why=$(bind_public "$ans") && [ "$edge_public" -eq 0 ]; then
            tell 'Edge address' "$ans is $why. SF Edge's page is never on the internet by default: give 127.0.0.1 or a LAN address of this machine. (Without questions, --edge --bind ADDR --edge-public publishes it there anyway.)"
            continue
        fi
        if [ "$ans" = 127.0.0.1 ] && [ -z "$bind" ]; then bind=''; else bind=$ans; fi
        break
    done
}

step_database() {
    [ "$edge" -eq 0 ] || return 0                    # the StorageForge stack's, not SF Edge's
    if [ -n "$upgrade_dir" ]; then return 0; fi       # an installation keeps its database
    def=sqlite; [ "$postgres" -eq 0 ] || def=postgres
    ask_menu 'Database' 'Where the index is kept.' "$def" \
        sqlite 'SQLite: one file, nothing more to run (most labs)' \
        postgres 'PostgreSQL: its own container, for many hosts and files'
    if [ "$ans" = postgres ]; then postgres=1; else postgres=0; fi
}

# ask_port TEXT DEFAULT: the port in $port, empty for the default
ask_port() {
    while :; do
        ask_input 'Port' "$1" "${port:-$2}"
        case $ans in ''|*[!0-9]*) tell 'Port' "Not a port number: $ans"; continue ;; esac
        if [ "$ans" -lt 1 ] || [ "$ans" -gt 65535 ]; then tell 'Port' 'A port is from 1 to 65535.'; continue; fi
        if [ "$ans" = "$2" ] && [ -z "$port" ]; then port=''; else port=$ans; fi
        return 0
    done
}

step_network() {
    if [ "$edge" -eq 1 ]; then
        ask_port "The port SF Edge's page is published on (HTTPS)." 8470
        return 0
    fi
    ask_port 'The port the web UI is published on (HTTPS).' 8443
    def=all; [ "$localhost" -eq 0 ] || def=localhost
    ask_menu 'Network' 'Who can open the web UI.' "$def" \
        all 'Every address of this machine: open it from your LAN' \
        localhost 'This machine only (127.0.0.1): a reverse proxy in front'
    if [ "$ans" = localhost ]; then localhost=1; else localhost=0; fi
}

# Tailscale: the stack's tailscale container joins the tailnet with an auth key, which goes into a file, never into .env. An
# installation that joined keeps its node in a volume, so it is not asked again (--tailscale-authkey-file joins it anew)
step_tailscale() {
    [ "$edge" -eq 0 ] || return 0                    # SF Edge's own stack has no Tailscale container: step_edge offers this machine's address
    if [ "$ts" = kept ]; then
        [ -z "$upgrade_dir" ] || return 0
        ts=''                                          # another folder was picked: a new installation
    fi
    def=no; { [ "$ts" = join ] || [ "$ts_yes" -eq 1 ]; } && def='join'
    ask_menu 'Tailscale' 'Put StorageForge on your tailnet too: hosts reached by their Tailscale address, and the web UI served at https://NAME.<your tailnet>.ts.net, where people sign in too once it has joined. It needs an auth key (Tailscale admin console, Settings, Keys) and MagicDNS and HTTPS certificates turned on there. The key is used once: the node is kept.' "$def" \
        no 'No: the LAN only (add it later: docs/install.md, Tailscale)' \
        join 'Join my tailnet with an auth key'
    if [ "$ans" != join ]; then ts=no; ts_key=''; ts_keyfile=''; ts_host=''; return 0; fi
    ts='join'
    while [ -z "$ts_key" ] && [ -z "$ts_keyfile" ]; do
        ask_secret 'Tailscale key' 'The auth key, tskey-auth-... It is never shown, and goes into a file only root may read, not into .env.' Key
        if err=$(ts_key_check "$ans" 2>&1); then ts_key=$ans; else tell 'Tailscale key' "${err#error: }"; fi
        ans=''
    done
    while :; do
        ask_input 'Tailnet name' 'The name StorageForge takes on your tailnet: letters, digits and hyphens.' "${ts_host:-storageforge}"
        if err=$(ts_host_check "$ans" 2>&1); then
            if [ "$ans" = storageforge ] && [ -z "$ts_host" ]; then ts_host=''; else ts_host=$ans; fi
            return 0
        fi
        tell 'Tailnet name' "${err#error: }"
    done
}

step_brand() {
    [ "$edge" -eq 0 ] || return 0                    # the StorageForge stack's, not SF Edge's
    if [ -n "$upgrade_dir" ]; then return 0; fi       # an installation changes them in Preferences → Name and logo
    ask_input 'Display name' 'The name every page shows for your lab or company. Optional: leave it empty for none.' "$display_name" optional
    display_name=$(printf '%s' "$ans" | cut -c1-64)
    while :; do
        ask_input 'Logo' 'An SVG or PNG file on this machine, at most 256 KiB, shown beside the name. Optional.' "$logo" optional
        [ -n "$ans" ] || { logo=''; break; }
        # shellcheck disable=SC2088
        case $ans in "~/"*) ans=$HOME/${ans#"~/"} ;; /*) ;; *) ans=$(pwd)/$ans ;; esac
        if err=$(logo_check "$ans" 2>&1); then logo=$ans; break; fi
        tell 'Logo' "${err#error: }"
    done
}

step_signin() {
    if [ "$edge" -eq 1 ]; then                       # SF Edge's controller: its own sign-in service, under its domain
        [ -n "$upgrade_dir" ] || ask_admin 'the sign-in service of SF Edge'
        return 0
    fi
    # the name people sign in at: asked of an upgrade too, as a version before the sign-in service had none
    def=$auth_domain; [ -n "$def" ] || def=$(default_domain)
    while :; do
        ask_input 'Sign-in name' "The name browsers open the web UI by, with a dot in it, such as sf.home.lan. People sign in at https://NAME:${port:-8443}, so your DNS, or the hosts file of each computer you browse from, must point it at this machine. It is put in the certificate too.${def:+ The default is the full name of this machine.}" "$def" required
        if [ -z "$ans" ]; then tell 'Sign-in name' "A name is needed: this machine's own name has no dot in it. Pick one your DNS or hosts files will give this machine, such as sf.home.lan."; continue; fi
        if got=$(domain_check "$ans" 2>&1); then auth_domain=$got; def=$got; break; fi
        tell 'Sign-in name' "${got#error: }"
    done
    def=$auth_domains; [ "$def" != none ] || def=''
    while :; do
        ask_input 'More sign-in names' 'More names people open the web UI by, on the same port, separated by commas, such as nas.example.org. Each has its own sign-in session, with the same accounts. Optional: leave it empty for none. The name on your tailnet is not given here: it is added once StorageForge has joined.' "$def" optional
        if [ -z "$ans" ]; then
            if [ -n "$auth_domains" ]; then auth_domains=none; fi      # the ones an installation had are taken away
            break
        fi
        if got=$(domains_check "$ans" 2>&1); then
            why=''; [ "$got" = none ] || why=$(names_clash "$auth_domain" "$got")
            if [ -z "$why" ]; then auth_domains=$got; break; fi
            tell 'More sign-in names' "$why."
        else
            tell 'More sign-in names' "${got#error: }"
        fi
        def=$ans
    done
    if [ -n "$upgrade_dir" ]; then return 0; fi       # an installation has its accounts
    ask_admin 'the sign-in service'
}

# ask_admin WHERE: the first admin's name, email and password (typed twice, never shown), or no name to make the admin after
ask_admin() {
    where=$1
    while :; do
        ask_input 'First admin' 'The name of the first admin account, such as admin. Leave it empty to make the admin yourself after.' "$admin_user" optional
        if [ -z "$ans" ]; then admin_user=''; admin_email=''; admin_pw=''; return 0; fi
        if err=$(name_check "$ans" 2>&1); then admin_user=$ans; break; fi
        tell 'First admin' "${err#error: }"
    done
    while :; do
        ask_input 'Email' "The admin's email, for $where. Optional." "$admin_email" optional
        if [ -z "$ans" ]; then admin_email=''; break; fi
        if err=$(email_check "$ans" 2>&1); then admin_email=$ans; break; fi
        tell 'Email' "${err#error: }"
    done
    [ -z "$admin_pw" ] || return 0
    while :; do
        ask_secret 'Password' "The password of $admin_user: 12 characters or more. Or leave it empty: the last steps then give an invite link where $admin_user chooses it."
        pw=$ans
        if [ -z "$pw" ]; then admin_pw=''; return 0; fi
        if ! err=$(password_check "$pw" 2>&1); then tell 'Password' "${err#error: }"; continue; fi
        ask_secret 'Password' 'The same password again.'
        if [ "$pw" = "$ans" ]; then admin_pw=$pw; pw=''; ans=''; return 0; fi
        tell 'Password' 'The two passwords differ. Type them again.'
    done
}

step_updates() {
    [ "$edge" -eq 0 ] || return 0                    # the StorageForge stack's, not SF Edge's
    def=off; [ "$auto" -eq 0 ] || def=on
    ask_menu 'Automatic updates' 'Install each new signed release of this branch by itself, checked each hour (a systemd timer).' "$def" \
        off 'Off: run this installer again to upgrade' \
        on 'On: install each signed release as it comes'
    if [ "$ans" = on ]; then auto=1; else auto=0; fi
}

step_features() {
    [ "$edge" -eq 0 ] || return 0                    # the StorageForge stack's, not SF Edge's
    sel=$features
    [ -n "$sel" ] || sel=$FEATURES_DEFAULT
    [ "$sel" != none ] || sel=''
    while :; do
        ask_features 'Features' 'The parts of the web UI to turn on. What is off is hidden and does not run; its data is kept. Change them any time in Admin, Features. Topology, Datacenter, hosts, scans, Security and Admin are always on.' "$sel"
        if got=$(features_check "${ans:-none}" 2>&1); then features=$got; return 0; fi
        tell 'Features' "${got#error: }"
        sel=$ans
    done
}

# the command that installs the same way with no questions (never the password)
reproduce() {
    cache_env=''
    [ "${prune_cache:-1}" = 1 ] || cache_env='STORAGEFORGE_PRUNE_BUILD_CACHE=0 '
    printf 'curl -fsSL %s | %ssh -s -- --non-interactive --dir %s' "$INSTALL_URL" "$cache_env" "$(q "$dir")"
    [ "$edge" -eq 0 ] || printf ' --edge'
    [ -z "$branch" ] || printf ' --branch %s' "$branch"
    [ -z "$ref" ] || printf ' --ref %s' "$(q "$ref")"
    [ "$postgres" -eq 0 ] || printf ' --postgres'
    [ "$localhost" -eq 0 ] || printf ' --localhost'
    [ -z "$port" ] || printf ' --port %s' "$port"
    [ -z "$domain" ] || printf ' --domain %s' "$(q "$domain")"
    [ -z "$bind" ] || printf ' --bind %s' "$(q "$bind")"
    [ "$edge_public" -eq 0 ] || printf ' --edge-public'
    [ -z "$auth_domain" ] || printf ' --auth-domain %s' "$(q "$auth_domain")"
    [ -z "${auth_domains:-}" ] || printf ' --auth-domains %s' "$(q "$auth_domains")"
    [ -z "$display_name" ] || printf ' --display-name %s' "$(q "$display_name")"
    [ -z "$logo" ] || printf ' --logo %s' "$(q "$logo")"
    [ -z "$site_name" ] || printf ' --site-name %s' "$(q "$site_name")"
    [ -z "$admin_user" ] || printf ' --admin-user %s' "$(q "$admin_user")"
    [ -z "$admin_email" ] || printf ' --admin-email %s' "$(q "$admin_email")"
    [ "$auto" -eq 0 ] || printf ' --auto-update'
    [ -z "${update_window:-}" ] || printf ' --update-window %s' "$update_window"
    [ -z "$features" ] || printf ' --features %s' "$(features_csv "$features")"
    if [ "$ts" = join ]; then
        [ -z "$ts_keyfile" ] || printf ' --tailscale-authkey-file %s' "$(q "$ts_keyfile")"
        [ -z "$ts_host" ] || printf ' --tailscale-hostname %s' "$(q "$ts_host")"
    fi
    [ "$start" -eq 1 ] || printf ' --no-start'
    if [ "${lxc_mode:-0}" -eq 1 ]; then
        printf ' --lxc'
        [ -z "${lxc_id:-}" ] || printf ' --lxc-id %s' "${lxc_id:-}"
        [ -z "${lxc_storage:-}" ] || printf ' --lxc-storage %s' "${lxc_storage:-}"
        [ -z "${lxc_bridge:-}" ] || printf ' --lxc-bridge %s' "${lxc_bridge:-}"
        [ -z "${lxc_ip:-}" ] || printf ' --lxc-ip %s' "${lxc_ip:-}"
        [ -z "${lxc_gw:-}" ] || printf ' --lxc-gw %s' "${lxc_gw:-}"
        [ -z "${lxc_cores:-}" ] || printf ' --lxc-cores %s' "${lxc_cores:-}"
        [ -z "${lxc_memory:-}" ] || printf ' --lxc-memory %s' "${lxc_memory:-}"
        [ -z "${lxc_disk:-}" ] || printf ' --lxc-disk %s' "${lxc_disk:-}"
        [ -z "${lxc_hostname:-}" ] || printf ' --lxc-hostname %s' "${lxc_hostname:-}"
        [ "${lxc_private:-}" != yes ] || printf ' --lxc-private'
        [ -z "${lxc_net:-}" ] || printf ' --lxc-private-net %s' "${lxc_net:-}"
    elif [ "${lxc:-}" = no ]; then
        printf ' --no-lxc'
    fi
    printf '\n'
}

summary() {
    on=''
    if [ "$features" != none ]; then
        for f in ${features:-$FEATURES}; do on="${on:+$on, }$(feature_label "$f")"; done
    fi
    edition="the latest release of main"
    [ -z "$branch" ] || edition="the newest commit of $branch"
    [ -z "$ref" ] || edition="$ref"
    db=SQLite; [ "$postgres" -eq 0 ] || db=PostgreSQL
    [ -z "$upgrade_dir" ] || db="$db (kept)"
    reach='every address of this machine'; [ "$localhost" -eq 0 ] || reach='this machine only (127.0.0.1)'
    upd=off; [ "$auto" -eq 0 ] || upd='on, each hour'
    admin=${admin_user:-'none now: you make it after'}
    [ -z "$upgrade_dir" ] || admin='the accounts there are kept'
    [ -z "$admin_email" ] || admin="$admin ($admin_email)"
    [ -z "$admin_user" ] || [ -n "$admin_pw" ] || [ -n "$upgrade_dir" ] || admin="$admin, who chooses a password through an invite link (on a version with invites; else the last steps say how to make it)"
    what=Install; [ -z "$upgrade_dir" ] || what=Upgrade
    if [ "$edge" -eq 1 ]; then
        pwnote=''
        [ -z "$admin_user" ] || pwnote="
(with the admin's password in STORAGEFORGE_ADMIN_PASSWORD: it is never shown here)"
        ea="${admin_user:-none now: you make it after}${admin_email:+ ($admin_email)}"
        [ -z "$upgrade_dir" ] || ea='the accounts there are kept'
        where="${bind:-127.0.0.1}, port ${port:-8470}"
        case ${bind:-127.0.0.1} in 127.0.0.1|::1) where="$where, this machine only" ;; esac
        cat <<EOF
$what into:     $dir
Edition:        SF Edge's controller alone, $edition
Edge domain:    $domain
Edge page:      $where
First admin:    $ea

To install this way again without questions:
$(reproduce)$pwnote
EOF
        return 0
    fi
    tsn=no
    case $ts in
        join) tsn="joins your tailnet as ${ts_host:-storageforge}" ;;
        kept) tsn='kept: it joined before (to leave it: docs/install.md, Tailscale)' ;;
    esac
    more_names=''
    case ${auth_domains:-} in ''|none) ;; *) more_names=", and $(printf '%s' "$auth_domains" | sed 's/,/, /g')" ;; esac
    case $ts in join|kept) [ -z "$auth_domain" ] || more_names="$more_names, and the name on your tailnet (with a version that signs in there)" ;; esac
    pwnote=''
    [ -z "$admin_user" ] || [ -z "$admin_pw" ] || pwnote="
(with the admin's password in STORAGEFORGE_ADMIN_PASSWORD: it is never shown here)"
    [ "$ts" != join ] || [ -n "$ts_keyfile" ] || pwnote="$pwnote
(with the Tailscale key in STORAGEFORGE_TS_AUTHKEY or --tailscale-authkey-file FILE: it is never shown here)"
    where=$dir
    [ "${lxc_mode:-0}" -eq 0 ] || where="$dir, in a new LXC container on this Proxmox VE host (or the one made before)"
    cat <<EOF
$what into:     $where
Edition:        $edition
Database:       $db
Web UI:         port ${port:-8443}, $reach
Tailscale:      $tsn
Sign-in name:   ${auth_domain:-none}$more_names
Display name:   ${display_name:-none}${logo:+, logo $logo}
First admin:    $admin
Auto updates:   $upd
Features on:    ${on:-none (only the parts that are always on)}

To install this way again without questions:
$(reproduce)$pwnote
EOF
}

wizard() {
    ui_pick
    upgrade_dir=''
    [ ! -d "$dir/.git" ] || prefill "$dir"
    [ "$UI" = plain ] && out 'StorageForge installer. Each question has its answer already chosen: press Enter to keep it.' \
        'Nothing is changed until you confirm at the end. Press Ctrl+C to stop at any time.'
    while :; do
        for step in $WIZARD_STEPS; do
            "step_$step"
        done
        text=$(summary)
        if [ "$UI" = plain ]; then
            out '' '== Summary ==' "$text"
            ask_menu 'Confirm' 'Install with these choices?' install \
                install 'Install now' change 'Change the answers' quit 'Stop, changing nothing'
        else
            if [ "$UI" = dialog ]; then set -- --yes-label Install --no-label Change; else set -- --yes-button Install --no-button Change; fi
            if tui --title 'Summary' "$@" --yesno "$text" 24 78; then ans=install
            elif [ "$rc" -eq 255 ]; then cancelled
            else ans=change; fi
        fi
        case $ans in
            install) break ;;
            quit) cancelled ;;
        esac
    done
    step_answers
    [ "$UI" = plain ] || clear >"$TTY" 2>/dev/null || true
    printf '%s\n' "To install this way again without questions:" "  $(reproduce)"
    [ -z "$answers_out" ] || printf '%s\n' "Or with the answers written to $answers_out:" \
        "  curl -fsSL $INSTALL_URL | sh -s -- --answers $(q "$answers_out") --non-interactive"
}

# step_answers: the answers written to a file, for --answers, when one is named
step_answers() {
    while :; do
        q_text='To install this way again, here or on another machine, the answers can be written to a file for --answers (no password or key goes in it). A file to write them to. Optional.'
        # asked after Install was chosen: Cancel or Escape here means no file, not stopping the install
        if [ "$UI" = plain ]; then ask_input 'Answers file' "$q_text" '' optional
        else tui --title 'Answers file' --inputbox "$q_text" 12 78 '' || return 0; fi
        [ -n "$ans" ] || return 0
        # shellcheck disable=SC2088  # a ~ typed in the answer
        case $ans in "~/"*) ans=$HOME/${ans#"~/"} ;; /*) ;; *) ans=$(pwd)/$ans ;; esac
        if [ -e "$ans" ]; then tell 'Answers file' "$ans exists already: name another file."; continue; fi
        if [ ! -d "$(dirname "$ans")" ] || [ ! -w "$(dirname "$ans")" ]; then tell 'Answers file' "cannot write to $(dirname "$ans")"; continue; fi
        write_answers "$ans"
        answers_out=$ans
        return 0
    done
}

main "$@"
