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
# install, which branch, the database, the network, a display name and logo, the sign-in name and the first admin, automatic updates and which
# features to turn on. It shows a summary and the command that installs the same way without questions, and changes nothing
# until you confirm. It uses whiptail or dialog when one is installed, and plain numbered questions otherwise (or with --plain,
# which also suits a screen reader). Give any option, or --non-interactive, and it asks nothing, as before.
#
# --edge installs SF Edge's controller alone (docker-compose.edge.yml), without the rest of StorageForge: its page and API over
# TLS behind a reverse proxy, and Authelia for the sign-in. Installing SF Edge from StorageForge is the preferred way; this is the
# way without it (docs/edge-standalone.md). It runs the proxy branch unless you name another. The questions offer it as an
# edition, "Edge controller only".
#
# Licensed under the Apache License, version 2.0. Read it before you run it: curl -fsSL <url> -o install.sh && less install.sh
set -eu

REPO_URL=${STORAGEFORGE_REPO:-https://github.com/Cy3brnetics/StorageForge.git}
INSTALL_URL=https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh
TTY=${STORAGEFORGE_TTY:-/dev/tty}       # where the questions are asked; only tests set another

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
  --no-start           clone and configure, but do not build or start
  --auto-update        also install a systemd timer that installs each new signed release of this branch
                       (main, or the --branch you name), checked against the release key in the repository
  --features LIST      the features to turn on, separated by commas; the rest are off (default: all on). Also
                       "all" or "none". They are: backups (needs moves), moves, schedule, planner, workloads,
                       toolbox (needs workloads), network, sfnet, hostlogs, agent. Change them later in Admin → Features
  --display-name NAME  the name the web UI shows for your lab or company (white label; none by default)
  --logo FILE          an SVG or PNG logo for the web UI, at most 256 KiB
  --site-name NAME     the site's own name (default: the display name), set with the display name and logo
  --admin-user NAME    make the first admin with this name; the password is read from $STORAGEFORGE_ADMIN_PASSWORD
                       (12 characters or more), or asked for when the installer asks questions
  --admin-email EMAIL  the first admin's email, for the sign-in service when this version has one
  --edge               install only SF Edge's controller (alias SFProxy), not the StorageForge stack; it runs the proxy
                       branch unless --branch or --ref says otherwise
  --domain NAME        with --edge: the name browsers reach it by (default this machine's full name, when it has a dot);
                       the sign-in cookie is for it, so it has to be a name, not an address
  --bind ADDR          with --edge: publish its page on this address (default 127.0.0.1, this machine only; use the LAN
                       address for a browser elsewhere). --port sets its port (default 8470). Its nodes never use it: they
                       reach it over the edge network, which its link joins by calling out to each exit. A public address
                       (anything but a private, loopback, CGNAT, link-local or ULA one, and 0.0.0.0 or ::) is refused
  --edge-public        with --edge --bind: allow a public address after all. The page is then on the internet, guarded only
                       by its sign-in: it is never there by default (docs/edge-standalone.md)
  --interactive        ask, with your options as the answers already chosen (needs a terminal)
  --non-interactive    ask nothing, even in a terminal
  --plain              ask in plain numbered questions, not whiptail or dialog (good with a screen reader)
  -h, --help           show this help

With no options, in a terminal, it asks for each of these and shows the command that installs the same way.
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

main() {
    dir=''; branch=''; ref=''; postgres=0; localhost=0; port=''; start=1; auto=0
    features=''; display_name=''; logo=''; site_name=''; admin_user=''; admin_email=''; admin_pw=''; auth_domain=''
    edge=0; bind=''; domain=''; edge_public=0
    interactive=''; plain=0; nopts=0
    while [ $# -gt 0 ]; do
        case $1 in
            --interactive) interactive=1; shift; continue ;;
            --non-interactive) interactive=0; shift; continue ;;
            --plain) plain=1; shift; continue ;;
        esac
        nopts=$((nopts + 1))
        case $1 in
            --dir) [ $# -ge 2 ] || die "--dir needs a value"; dir=$2; shift 2 ;;
            --branch) [ $# -ge 2 ] || die "--branch needs a value"; branch=$2; shift 2 ;;
            --ref) [ $# -ge 2 ] || die "--ref needs a value"; ref=$2; shift 2 ;;
            --postgres) postgres=1; shift ;;
            --localhost) localhost=1; shift ;;
            --port) [ $# -ge 2 ] || die "--port needs a value"; port=$2; shift 2 ;;
            --auth-domain) [ $# -ge 2 ] || die "--auth-domain needs a value"; auth_domain=$(domain_check "$2") || exit 1; shift 2 ;;
            --no-start) start=0; shift ;;
            --auto-update) auto=1; shift ;;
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
            -h|--help) usage; exit 0 ;;
            *) usage >&2; die "unknown option: $1" ;;
        esac
    done
    [ -n "$branch" ] && [ -n "$ref" ] && die "give --branch or --ref, not both"
    case $branch in ''|main|mcp|proxy|mcp-proxy|sf-files) ;; *) die "unknown branch '$branch': main, mcp, proxy, mcp-proxy or sf-files" ;; esac
    case $port in ''|*[!0-9]*) [ -z "$port" ] || die "--port takes a number" ;; esac
    if [ -n "$port" ] && { [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; }; then die "--port takes a number from 1 to 65535"; fi
    if [ "$edge" -eq 1 ]; then
        [ "$postgres" -eq 0 ] || die "--postgres is for the StorageForge stack: SF Edge keeps its own SQLite database"
        [ "$localhost" -eq 0 ] || [ -z "$bind" ] || die "give --localhost or --bind, not both"
        [ "$auto" -eq 0 ] || die "--auto-update is for the StorageForge stack: upgrade SF Edge by running this again with --edge"
        [ -z "$features$display_name$logo$site_name$admin_user$admin_email" ] || \
            die "--features, --display-name, --logo, --site-name, --admin-user and --admin-email are for the StorageForge stack: SF Edge's first admin is made after (the last steps say how)"
        [ -z "$domain" ] || domain=$(domain_check "$domain") || exit 1
        if [ -n "$bind" ]; then
            bind_check "$bind" || exit 1
            if why=$(bind_public "$bind"); then
                [ "$edge_public" -eq 1 ] || die "--bind $bind is $why: SF Edge's page is never on the internet by default. Give a LAN address, or add --edge-public if you mean it"
                warn "--edge-public: SF Edge's page is published on $bind, $why, guarded only by its sign-in. Keep a firewall in front of it (docs/edge-standalone.md)"
            fi
        fi
        [ -n "$branch" ] || [ -n "$ref" ] || branch=proxy
    else
        [ -z "$bind" ] || die "--bind is for --edge; the StorageForge stack takes --localhost"
        [ -z "$domain" ] || die "--domain is for --edge"
        [ "$edge_public" -eq 0 ] || die "--edge-public is for --edge --bind"
    fi
    [ -z "$logo" ] || logo_check "$logo" || exit 1
    [ -z "$admin_user" ] || name_check "$admin_user" || exit 1
    [ -z "$admin_email" ] || email_check "$admin_email" || exit 1
    case ${#display_name} in 6[5-9]|[7-9][0-9]|[1-9][0-9][0-9]*) die "--display-name is at most 64 characters" ;; esac
    admin_pw=${STORAGEFORGE_ADMIN_PASSWORD:-}

    [ "$(uname -s)" = Linux ] || die "StorageForge runs on Linux. This is $(uname -s)."
    if [ -z "$dir" ]; then
        if [ "$(id -u)" -eq 0 ]; then dir=/opt/storageforge; else dir=$HOME/storageforge; fi
    fi

    # ── ask, or not ──────────────────────────────────────────────────────────────────────────────────────────────────────
    # With no options, in a terminal: ask. Options mean a script, which runs as it always has.
    if [ -z "$interactive" ]; then
        interactive=0
        [ "$nopts" -eq 0 ] && [ -t 1 ] && tty_ok && interactive=1
    fi
    if [ "$interactive" -eq 1 ]; then
        tty_ok || die "--interactive needs a terminal to ask in; give the options instead (install.sh --help)"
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

    if [ "$interactive" -eq 1 ]; then
        wizard
    else
        location_check "$dir"
        case $loc_state in
            foreign) die "$dir exists and is not a StorageForge checkout. Pick another folder with --dir." ;;
            unwritable) die "$loc_why" ;;
        esac
        [ -z "$loc_low" ] || warn "$loc_low"
        [ -n "$admin_user" ] && [ -z "$admin_pw" ] && warn "--admin-user without STORAGEFORGE_ADMIN_PASSWORD: make the admin yourself after (the last steps say how)"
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
    if [ -n "$auth_domain" ] && { [ "$needs_auth" -eq 1 ] || [ -n "$auth_given" ]; }; then
        set_env STORAGEFORGE_AUTH_DOMAIN "$auth_domain"
        names=$(env_get STORAGEFORGE_TLS_NAMES "$env")
        case ",$(printf '%s' "$names" | tr ' ' ','),"  in
            *",$auth_domain,"*) ;;
            *) set_env STORAGEFORGE_TLS_NAMES "${names:+$names,}$auth_domain" ;;
        esac
        [ "$needs_auth" -eq 0 ] || say "People sign in at https://$auth_domain (STORAGEFORGE_AUTH_DOMAIN)"
    fi

    auto_note=''
    [ "$auto" -eq 0 ] || auto_update

    if [ "$start" -eq 0 ]; then
        say "Ready in $app. Start it with: cd $app && docker compose up -d --build"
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
        [ "$i" -le 60 ] || die "it did not become healthy within 5 minutes. See: cd $app && docker compose logs"
        sleep 5
    done

    addr=$(hostname -I 2>/dev/null | awk '{print $1}')
    [ "$localhost" -eq 1 ] && addr=127.0.0.1
    https_port=$(env_get STORAGEFORGE_HTTPS_PORT "$env"); https_port=${https_port:-8443}
    url="https://${addr:-<this machine>}:$https_port"
    sudo_prefix=''; [ "$DOCKER" = docker ] || sudo_prefix='sudo '
    # An upgrade into the sign-in service: while it has no accounts, the web UI's are moved in (and a run that stopped half way
    # is caught up, whatever the version checked out before)
    moved_in=0
    if [ "$needs_auth" -eq 1 ] && [ "$upgrading" -eq 1 ] && [ "$(sfx authelia user list --json 2>/dev/null | tr -d ' \n')" = '[]' ]; then
        moved_in=1
    fi
    open_step="3. Open $url"
    if [ "$needs_auth" -eq 1 ]; then
        url="https://$auth_domain"; [ "$https_port" = 443 ] || url="$url:$https_port"
        open_step="3. Open $url
   Your DNS, or the hosts file of each computer you browse from, must point $auth_domain at this machine${addr:+ ($addr)}.
   Sign in, then register a second factor: an authenticator app or a security key. The portal asks for a one-time code
   to confirm it is you, which it writes on this machine. Read it with:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia codes
"
        if [ "$moved_in" -eq 1 ]; then
            open_step="$open_step
   The certificate was made before and does not name $auth_domain, so browsers warn about the name. To make a new
   one that does (docs/operations.md, Certificates):

     cd $app && ${sudo_prefix}docker compose run --rm --no-deps --entrypoint sh init-secrets -c 'rm -f /secrets/proxy/tls_cert /secrets/proxy/tls_key'
     cd $app && ${sudo_prefix}docker compose up -d
"
        fi
    fi

    # ── what was chosen that the running app has to be told ──────────────────────────────────────────────────────────────
    if [ "$needs_auth" -eq 0 ]; then
        admin_step="2. Make the first admin:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index user add admin"
    elif [ "$upgrading" -eq 1 ] && [ "$moved_in" -eq 0 ]; then
        admin_step="2. The accounts in the sign-in service are kept."
    else
        admin_step="2. Make the first admin, in the sign-in service:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index authelia user add admin --role admin --email you@example.org"
    fi
    first_run
    [ "$moved_in" -eq 0 ] || move_accounts

    cat <<EOF

StorageForge $target is running in $app

1. Copy the vault secret somewhere that is not this machine, such as a password manager.
   Without it the vault's SSH keys can't be read, and backups never hold it:

     cd $app && ${sudo_prefix}docker compose exec storageforge cat /run/sf-secrets/vault_secret

$admin_step

$open_step
   The certificate is self-signed. Before you accept it, compare its fingerprint with:

     cd $app && ${sudo_prefix}docker compose logs init-secrets | grep -i fingerprint

Next: scan your first host (docs/install.md, section 3). To upgrade later, run this installer again.$auto_note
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

    if [ "$start" -eq 0 ]; then
        say "Ready in $app. Start it with: cd $app && ${sudo_prefix}docker compose -f docker-compose.edge.yml up -d --build"
        return 0
    fi

    say "Building and starting SF Edge's controller (the first build takes a few minutes)"
    cd "$app"
    $compose up -d --build

    say "Waiting for it to be healthy"
    i=0
    until $compose exec -T edge storageforge-edge healthcheck >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -le 60 ] || die "it did not become healthy within 5 minutes. See: cd $app && docker compose -f docker-compose.edge.yml logs"
        sleep 5
    done

    fingerprint=$($compose exec -T edge storageforge-edge tls show | sed -n 's/^SHA-256 *//p' | tr -d '\r')
    exec_edge="cd $app && ${sudo_prefix}docker compose -f docker-compose.edge.yml exec edge storageforge-edge"
    if [ -n "$($compose exec -T edge storageforge-edge authelia user list --json 2>/dev/null | tr -d '[:space:][]')" ]; then
        admin="2. There is a user already: sign in with that account."
    else
        admin="2. Make the first admin, a user of the sign-in service (Authelia), in the edge-admins group. It asks for the password:

     $exec_edge authelia user add NAME --role admin

   Until that user exists the sign-in service restarts over and over; it comes up by itself after it.
   Then sign in and register a second factor (an authenticator app or a security key): every page asks for one. The
   one-time code the portal asks for at registration is written on this machine, not mailed:

     $exec_edge authelia codes"
    fi
    reach=''
    [ "$addr" = 127.0.0.1 ] && reach="
   Its page is published on this machine only. For a browser elsewhere, run this installer again with
   --edge --bind <this machine's LAN address>."

    cat <<EOF

SF Edge's controller ($target) is running in $app, published on $addr:$port

1. Open $url$reach
   $domain has to lead to $addr: a DNS record, or a line in the hosts file of each machine that opens it.
   The certificate is self-signed. Before you accept it, compare its SHA-256 fingerprint with:

     $fingerprint

$admin

3. Once you have signed in, make a backup and keep it off this machine (docs/edge-standalone.md, "Backup"). Then enrol exits
   and sites with one-time tokens (the Tokens tab). To upgrade later, run this installer again with --edge.

SF Edge is built, not lab-tested yet. StorageForge comes with no warranty (Apache License 2.0, sections 7 and 8).
EOF
}

# --auto-update: docker/update/storageforge-update as a systemd service and hourly timer, for this folder and channel. It installs
# only a newer release tag of the channel, signed by a key in docker/update/release_signers (docs/operations.md, "Updates").
auto_update() {
    units=${STORAGEFORGE_UNIT_DIR:-/etc/systemd/system}
    command -v systemctl >/dev/null 2>&1 || die "--auto-update needs systemd (systemctl is missing)"
    [ "$DOCKER" = docker ] || die "--auto-update runs Docker as the account that installed it, and yours reaches Docker only through sudo. Add it to the docker group, or run this as root."
    signers=$app/docker/update/release_signers
    [ -r "$signers" ] || die "$signers is missing: $target has no release signers, so no update could be checked. Use a newer release or branch."
    SUDO=''
    if [ ! -w "$units" ]; then
        if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO=sudo; else die "cannot write to $units: run this as root"; fi
    fi
    say "Installing automatic updates of the $channel releases ($units/storageforge-update.timer)"
    unit=$(mktemp)
    cat > "$unit" <<UNIT
# Installs the newest signed $channel release in $app (install.sh --auto-update). docs/operations.md "Updates".
[Unit]
Description=Install the newest release ($channel)
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
User=$(id -un)
Environment=STORAGEFORGE_DIR=$app
Environment=STORAGEFORGE_UPDATE_CHANNEL=$channel
Environment=STORAGEFORGE_UPDATE_SIGNERS=$signers
ExecStart=$app/docker/update/storageforge-update apply
UNIT
    $SUDO install -m 644 "$unit" "$units/storageforge-update.service"
    rm -f "$unit"
    $SUDO install -m 644 "$app/docker/update/storageforge-update.timer" "$units/storageforge-update.timer"
    $SUDO systemctl daemon-reload
    if [ "$start" -eq 1 ]; then
        $SUDO systemctl enable --now storageforge-update.timer
        auto_note="
Automatic updates are on: each hour, a newer signed $channel release is installed. Turn them off with:
  ${SUDO:+$SUDO }systemctl disable --now storageforge-update.timer"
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
# default_domain: this machine's full name, when it is one domain_check takes; else nothing
default_domain() {
    domain_check "$(hostname -f 2>/dev/null || true)" 2>/dev/null || true
}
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
    if [ -z "$admin_pw" ]; then
        if [ "$needs_auth" -eq 1 ]; then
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

# move_accounts: an upgrade from a version with the web UI's own sign-in moves its accounts into the sign-in service (authelia
# migrate), then restarts the service. The web UI kept scrypt hashes, which the sign-in service cannot read: those accounts get a
# password nothing matches until an admin sets one, and they are listed with the command for it. Security keys cannot move.
move_accounts() {
    say "Moving the accounts into the sign-in service (authelia migrate)"
    if ! got=$(sfx authelia migrate --json); then
        warn "the accounts could not be moved. Move them yourself: cd $app && docker compose exec storageforge storageforge-index authelia migrate"
        return 0
    fi
    moved=$(printf '%s\n' "$got" | json_list moved)
    relock=$(printf '%s\n' "$got" | json_list needs_password)
    nogroup=$(printf '%s\n' "$got" | awk '/"no_group":/ { on = 1 } on && /"username":/ { gsub(/[ ",]/, ""); sub(/username:/, ""); print } on && /^  \]/ { exit }' | tr '\n' ' ' | sed 's/ $//; s/ /, /g')
    $DOCKER compose restart authelia >/dev/null || warn "the sign-in service could not be restarted: cd $app && docker compose restart authelia"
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

# ── the questions ────────────────────────────────────────────────────────────────────────────────────────────────────────
# Each step is a function step_NAME, asked in the order of WIZARD_STEPS. A branch with more to ask (the proxy branch's --edge)
# adds its step to the list and a function, and nothing else changes. When the edition is the edge controller alone, step_edge asks
# its domain and address, step_network only its port, and the steps of the StorageForge stack ask nothing.
WIZARD_STEPS='location edition edge database network brand signin updates features'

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

# ask_secret TITLE TEXT: typed without being shown, in $ans
ask_secret() {
    if [ "$UI" != plain ]; then
        tui --title "$1" --passwordbox "$2" 12 78 || cancelled
        return 0
    fi
    out '' "== $1 ==" "$2"
    trap 'stty echo <"$TTY" 2>/dev/null; exit 130' INT TERM
    stty -echo <"$TTY" 2>/dev/null || true     # before the question, so that nothing typed is shown
    printf 'Password (not shown as you type): ' >"$TTY"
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
    v=$(grep '^STORAGEFORGE_FEATURES=' "$e" | tail -n 1 | cut -d= -f2); [ -z "$v" ] || features=$(features_check "$v" 2>/dev/null || true)
    v=$(git -C "$1" symbolic-ref --short -q HEAD 2>/dev/null || true)
    case $v in main|mcp|proxy|mcp-proxy|sf-files) branch=$v ;; esac
    v=$(grep '^STORAGEFORGE_EDGE_DOMAIN=' "$e" | tail -n 1 | cut -d= -f2)
    if [ -n "$v" ]; then          # SF Edge's controller alone (--edge)
        edge=1; domain=$v
        v=$(grep '^STORAGEFORGE_EDGE_BIND=' "$e" | tail -n 1 | cut -d= -f2); [ -z "$v" ] || bind=$v
        v=$(grep '^STORAGEFORGE_EDGE_PORT=' "$e" | tail -n 1 | cut -d= -f2); [ -z "$v" ] || port=$v
    fi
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
    postgres=0; localhost=0; auto=0; features=''; display_name=''; logo=''; site_name=''; admin_user=''; admin_email=''; admin_pw=''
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
    while :; do
        ask_input 'Edge address' "The address of this machine SF Edge's page is published on. 127.0.0.1 is this machine only; for a browser elsewhere on your LAN, give this machine's LAN address${lan:+, such as $lan}. Its nodes never use it. A public address is refused: the page is never on the internet by default." "${bind:-127.0.0.1}"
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
    [ "$edge" -eq 0 ] || return 0                    # the StorageForge stack's, not SF Edge's
    # the name people sign in at: asked of an upgrade too, as a version before the sign-in service had none
    def=$auth_domain; [ -n "$def" ] || def=$(default_domain)
    while :; do
        ask_input 'Sign-in name' "The name browsers open the web UI by, with a dot in it, such as sf.home.lan. People sign in at https://NAME:${port:-8443}, so your DNS, or the hosts file of each computer you browse from, must point it at this machine. It is put in the certificate too.${def:+ The default is the full name of this machine.}" "$def" required
        if [ -z "$ans" ]; then tell 'Sign-in name' "A name is needed: this machine's own name has no dot in it. Pick one your DNS or hosts files will give this machine, such as sf.home.lan."; continue; fi
        if got=$(domain_check "$ans" 2>&1); then auth_domain=$got; def=$got; break; fi
        tell 'Sign-in name' "${got#error: }"
    done
    if [ -n "$upgrade_dir" ]; then return 0; fi       # an installation has its accounts
    while :; do
        ask_input 'First admin' 'The name of the first admin account, such as admin. Leave it empty to make the admin yourself after.' "$admin_user" optional
        if [ -z "$ans" ]; then admin_user=''; admin_email=''; admin_pw=''; return 0; fi
        if err=$(name_check "$ans" 2>&1); then admin_user=$ans; break; fi
        tell 'First admin' "${err#error: }"
    done
    while :; do
        ask_input 'Email' 'The admin'"'"'s email, for the sign-in service. Optional.' "$admin_email" optional
        if [ -z "$ans" ]; then admin_email=''; break; fi
        if err=$(email_check "$ans" 2>&1); then admin_email=$ans; break; fi
        tell 'Email' "${err#error: }"
    done
    [ -z "$admin_pw" ] || return 0
    while :; do
        ask_secret 'Password' "The password of $admin_user: 12 characters or more."
        pw=$ans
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
    printf 'curl -fsSL %s | sh -s -- --non-interactive --dir %s' "$INSTALL_URL" "$(q "$dir")"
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
    [ -z "$display_name" ] || printf ' --display-name %s' "$(q "$display_name")"
    [ -z "$logo" ] || printf ' --logo %s' "$(q "$logo")"
    [ -z "$site_name" ] || printf ' --site-name %s' "$(q "$site_name")"
    [ -z "$admin_user" ] || printf ' --admin-user %s' "$(q "$admin_user")"
    [ -z "$admin_email" ] || printf ' --admin-email %s' "$(q "$admin_email")"
    [ "$auto" -eq 0 ] || printf ' --auto-update'
    [ -z "$features" ] || printf ' --features %s' "$(features_csv "$features")"
    [ "$start" -eq 1 ] || printf ' --no-start'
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
    what=Install; [ -z "$upgrade_dir" ] || what=Upgrade
    if [ "$edge" -eq 1 ]; then
        where="${bind:-127.0.0.1}, port ${port:-8470}"
        case ${bind:-127.0.0.1} in 127.0.0.1|::1) where="$where, this machine only" ;; esac
        cat <<EOF
$what into:     $dir
Edition:        SF Edge's controller alone, $edition
Edge domain:    $domain
Edge page:      $where

To install this way again without questions:
$(reproduce)
EOF
        return 0
    fi
    pwnote=''
    [ -z "$admin_user" ] || pwnote="
(with the admin's password in STORAGEFORGE_ADMIN_PASSWORD: it is never shown here)"
    cat <<EOF
$what into:     $dir
Edition:        $edition
Database:       $db
Web UI:         port ${port:-8443}, $reach
Sign-in name:   ${auth_domain:-none}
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
    [ "$UI" = plain ] || clear >"$TTY" 2>/dev/null || true
    printf '%s\n' "To install this way again without questions:" "  $(reproduce)"
}

main "$@"
