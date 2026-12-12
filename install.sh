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
# --edge installs SF Edge's controller alone (docker-compose.edge.yml), without the rest of StorageForge: its page and API over
# TLS behind a reverse proxy, and Authelia for the sign-in. Installing SF Edge from StorageForge is the preferred way; this is the
# way without it (docs/edge-standalone.md). It runs the proxy branch unless you name another.
#
# Licensed under the Apache License, version 2.0. Read it before you run it: curl -fsSL <url> -o install.sh && less install.sh
set -eu

REPO_URL=${STORAGEFORGE_REPO:-https://github.com/Cy3brnetics/StorageForge.git}

usage() {
    cat <<'EOF'
Usage: install.sh [options]

  --dir DIR        where to clone (default: /opt/storageforge as root, ~/storageforge otherwise)
  --branch NAME    run a branch instead of the latest release: main, mcp, proxy or mcp-proxy
  --ref REF        run this tag or commit instead of the latest release
  --postgres       use PostgreSQL instead of SQLite (adds a PostgreSQL container)
  --localhost      publish the web UI on 127.0.0.1 only, for a reverse proxy in front
  --port PORT      publish the web UI on this port (default 8443)
  --no-start       clone and configure, but do not build or start
  --edge           install only SF Edge's controller (alias SFProxy), not the StorageForge stack; it runs the proxy branch
                   unless --branch or --ref says otherwise
  --domain NAME    with --edge: the name browsers reach it by (default this machine's full name, when it has a dot);
                   the sign-in cookie is for it, so it has to be a name, not an address
  --bind ADDR      with --edge: publish its page on this address (default 127.0.0.1, this machine only; use the LAN
                   address for a browser elsewhere). --port sets its port (default 8470). Its nodes never use it: they
                   reach it over the edge network, which its link joins by calling out to each exit
  --auto-update    also install a systemd timer that installs each new signed release of this branch
                   (main, or the --branch you name), checked against the release key in the repository
  -h, --help       show this help

Run it again at any time to upgrade to the newest release, or the newest commit of the branch.
EOF
}

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

main() {
    dir=''; branch=''; ref=''; postgres=0; localhost=0; port=''; start=1; edge=0; bind=''; domain=''; auto=0
    while [ $# -gt 0 ]; do
        case $1 in
            --dir) [ $# -ge 2 ] || die "--dir needs a value"; dir=$2; shift 2 ;;
            --branch) [ $# -ge 2 ] || die "--branch needs a value"; branch=$2; shift 2 ;;
            --ref) [ $# -ge 2 ] || die "--ref needs a value"; ref=$2; shift 2 ;;
            --postgres) postgres=1; shift ;;
            --localhost) localhost=1; shift ;;
            --port) [ $# -ge 2 ] || die "--port needs a value"; port=$2; shift 2 ;;
            --no-start) start=0; shift ;;
            --edge) edge=1; shift ;;
            --bind) [ $# -ge 2 ] || die "--bind needs a value"; bind=$2; shift 2 ;;
            --domain) [ $# -ge 2 ] || die "--domain needs a value"; domain=$2; shift 2 ;;
            --auto-update) auto=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) usage >&2; die "unknown option: $1" ;;
        esac
    done
    [ -n "$branch" ] && [ -n "$ref" ] && die "give --branch or --ref, not both"
    case $branch in ''|main|mcp|proxy|mcp-proxy) ;; *) die "unknown branch '$branch': main, mcp, proxy or mcp-proxy" ;; esac
    case $port in ''|*[!0-9]*) [ -z "$port" ] || die "--port takes a number" ;; esac
    if [ "$edge" -eq 1 ]; then
        [ "$postgres" -eq 0 ] || die "--postgres is for the StorageForge stack: SF Edge keeps its own SQLite database"
        [ "$localhost" -eq 0 ] || [ -z "$bind" ] || die "give --localhost or --bind, not both"
        case $bind in ''|*[!0-9a-fA-F.:]*) [ -z "$bind" ] || die "--bind takes an IP address (such as 192.0.2.10, 0.0.0.0 or 127.0.0.1)" ;; esac
        case $domain in ''|*[!a-zA-Z0-9.-]*|*.|.*) [ -z "$domain" ] || die "--domain takes a name such as edge.example.net" ;;
                        *.*) ;; *) die "--domain takes a name with a dot in it, such as edge.example.net" ;; esac
        case ${domain##*.} in [a-zA-Z]*|'') ;; *) die "--domain takes a name, not an address: such as edge.example.net" ;; esac
        [ -n "$branch" ] || [ -n "$ref" ] || branch=proxy
    else
        [ -z "$bind" ] || die "--bind is for --edge; the StorageForge stack takes --localhost"
        [ -z "$domain" ] || die "--domain is for --edge"
    fi

    [ "$(uname -s)" = Linux ] || die "StorageForge runs on Linux. This is $(uname -s)."
    if [ -z "$dir" ]; then
        if [ "$(id -u)" -eq 0 ]; then dir=/opt/storageforge; else dir=$HOME/storageforge; fi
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

    # ── the code ─────────────────────────────────────────────────────────────────────────────────────────────────────────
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
        case $target in v*-mcp-proxy) channel=mcp-proxy ;; v*-mcp) channel=mcp ;; v*-proxy) channel=proxy ;; esac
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
    url="https://${addr:-<this machine>}:$(grep '^STORAGEFORGE_HTTPS_PORT=' "$env" | tail -n 1 | cut -d= -f2 | grep . || echo 8443)"
    sudo_prefix=''; [ "$DOCKER" = docker ] || sudo_prefix='sudo '

    cat <<EOF

StorageForge $target is running in $app

1. Copy the vault secret somewhere that is not this machine, such as a password manager.
   Without it the vault's SSH keys can't be read, and backups never hold it:

     cd $app && ${sudo_prefix}docker compose exec storageforge cat /run/sf-secrets/vault_secret

2. Make the first admin:

     cd $app && ${sudo_prefix}docker compose exec storageforge storageforge-index user add admin

3. Open $url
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

main "$@"
