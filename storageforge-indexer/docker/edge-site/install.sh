#!/bin/sh
# Build the site connector locally. Pass Compose options such as -f compose.dns.yml.
#
#   ./install.sh [--auto-update [--update-window HH:MM-HH:MM]] [-f compose.dns.yml]
#
# --auto-update also installs a systemd service and hourly timer, storageforge-site-update, that runs the same signed-release
# updater as the StorageForge stack (docker/update/storageforge-update, as the role site): it installs each newer release of the
# branch this clone has checked out (or of the release tag it is at), only one signed by a key in docker/update/release_signers,
# never one newer than the release the edge controller runs, and goes back when the new one is not healthy. --update-window keeps
# it to those hours. The compose files given here are the ones it updates. docs/edge-exit.md, "Updates".
set -eu
cd "$(dirname "$0")"
auto=0; window=''
while [ $# -gt 0 ]; do
    case $1 in
        --auto-update) auto=1; shift ;;
        --update-window) [ $# -ge 2 ] || { echo "--update-window needs a value" >&2; exit 1; }; window=$2; shift 2 ;;
        *) break ;;
    esac
done
if [ -n "$window" ]; then
    [ "$auto" -eq 1 ] || { echo "--update-window is for --auto-update" >&2; exit 1; }
    printf '%s' "$window" | grep -Eqx '([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]' || \
        { echo "--update-window is HH:MM-HH:MM, such as 03:00-05:00, not $window" >&2; exit 1; }
fi
# the compose files, relative to the installation's folder (two up), for the updater
files=docker/edge-site/compose.yml
prev=''
for a in "$@"; do
    if [ "$prev" = -f ]; then
        case $a in /*|*..*) echo "-f $a: give a compose file beside this one" >&2; exit 1 ;; esac
        [ "$a" = compose.yml ] || files="$files:docker/edge-site/$a"
    fi
    prev=$a
done

docker compose -f compose.yml "$@" up -d --build --wait
attempt=0
until docker compose -f compose.yml "$@" exec -T site storageforge-edge-site status >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 60 ]; then
        echo "Site connector did not report status. Check docker compose logs site." >&2
        exit 1
    fi
    sleep 5
done
if [ "${STORAGEFORGE_PRUNE_BUILD_CACHE:-1}" = 1 ]; then
    docker builder prune -f || echo "warning: Docker could not prune the build cache" >&2
fi
[ "$auto" -eq 1 ] || exit 0

app=$(cd ../.. && pwd)
command -v systemctl >/dev/null 2>&1 || { echo "--auto-update needs systemd (systemctl is missing)" >&2; exit 1; }
git -C "$app" rev-parse --git-dir >/dev/null 2>&1 || { echo "--auto-update needs the git clone this was started from: $app is not one" >&2; exit 1; }
grep -q STORAGEFORGE_UPDATE_ROLE "$app/docker/update/storageforge-update" || { echo "this release's updater cannot update a site connector" >&2; exit 1; }
units=${STORAGEFORGE_UNIT_DIR:-/etc/systemd/system}
SUDO=''
if [ ! -w "$units" ]; then
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO=sudo; else echo "cannot write to $units: run this as root" >&2; exit 1; fi
fi
unit=$(mktemp)
cat > "$unit" <<UNIT
# Installs the newest signed release of this clone's branch in $app, as an SF Edge site connector (docker/edge-site/install.sh
# --auto-update). Never one newer than the edge controller's. docs/edge-exit.md "Updates".
[Unit]
Description=Install the newest release (SF Edge site)
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
User=$(id -un)
Environment=STORAGEFORGE_DIR=$app
Environment=STORAGEFORGE_UPDATE_ROLE=site
Environment=STORAGEFORGE_UPDATE_COMPOSE_FILES=$files
Environment=STORAGEFORGE_UPDATE_SIGNERS=$app/docker/update/release_signers
Environment=STORAGEFORGE_PRUNE_BUILD_CACHE=${STORAGEFORGE_PRUNE_BUILD_CACHE:-1}
UNIT
[ -z "$window" ] || printf 'Environment=STORAGEFORGE_UPDATE_WINDOW=%s\n' "$window" >> "$unit"
printf 'ExecStart=%s/docker/update/storageforge-update apply\n' "$app" >> "$unit"
$SUDO install -m 644 "$unit" "$units/storageforge-site-update.service"
rm -f "$unit"
timer=$app/docker/update/storageforge-edge-update.timer
[ -r "$timer" ] || timer=$app/docker/update/storageforge-update.timer
$SUDO install -m 644 "$timer" "$units/storageforge-site-update.timer"
$SUDO systemctl daemon-reload
$SUDO systemctl enable --now storageforge-site-update.timer
echo "Automatic updates are on: each hour${window:+ between ${window%-*} and ${window#*-}}, a newer signed release this site's edge controller runs already. Turn them off with:"
echo "  ${SUDO:+$SUDO }systemctl disable --now storageforge-site-update.timer"
