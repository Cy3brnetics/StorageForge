#!/bin/sh
# Build the site connector locally. Pass Compose options such as -f compose.dns.yml.
set -eu
cd "$(dirname "$0")"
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
