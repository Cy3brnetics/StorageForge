#!/bin/sh
# The site connector's container (docker/edge-site/compose.yml). With no arguments it runs the connector: its firewall locked down
# first, then it joins once with its one-time token (STORAGEFORGE_EDGE_TOKEN, or the file STORAGEFORGE_EDGE_TOKEN_FILE names) and
# pulls its signed bundles for ever. With arguments it runs storageforge-edge-site with them instead:
#   docker compose -f docker/edge-site/compose.yml exec site storageforge-edge-site status
set -eu
umask 077
if [ "$#" -gt 0 ]; then
  exec storageforge-edge-site "$@"
fi
exec storageforge-edge-site run
