#!/bin/sh
# The edge controller's container (docker-compose.edge.yml): makes what is missing of its data folder, keys, certificates and
# database, and the sign-in service's configuration from STORAGEFORGE_EDGE_DOMAIN and STORAGEFORGE_EDGE_PORT (a rerun keeps every key
# and certificate), then serves the page and the API over TLS. The keys never leave their volumes.
# With arguments it runs storageforge-edge with them instead, for what needs the controller stopped:
#   docker compose -f docker-compose.edge.yml run --rm -v "$PWD/edge.age:/edge.age:ro" edge restore /edge.age
set -eu
umask 077
if [ "$#" -gt 0 ]; then
  exec storageforge-edge "$@"
fi
storageforge-edge init
exec storageforge-edge serve --listen "${STORAGEFORGE_EDGE_LISTEN:-0.0.0.0:8470}"
