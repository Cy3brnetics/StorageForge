#!/bin/sh
# The edge controller's container (docker-compose.edge.yml): makes its data folder, keys and database the first time, a rerun
# changes nothing, then serves the API. The key never leaves the volume.
set -eu
umask 077
storageforge-edge init
exec storageforge-edge serve --listen "${STORAGEFORGE_EDGE_LISTEN:-0.0.0.0:8470}"
