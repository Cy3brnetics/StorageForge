#!/bin/sh
# SF Files' container (docker-compose.files.yml): makes what is missing of its data folder, keys, certificates and database, and the
# sign-in service's configuration from STORAGEFORGE_FILES_DOMAIN and STORAGEFORGE_FILES_PORT (a rerun keeps every key and
# certificate), then serves the page and its API over TLS. With arguments it runs storageforge-files with them instead:
#   docker compose -f docker-compose.files.yml exec files storageforge-files host add nas --address 192.0.2.10 --host-key '…'
set -eu
umask 077
if [ "$#" -gt 0 ]; then
  exec storageforge-files "$@"
fi
storageforge-files init
exec storageforge-files serve --listen "${STORAGEFORGE_FILES_LISTEN:-0.0.0.0:8480}"
