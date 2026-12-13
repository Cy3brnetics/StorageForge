#!/bin/sh
# SF Files' container (docker-compose.files.yml): makes what is missing of its data folder, keys, certificates and database, and the
# sign-in service's configuration from STORAGEFORGE_FILES_DOMAIN and STORAGEFORGE_FILES_PORT (a rerun keeps every key and
# certificate); then serves the page and its API over TLS. Uploads are scanned by the scanner container (scanner.sh), through the
# socket in /run/clamd. With arguments it runs storageforge-files with them instead:
#   docker compose -f docker-compose.files.yml exec files storageforge-files host add nas --address 192.0.2.10 --host-key '…'
set -eu
umask 077
if [ "$#" -gt 0 ]; then
  exec storageforge-files "$@"
fi
storageforge-files init
STAGE=${STORAGEFORGE_FILES_STAGING:-/var/lib/storageforge-files-staging}
mkdir -p "$STAGE"
export STORAGEFORGE_FILES_CLAMD=/run/clamd/clamd.sock STORAGEFORGE_FILES_STAGING="$STAGE"
exec storageforge-files serve --listen "${STORAGEFORGE_FILES_LISTEN:-0.0.0.0:8480}"
