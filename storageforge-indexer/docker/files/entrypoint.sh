#!/bin/sh
# SF Files' container (docker-compose.files.yml): makes what is missing of its data folder, keys, certificates and database, and the
# sign-in service's configuration from STORAGEFORGE_FILES_DOMAIN and STORAGEFORGE_FILES_PORT (a rerun keeps every key and
# certificate); starts its own virus scanner (freshclam, then clamd on a Unix socket in /tmp, never on a network); then serves the page
# and its API over TLS. With arguments it runs storageforge-files with them instead:
#   docker compose -f docker-compose.files.yml exec files storageforge-files host add nas --address 192.0.2.10 --host-key '…'
set -eu
umask 077
if [ "$#" -gt 0 ]; then
  exec storageforge-files "$@"
fi
storageforge-files init
SIGS=${STORAGEFORGE_FILES_CLAMAV_DB:-/var/lib/storageforge-files-clamav}
STAGE=${STORAGEFORGE_FILES_STAGING:-/var/lib/storageforge-files-staging}
mkdir -p /tmp/clamd "$SIGS" "$STAGE/clamtmp"
cat > /tmp/clamd/freshclam.conf <<CONF
DatabaseDirectory $SIGS
DatabaseMirror ${STORAGEFORGE_FILES_CLAMAV_MIRROR:-database.clamav.net}
Foreground no
Checks 12
CONF
cat > /tmp/clamd/clamd.conf <<CONF
LocalSocket /tmp/clamd/clamd.sock
LocalSocketMode 600
DatabaseDirectory $SIGS
TemporaryDirectory $STAGE/clamtmp
Foreground no
StreamMaxLength 2000M
MaxFileSize 2000M
MaxScanSize 4000M
AlertExceedsMax yes
AlertEncrypted yes
AlertBrokenExecutables yes
CONF
# the signatures first (a scan with none fails closed anyway), then freshclam keeps them new and clamd scans
freshclam --config-file=/tmp/clamd/freshclam.conf --stdout || echo 'freshclam: no signatures yet; every upload waits in quarantine' >&2
freshclam --config-file=/tmp/clamd/freshclam.conf --daemon || true
clamd --config-file=/tmp/clamd/clamd.conf || echo 'clamd did not start: every upload is quarantined until it does' >&2
export STORAGEFORGE_FILES_CLAMD=/tmp/clamd/clamd.sock STORAGEFORGE_FILES_STAGING="$STAGE"
exec storageforge-files serve --listen "${STORAGEFORGE_FILES_LISTEN:-0.0.0.0:8480}"
