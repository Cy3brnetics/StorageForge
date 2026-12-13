#!/bin/sh
# SF Files' virus scanner (docker-compose.files.yml, service scanner): freshclam keeps the signatures new, clamd scans what SF Files
# streams to it over /run/clamd/clamd.sock, a volume only the two containers share. It runs as its own user and holds nothing of SF
# Files': no data, no keys, no staged file. Without signatures clamd does not start, and SF Files then refuses every upload (fail closed).
set -eu
limit=${STORAGEFORGE_FILES_SCAN_MOST_MB:-2000}
case "$limit" in
    0*|*[!0-9]*|?????*) limit=0 ;;
esac
if [ "$limit" -lt 1 ] || [ "$limit" -gt 2000 ]; then
    echo 'STORAGEFORGE_FILES_SCAN_MOST_MB must be 1 to 2000 MiB' >&2
    exit 64
fi
umask 007
mkdir -p /tmp/clamd
cat > /tmp/clamd/freshclam.conf <<CONF
DatabaseDirectory /var/lib/clamav
DatabaseMirror ${STORAGEFORGE_FILES_CLAMAV_MIRROR:-database.clamav.net}
Foreground yes
Checks 12
CONF
cat > /tmp/clamd/clamd.conf <<CONF
LocalSocket /run/clamd/clamd.sock
LocalSocketMode 660
DatabaseDirectory /var/lib/clamav
TemporaryDirectory /tmp
Foreground yes
StreamMaxLength ${limit}M
MaxFileSize ${limit}M
MaxScanSize 4000M
MaxThreads 1
AlertExceedsMax yes
AlertEncrypted yes
AlertBrokenExecutables yes
CONF
freshclam --config-file=/tmp/clamd/freshclam.conf --stdout || echo 'freshclam: no signatures yet; every upload is quarantined until there are' >&2
freshclam --config-file=/tmp/clamd/freshclam.conf --daemon --foreground=false || true
exec clamd --config-file=/tmp/clamd/clamd.conf
