#!/bin/sh
# The exit's container (docker/edge-exit/compose.yml). With no arguments it runs the exit: its firewall locked down first, then it
# joins once with its one-time token (STORAGEFORGE_EDGE_TOKEN, or the file STORAGEFORGE_EDGE_TOKEN_FILE names), starts nginx and
# pulls its signed bundles for ever. With arguments it runs storageforge-edge-exit with them instead:
#   docker compose -f docker/edge-exit/compose.yml exec exit storageforge-edge-exit status
set -eu
# Nothing is made readable to others by default: what nginx's workers, NSD and Authelia read, the exit gives its group and mode
# itself, after making it.
umask 077
if [ "$#" -gt 0 ]; then
  exec storageforge-edge-exit "$@"
fi
exec storageforge-edge-exit run
