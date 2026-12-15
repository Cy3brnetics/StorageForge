#!/bin/sh
# StorageForge container entrypoint: validate the environment, migrate, unlock the vault, then exec.
#   docker run … storageforge serve          → API + UI
#   docker run … storageforge vault list     → any storageforge-index subcommand
#   docker run … storageforge sh             → anything else is exec'd as-is
set -eu
umask 077

log() { printf 'entrypoint: %s\n' "$*" >&2; }
die() { log "error: $*"; exit 64; }

DATA=${STORAGEFORGE_DATA_DIR:-/app/data}
RUNTIME=${STORAGEFORGE_RUNTIME_DIR:-/run/storageforge}
IMPORT_DIR=${STORAGEFORGE_IMPORT_DIR:-/run/secrets/ssh-import}
[ $# -gt 0 ] || set -- serve

# every storageforge-index subcommand (tests/test_consistency.py fails when one is missing)
case "${1:-serve}" in
  remote|scan|search|changes|dupes|clamav|folders|access|crypto|moves|copies|archive|tasks|git|shares|agent|plan|deploy|jobs|schedule|docker|backup|restore|reset|site|features|prune|rotate|hosts|config|vm|cloudinit|clone|\
  export-markdown|report|vault|audit|log|hostlogs|graph|canvas|blueprint|migrate|serve|healthcheck|user|platforms|sfnet|operator-device|toolbox|authelia|breakglass|tls|setup|-*) ;;
  *) exec "$@" ;;
esac
# the subcommand, past the global options (--db takes a value); none for --version or --help
cmd= skip=0 db=
for a in "$@"; do
  if [ "$skip" = 1 ]; then skip=0; db=$a; continue; fi
  case $a in --db) skip=1 ;; --db=*) db=${a#--db=} ;; -*) ;; *) cmd=$a; break ;; esac
done

# 1. privileges: never root, no setuid escalation possible
[ "$(id -u)" -ne 0 ] || die "refusing to run as root; run with --user 10001:10001"

# 2. secrets: from env or *_FILE (Docker/compose secrets). Values are never printed.
length_of() {  # $1 = variable name; prints the secret length without exposing it
  eval "v=\${$1:-}"; eval "f=\${$1_FILE:-}"
  if [ -n "$v" ]; then printf %s "$v" | wc -c
  elif [ -n "$f" ]; then [ -r "$f" ] || die "$1_FILE=$f is not readable by uid $(id -u): see the init-secrets service's log (docker compose logs init-secrets)"; tr -d '\r\n' < "$f" | wc -c
  else echo 0; fi
}
# With the key enclave and its starter apart (docker-compose.enclave.yml) this container is given no vault secret: the starter
# hands it to the enclave, and the vault is made and checked there (docs/security.md, "Key enclave").
apart=0
if [ "${STORAGEFORGE_VAULT_SECRET_APART:-0}" = 1 ]; then
  [ -n "${STORAGEFORGE_ENCLAVE:-}" ] || die "STORAGEFORGE_VAULT_SECRET_APART=1 needs the key enclave: set STORAGEFORGE_ENCLAVE"
  [ "$(length_of STORAGEFORGE_VAULT_SECRET)" = 0 ] \
    || die "STORAGEFORGE_VAULT_SECRET_APART=1 says this container is not given the vault secret, and it is: take the secret out, or unset STORAGEFORGE_VAULT_SECRET_APART"
  apart=1
else
  [ "$(length_of STORAGEFORGE_VAULT_SECRET)" -ge 32 ] \
    || die "set STORAGEFORGE_VAULT_SECRET or STORAGEFORGE_VAULT_SECRET_FILE (≥ 32 characters; openssl rand -base64 48)"
fi
if [ "$cmd" = serve ]; then
  [ "$(length_of STORAGEFORGE_SESSION_SECRET)" -ge 32 ] \
    || die "set STORAGEFORGE_SESSION_SECRET or STORAGEFORGE_SESSION_SECRET_FILE (≥ 32 characters; openssl rand -base64 48)"
fi

# 3. persistent data: writable, owned by us, private
[ -d "$DATA" ] && [ -w "$DATA" ] || die "$DATA must be a volume writable by uid $(id -u)"
[ "$(stat -c %u "$DATA")" = "$(id -u)" ] || die "$DATA is owned by uid $(stat -c %u "$DATA"); expected $(id -u)"
chmod 0700 "$DATA"
# SQLite sorts big scan diffs in temp files; the 64 MiB /tmp tmpfs is far too small for millions of rows
mkdir -p "$DATA/home" "$DATA/ssh" "$DATA/tmp"
chmod 0700 "$DATA/home" "$DATA/ssh" "$DATA/tmp"
for f in "$DATA"/index.db "$DATA"/index.db-wal "$DATA"/index.db-shm "$DATA"/ssh/known_hosts; do
  [ -e "$f" ] && chmod 0600 "$f"
done

# 4. runtime dir for ephemeral ssh-agent sockets: must be memory-backed and private
[ -d "$RUNTIME" ] && [ -w "$RUNTIME" ] || die "$RUNTIME must exist and be writable (mount a tmpfs there)"
fstype=$(awk -v d="$RUNTIME" '$2 == d { t = $3 } END { print t }' /proc/mounts)
case "$fstype" in
  tmpfs|ramfs) ;;
  *) [ "${STORAGEFORGE_ALLOW_DISK_RUNTIME:-0}" = 1 ] \
       || die "$RUNTIME is '${fstype:-not a mount}', not tmpfs. Mount one: --tmpfs $RUNTIME:mode=0700,uid=10001" ;;
esac
chmod 0700 "$RUNTIME"
find "$RUNTIME" -mindepth 1 -maxdepth 1 -name 'agent-*' -exec rm -rf {} + 2>/dev/null || true

# A restore replaces the database: migrating it, creating a vault in it or importing keys into it first would fail on
# the damaged database it is meant to replace, or be thrown away with an empty one. The next start migrates the
# restored database and checks that the vault secret unlocks it.
if [ "$cmd" = restore ] || [ "$cmd" = reset ]; then
  log "$cmd: data=$DATA"
  exec storageforge-index "$@"
fi

# The starter hands the vault secret to the enclave a running server started, and makes the vault where the database has none.
# The server migrates the schema and the starter waits for its enclave, so it neither migrates nor opens the vault here.
if [ "$cmd" = vault ]; then
  case " $* " in *" vault starter "*) log "starter: data=$DATA"; exec storageforge-index "$@" ;; esac
fi

# 5. schema, then the vault (creates it on first start, verifies the secret afterwards)
storageforge-index ${db:+--db "$db"} migrate >&2
if [ "$apart" = 1 ]; then
  log "no vault secret here: the starter hands it to the key enclave, or a person types it on the Keys page"
  IMPORT_DIR=    # keys are imported by a command that holds the secret: docker compose run --rm admin vault import-dir
else
  storageforge-index ${db:+--db "$db"} vault init >&2 || die "the vault secret does not unlock the existing vault"
fi

# 6. optional one-shot key import from a read-only mount (file name = key name)
if [ -d "$IMPORT_DIR" ] && ! { [ -r "$IMPORT_DIR" ] && [ -x "$IMPORT_DIR" ]; }; then
  log "warning: $IMPORT_DIR is not readable by uid $(id -u) (groups $(id -G)): no keys imported. On the host: chmod 0750 keys, chmod 0640 keys/*, and set STORAGEFORGE_SECRETS_GID to the group of keys/ if it is not 1000"
elif [ -d "$IMPORT_DIR" ] && [ -n "$(ls -A "$IMPORT_DIR" 2>/dev/null)" ]; then
  if touch "$IMPORT_DIR/.rw-probe" 2>/dev/null; then
    rm -f "$IMPORT_DIR/.rw-probe"; log "warning: $IMPORT_DIR is writable; mount it read-only (:ro)"
  fi
  storageforge-index ${db:+--db "$db"} vault import-dir "$IMPORT_DIR" >&2 || log "warning: some keys in $IMPORT_DIR were not imported"
fi

# 7. the sign-in service's configuration (authelia.py): written again at each start from STORAGEFORGE_AUTH_DOMAIN, the extra names in
# STORAGEFORGE_AUTH_DOMAINS and the tailnet's STORAGEFORGE_TS_DOMAIN, so a changed name or group mapping takes; its secrets, certificate
# and users stay. The authelia container starts once this one is healthy.
if [ "$cmd" = serve ] && [ -n "${STORAGEFORGE_AUTH_DOMAIN:-}" ]; then
  storageforge-index ${db:+--db "$db"} authelia init --domain "$STORAGEFORGE_AUTH_DOMAIN" --port "${STORAGEFORGE_HTTPS_PORT:-8443}" \
      --also "${STORAGEFORGE_AUTH_DOMAINS:-}" --tailnet "${STORAGEFORGE_TS_DOMAIN:-}" >&2 \
    || die "the sign-in service could not be configured for STORAGEFORGE_AUTH_DOMAIN=$STORAGEFORGE_AUTH_DOMAIN STORAGEFORGE_AUTH_DOMAINS=${STORAGEFORGE_AUTH_DOMAINS:-} STORAGEFORGE_TS_DOMAIN=${STORAGEFORGE_TS_DOMAIN:-}"
fi

# 8. optional: the MCP server's streamable HTTP endpoint in this container, beside the web app, with this container's database, vault
#    secret and known_hosts (docker-compose.mcp.yml, docs/mcp.md). Unset, nothing starts. Bearer tokens only. It is started again if
#    it stops, and it goes when the container does: tini reaps it.
if [ "$cmd" = serve ] && [ -n "${STORAGEFORGE_MCP_LISTEN:-}" ]; then
  if python -c 'import mcp' 2>/dev/null; then
    log "MCP endpoint: http://$STORAGEFORGE_MCP_LISTEN/mcp, bearer tokens only"
    ( while :; do storageforge-mcp ${db:+--db "$db"} http >&2 || true; log "the MCP endpoint stopped: starting it again in 30 s"; sleep 30; done ) &
  else
    log "warning: STORAGEFORGE_MCP_LISTEN is set, and this image has no MCP SDK: build it with EXTRAS=mcp (docs/mcp.md). No MCP endpoint."
  fi
fi

log "ready: data=$DATA runtime=$RUNTIME ($fstype)"
exec storageforge-index "$@"
