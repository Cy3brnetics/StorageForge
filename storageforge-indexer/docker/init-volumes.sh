#!/bin/sh
# One-shot compose service (init-secrets): fills the secret volumes on first deploy, so a stack manager with no shell
# on the host can deploy the repo as it is. Runs at deploy time, not build time: a secret made in the Dockerfile would
# be in the image's layers, and the same in every container made from it.
#   /secrets/app    uid 10001: vault_secret, session_secret, proxy_auth, tls_cert
#   /secrets/proxy  uid 101:   tls_cert, tls_key, proxy_auth.conf (the line that sends proxy_auth to the app), signin_names.conf,
#                              signin_tail.conf and signin_else.conf (the names people sign in by on the published listener and on
#                              the tailscale container's, and where everything else is sent)
#   /secrets/vault  uid 10001: vault_secret, only with docker-compose.enclave.yml (then it is not in /secrets/app)
#   /secrets/authelia, /secrets/authelia-tls, /secrets/breakglass  uid 10001: owned here, filled by the app
# Existing files are never overwritten. A missing one comes from /seed (./secrets, made by docker/init-secrets.sh) when
# it is there, and is generated otherwise.
set -eu
umask 077
APP=/secrets/app PROXY=/secrets/proxy SEED=/seed

log() { printf 'init-secrets: %s\n' "$*" >&2; }

# only with docker-compose.remote.yml: what the app writes and the tunnel reads, and what the tunnel keeps and shows the app
if [ -d /secrets/tunnel-keys ]; then
  chown 10001:10001 /secrets/tunnel-keys; chmod 0755 /secrets/tunnel-keys
  chown -R 10002:10002 /secrets/tunnel-host; chmod 0755 /secrets/tunnel-host
fi
# only with docker-compose.sfnet.yml: what the app writes and the link reads, what the link writes and the app reads, and the
# folder of the link's private key, which the app never mounts
if [ -d /secrets/sfnet-want ]; then
  chown 10001:10001 /secrets/sfnet-want; chmod 0755 /secrets/sfnet-want
  chown 0:0 /secrets/sfnet-state /secrets/sfnet-keys; chmod 0755 /secrets/sfnet-state; chmod 0700 /secrets/sfnet-keys
fi
# the sign-in service's volumes: written by the app (uid 10001, authelia init), read by the authelia container (the same uid) and,
# for the internal certificate alone, by the proxy; the break-glass socket's folder, the app's alone
if [ -d /secrets/authelia ]; then
  chown 10001:10001 /secrets/authelia /secrets/authelia-tls /secrets/breakglass
  chmod 0700 /secrets/authelia /secrets/breakglass; chmod 0755 /secrets/authelia-tls
fi
new_secret() { openssl rand -base64 48 | tr -d '\n'; }

# only with docker-compose.enclave.yml: the vault secret has a volume of its own, which the server's container does not mount.
# The starter hands it to the key enclave from there. One that is still beside the other secrets moves, and is removed there.
VAULT=$APP
if [ -d /secrets/vault ]; then
  VAULT=/secrets/vault
  if [ -s "$APP/vault_secret" ] && [ ! -s "$VAULT/vault_secret" ]; then
    cp "$APP/vault_secret" "$VAULT/vault_secret"; log "vault_secret moved to its own volume: the server no longer holds it"
  elif [ -s "$APP/vault_secret" ] && [ "$(cat "$APP/vault_secret")" != "$(cat "$VAULT/vault_secret")" ]; then
    # two different secrets: removing the one in sf-secrets would lose it unseen, and which of them opens the vault is not for this script to guess
    log "error: sf-secrets and sf-vault-secret hold different vault secrets. Keep the one that opens the vault in the sf-vault-secret volume (./secrets/vault_secret has it too, if you saved it), delete the other, then start again"; exit 64
  fi
  rm -f "$APP/vault_secret"
fi
if [ ! -s "$VAULT/vault_secret" ]; then
  if [ -s "$SEED/vault_secret" ]; then
    cp "$SEED/vault_secret" "$VAULT/vault_secret"; log "vault_secret copied from ./secrets"
  elif [ -e /app/data/index.db ]; then
    # a new secret could not unlock this vault, and would hide that the real one is what is missing
    log "error: sf-data has a database but no vault secret was found. Put the original in ./secrets/vault_secret (a stack that ran with docker-compose.enclave.yml has it in the sf-vault-secret volume)"; exit 64
  else
    new_secret > "$VAULT/vault_secret"; log "vault_secret created. Back it up: without it the vault cannot be decrypted"
  fi
fi
# After a reset, ./secrets/vault_secret is the old client's: their keys, for anyone with their archive
if { [ -e "$APP/reset_at" ] || [ -e "$VAULT/reset_at" ]; } && [ -s "$SEED/vault_secret" ] && [ "$(cat "$SEED/vault_secret")" != "$(cat "$VAULT/vault_secret")" ]; then
  log "error: ./secrets/vault_secret is the secret from before the reset. Delete it (the archive has a copy), then start again"; exit 64
fi
if [ ! -s "$APP/session_secret" ]; then
  if [ -s "$SEED/session_secret" ]; then cp "$SEED/session_secret" "$APP/session_secret"
  else new_secret > "$APP/session_secret"; fi
fi
# The proxy's secret (storageforge_index/identity.py): nginx sends it to the app as X-SF-Proxy-Auth on every request it passes on,
# and the app believes the sign-in's identity headers only with it, besides only from the proxy's address. Made once, here: an
# installation from before it gets one at its first deploy of this release, with no step of its own. The app reads it in sf-secrets
# (uid 10001, 0400); nginx reads the line that sets the header in sf-tls (uid 101, 0400), written again at each deploy from the app's
# copy, so the two never differ. No other container mounts either volume.
if [ ! -s "$APP/proxy_auth" ]; then
  new_secret > "$APP/proxy_auth"; log "proxy_auth created: the proxy proves itself to the app with it"
fi
printf 'proxy_set_header X-SF-Proxy-Auth "%s";\n' "$(tr -d '\r\n' < "$APP/proxy_auth")" > "$PROXY/proxy_auth.conf"

# The names people sign in by (storageforge_index/authelia.py): STORAGEFORGE_AUTH_DOMAIN, the extra ones of STORAGEFORGE_AUTH_DOMAINS
# and the tailnet's STORAGEFORGE_TS_DOMAIN, checked by the same code that writes the sign-in service's configuration from them. The
# proxy's server_names are exactly these, written again at each deploy: the published listener's (signin_names.conf) without the
# tailnet's, which only the tailscale container's listener answers (signin_tail.conf); a name that is not one stops the deploy
# here, before anything starts. The ones on the published port are named in the certificate too (the tailnet's is served by
# tailscale, with a certificate of its own).
signin=''
if [ -n "${STORAGEFORGE_AUTH_DOMAIN:-}" ]; then
  signin=$(python -c 'import sys
from storageforge_index import authelia
try:
    print(" ".join(authelia.write_proxy_names(sys.argv[1])))
except authelia.AutheliaError as exc:
    sys.exit(f"init-secrets: error: the sign-in names: {exc}")' "$PROXY") \
    || { log "error: set STORAGEFORGE_AUTH_DOMAIN, STORAGEFORGE_AUTH_DOMAINS and STORAGEFORGE_TS_DOMAIN in .env to names with a dot in them (docs/install.md, \"More than one sign-in name\"), then start again"; exit 64; }
  log "people sign in by: $signin${STORAGEFORGE_TS_DOMAIN:+, and on the tailnet $STORAGEFORGE_TS_DOMAIN}"
else
  # no sign-in name (a stack whose compose file asks for none): the proxy signs nobody in, by any name
  printf 'server_name no-sign-in-name.invalid;\n' > "$PROXY/signin_names.conf"
  printf 'server_name no-sign-in-name.invalid;\n' > "$PROXY/signin_tail.conf"
  printf 'return 421;\n' > "$PROXY/signin_else.conf"
fi

if [ ! -s "$PROXY/tls_cert" ] || [ ! -s "$PROXY/tls_key" ]; then
  if [ -s "$SEED/tls_cert" ] && [ -s "$SEED/tls_key" ]; then
    cp "$SEED/tls_cert" "$SEED/tls_key" "$PROXY/"; log "tls_cert copied from ./secrets"
  else
    short=$(hostname -s 2>/dev/null || hostname)          # the host's: this service runs on the host network
    sans="DNS:localhost,IP:127.0.0.1,IP:::1,DNS:$short,DNS:$short.local,DNS:$short.lan"
    # the address of the default route; connecting a UDP socket sends nothing
    addr=$(python -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("192.0.2.1", 9)); print(s.getsockname()[0])' 2>/dev/null || true)
    # STORAGEFORGE_TLS_NAMES is separated by commas (.env.example, install.sh) or spaces: one name a SAN either way
    set -f                                             # a name such as *.home.lan is a name, not a pattern of files
    for n in $addr $(printf '%s' "${STORAGEFORGE_TLS_NAMES:-}" | tr ',' ' ') $signin; do
      case ",$sans," in *",DNS:$n,"*|*",IP:$n,"*) continue ;; esac     # named already
      case $n in
        *:*) sans="$sans,IP:$n" ;;                     # IPv6
        *[!0-9.]*) sans="$sans,DNS:$n" ;;              # a name
        *) sans="$sans,IP:$n" ;;                       # IPv4
      esac
    done
    set +f
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
      -subj "/CN=StorageForge on $short" -addext "subjectAltName=$sans" \
      -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" \
      -keyout "$PROXY/tls_key" -out "$PROXY/tls_cert" 2>/dev/null
    log "tls_cert created for: $(echo "$sans" | sed 's/DNS://g; s/IP://g; s/,/, /g')"
    log "add names with STORAGEFORGE_TLS_NAMES, delete the volume's tls_cert and deploy again"
  fi
  log "$(openssl x509 -in "$PROXY/tls_cert" -noout -fingerprint -sha256)"
fi
# a certificate from before a sign-in name was added does not name it: said here, at each deploy, as it is never made again unasked
for n in $signin; do
  openssl x509 -in "$PROXY/tls_cert" -noout -checkhost "$n" 2>/dev/null | grep -q 'does match' \
    || log "warning: tls_cert does not name $n, so browsers warn about it there. For a new certificate: delete the volume's tls_cert and tls_key and deploy again (docs/operations.md, Certificates)"
done
cp "$PROXY/tls_cert" "$APP/tls_cert"                      # the public half only; the key stays with the proxy

chown -R 10001:10001 "$APP" "$VAULT"
chown -R 101:101 "$PROXY"
chmod 0500 "$APP" "$PROXY" "$VAULT"
chmod 0400 "$APP"/* "$PROXY"/* "$VAULT"/*
