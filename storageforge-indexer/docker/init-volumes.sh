#!/bin/sh
# One-shot compose service (init-secrets): fills the secret volumes on first deploy, so a stack manager with no shell
# on the host can deploy the repo as it is. Runs at deploy time, not build time: a secret made in the Dockerfile would
# be in the image's layers, and the same in every container made from it.
#   /secrets/app    uid 10001: vault_secret, session_secret, proxy_auth, tls_cert
#   /secrets/proxy  uid 101:   tls_cert, tls_key (the tls-signer service's to replace), proxy_auth.conf (the line that sends proxy_auth to the app), signin_names.conf,
#                              signin_tail.conf and signin_else.conf (the names people sign in by on the published listener and on
#                              the tailscale container's, and where everything else is sent)
#   /secrets/webca  uid 101:   the web authority (ca.key, ca.crt) and host.json, the tls-signer service's alone
#   /secrets/tlsreq uid 101:   public/ca.crt and public/state.json for the app, requests/ from it (storageforge_index/tlssigner.py)
#   /secrets/vault  uid 10001: vault_secret, only with docker-compose.enclave.yml (then it is not in /secrets/app)
#   /secrets/authelia, /secrets/authelia-tls, /secrets/breakglass  uid 10001: owned here, filled by the app
# Existing files are never overwritten. A missing one comes from /seed (./secrets, made by docker/init-secrets.sh) when
# it is there, and is generated otherwise.
set -eu
umask 077
APP=/secrets/app PROXY=/secrets/proxy SEED=/seed WEBCA=/secrets/webca TLSREQ=/secrets/tlsreq

log() { printf 'init-secrets: %s\n' "$*" >&2; }

# sf-tls, sf-webca and sf-tlsreq are the tls-signer's to write (uid 101), and this runs as root: whatever it finds there that it did
# not make, a link (which every cp, write, chown and chmod below would follow, to any file of this container), a FIFO, a device or a
# folder, is removed before anything here touches them. $2...: the folders that belong there
sweep() {
  dir=$1; shift
  for f in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    if [ ! -L "$f" ]; then
      [ -f "$f" ] && continue
      if [ -d "$f" ]; then case " $* " in *" ${f##*/} "*) continue ;; esac; fi
    fi
    rm -rf -- "$f"; log "warning: removed $f: a link or not a plain file, which nothing here makes"
  done
}
# owner, mode, then paths: each a real file or folder, never through a link
own() {
  o=$1 m=$2; shift 2
  for f; do
    [ ! -L "$f" ] && [ -e "$f" ] || continue
    chown -h "$o" "$f" && chmod "$m" "$f"
  done
}
sweep "$PROXY"
sweep "$WEBCA"
sweep "$TLSREQ" public requests
sweep "$TLSREQ/public"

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

# The web certificate. A copy in ./secrets (docker/init-secrets.sh) comes first, as before. Then storageforge_index/tlssigner.py: a
# fresh install gets a web authority, constrained to exactly the names and addresses this host goes by (never localhost or loopback),
# and the certificate it signs; a certificate already there is kept byte for byte, and one the authority did not sign stays until
# someone asks to switch (Setup). The tls-signer service holds the authority's key from here on and reissues the certificate.
if [ ! -s "$PROXY/tls_cert" ] || [ ! -s "$PROXY/tls_key" ]; then
  if [ -s "$SEED/tls_cert" ] && [ -s "$SEED/tls_key" ]; then
    cp "$SEED/tls_cert" "$SEED/tls_key" "$PROXY/"; log "tls_cert copied from ./secrets"
  fi
fi
short=$(hostname -s 2>/dev/null || hostname)            # the host's: this service runs on the host network
python -m storageforge_index tls init --webca "$WEBCA" --tls "$PROXY" --req "$TLSREQ" \
  --hostname "$short" --fqdn "$(hostname -f 2>/dev/null || true)" \
  || { [ -s "$PROXY/tls_cert" ] && log "warning: the web certificate was kept as it is (above: why the signer could not look at it)"; } \
  || { log "error: no web certificate could be made (above: why)"; exit 64; }
# what hosts trust when they post their reports (STORAGEFORGE_REPORT_CA_FILE): the authority, which outlives every reissue, once
# the certificate is one it signed; else the certificate itself. The public halves only: the keys stay with the signer and the proxy
sweep "$TLSREQ/public"                                   # as tls init left it; a signer that ran meanwhile could have changed it
if [ -f "$TLSREQ/public/ca.crt" ] && [ ! -L "$TLSREQ/public/ca.crt" ]; then cp "$TLSREQ/public/ca.crt" "$APP/tls_cert"
elif [ -f "$PROXY/tls_cert" ] && [ ! -L "$PROXY/tls_cert" ]; then cp "$PROXY/tls_cert" "$APP/tls_cert"; fi

mkdir -p "$WEBCA" "$TLSREQ/requests" "$TLSREQ/public"      # also when tls init could not run: the deploy goes on
chown -R 10001:10001 "$APP" "$VAULT"
# sf-tls: root's, group 101, sticky (1770). The tls-signer (uid 101) may add files and replace the ones it owns, the certificate and
# its key, and nothing else: the lines nginx includes are root's (0440, read by nginx through its group), so whoever holds the signer
# cannot rewrite nginx's configuration. A certificate an install from before left (uid 101) stays the signer's to replace. The proxy
# mounts the folder read-only.
sweep "$PROXY"
sweep "$WEBCA"
own root:101 1770 "$PROXY"
own root:101 0440 "$PROXY"/*
own 101:101 0400 "$PROXY/tls_cert" "$PROXY/tls_key"
own 101:101 0700 "$WEBCA"
own 101:101 0600 "$WEBCA/ca.key"
own 101:101 0644 "$WEBCA/ca.crt" "$WEBCA/host.json"
# tlsreq: the app (uid 10001) reads public/ and leaves requests in requests/, which it may write to but not list; the signer owns both
own 101:101 0755 "$TLSREQ" "$TLSREQ/public"
own 101:101 0644 "$TLSREQ/public"/*
own 101:10001 0730 "$TLSREQ/requests"
chmod 0500 "$APP" "$VAULT"
chmod 0400 "$APP"/* "$VAULT"/*
